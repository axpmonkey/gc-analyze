"""The timeline: stacked panels over one shared time axis."""

# pyqtgraph ships neither type stubs nor a py.typed marker, so what it returns is unknown to
# the type checker. It is used only in this module, which is why these are off only here.
# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false
# pyright: reportUnknownArgumentType=false, reportMissingTypeStubs=false
# pyright: reportUntypedBaseClass=false, reportAttributeAccessIssue=false

from __future__ import annotations

from functools import partial
from typing import Any, override

import numpy as np
import pyqtgraph as pg
from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QSplitter, QStyleOptionGraphicsItem, QVBoxLayout, QWidget

from ..analysis import format_duration, format_size_kb, format_time, window_name
from ..models import GCEvent
from ..restarts import describe_restart
from .choices import CYCLES_KEY, FULL_GC_KEY, PAUSE_SYMBOLS, RESTART_KEY, Theme
from .series import (
    FloatArray,
    Panel,
    PlotSeries,
    TimelineData,
    downsample_peak,
    paused_share,
    thin_scatter_points,
)

PANEL_TITLES: dict[Panel, str] = {
    "heap": "Heap (GiB)",
    "spaces": "Spaces (GiB)",
    "pauses": "Pause (s)",
    "share": "% paused",
}
PANEL_HEIGHTS: dict[Panel, int] = {"heap": 5, "spaces": 4, "pauses": 4, "share": 2}
LEFT_AXIS_WIDTH = 76
HOVER_REACH_PIXELS = 6
NEIGHBORS_SHOWN = 15  # pauses on each side when jumping to one
MIN_VISIBLE_SECONDS = 0.01
# Log scale needs a floor: pauses logged as 0 cannot be placed on it
LOG_FLOOR_SECONDS = 1e-6
TIME_STEPS_SECONDS: tuple[float, ...] = (
    *(0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30, 60, 300, 600, 1800),
    *(3600, 7200, 21600, 43200, 86400, 172800, 604800, 2592000),
)


def format_uptime(seconds: float, spacing: float | None = None) -> str:
    """'0.25s', '45s', '12m 05s', '3h 20m', '2d 04h' (keeps finer units when zoomed in)."""
    if seconds < 0:
        return ""
    if spacing is not None and spacing < 1.0:
        if seconds < 60:
            return f"{seconds:.3f}".rstrip("0").rstrip(".") + "s"
        whole = int(seconds)
        frac = f"{seconds - whole:.3f}".lstrip("0").rstrip("0")
        sec_part = f"{whole % 60:02d}{frac}s"
        if whole < 3600:
            return f"{whole // 60}m {sec_part}"
        return f"{whole // 3600}h {whole % 3600 // 60:02d}m {sec_part}"
    if seconds < 60:
        return f"{seconds:.3f}".rstrip("0").rstrip(".") + "s"
    whole = round(seconds)
    if whole < 3600:
        return f"{whole // 60}m {whole % 60:02d}s"
    if whole < 86400:
        if spacing is not None and spacing < 60:
            return f"{whole // 3600}h {whole % 3600 // 60:02d}m {whole % 60:02d}s"
        return f"{whole // 3600}h {whole % 3600 // 60:02d}m"
    if spacing is not None and spacing < 3600:
        return f"{whole // 86400}d {whole % 86400 // 3600:02d}h {whole % 3600 // 60:02d}m"
    return f"{whole // 86400}d {whole % 86400 // 3600:02d}h"


def format_utc_offset(seconds: float) -> str:
    """'UTC', 'UTC-05:00'."""
    if not seconds:
        return "UTC"
    minutes = round(abs(seconds) / 60)
    return f"UTC{'-' if seconds < 0 else '+'}{minutes // 60:02d}:{minutes % 60:02d}"


class UptimeAxis(pg.AxisItem):
    """Time since JVM start, for logs without a wall clock."""

    @override
    def tickSpacing(self, minVal: float, maxVal: float, size: float) -> list[tuple[float, float]]:
        wanted = (maxVal - minVal) / max(2.0, size / 110)
        step = next((s for s in TIME_STEPS_SECONDS if s >= wanted), TIME_STEPS_SECONDS[-1])
        return [(step, 0)]

    @override
    def tickStrings(self, values: list[float], scale: float, spacing: float) -> list[str]:
        return [format_uptime(value, spacing) for value in values]


class LocalDateAxis(pg.DateAxisItem):
    """DateAxisItem that adjusts tick labels across DST transitions in the log."""

    def __init__(self, data: TimelineData, **kwargs: Any) -> None:
        super().__init__(orientation="bottom", utcOffset=-data.utc_offset_seconds, **kwargs)
        self._data = data

    @override
    def tickStrings(self, values: list[float], scale: float, spacing: float) -> list[str]:
        base = self._data.utc_offset_seconds
        adjusted = [value + (self._data.utc_offset_at(value) - base) for value in values]
        return list(super().tickStrings(adjusted, scale, spacing))


class SizeAxis(pg.AxisItem):
    """Left axis whose log scale labels only 1, 2 and 5 per decade, or it is unreadable."""

    @override
    def logTickValues(
        self, minVal: float, maxVal: float, size: float, stdTicks: object
    ) -> list[tuple[float, list[float]]]:
        room = max(2.0, size / 22)
        visible: list[float] = []
        for digits in ((1, 2, 5), (1,)):
            ticks = [
                float(np.log10(digit) + decade)
                for decade in range(int(np.floor(minVal)), int(np.ceil(maxVal)) + 1)
                for digit in digits
            ]
            visible = [tick for tick in ticks if minVal <= tick <= maxVal]
            if len(visible) <= room:
                break
        if len(visible) < 2 and maxVal > minVal:
            fine = [
                float(np.log10(digit) + decade)
                for decade in range(int(np.floor(minVal)), int(np.ceil(maxVal)) + 1)
                for digit in range(1, 10)
            ]
            visible = [tick for tick in fine if minVal <= tick <= maxVal]
        if len(visible) < 2 and maxVal > minVal:
            visible = [float(tick) for tick in np.linspace(minVal, maxVal, 3)]
        return [(1.0, visible)]

    @override
    def logTickStrings(self, values: list[float], scale: float, spacing: float) -> list[str]:
        return [f"{10**value * scale:g}" for value in values]


class TimeMarks(pg.GraphicsObject):
    """Full-height vertical marks: a band per (start, end), at least one pixel wide.

    One item paints them all, and only those in view: a log can hold thousands.
    """

    def __init__(self, starts: FloatArray, ends: FloatArray, color: QColor) -> None:
        super().__init__()
        self._starts, self._ends, self._color = starts, ends, color
        self.setZValue(-10)

    @override
    def boundingRect(self) -> QRectF:
        view = self.getViewBox()
        return QRectF(view.viewRect()) if view is not None else QRectF()

    @override
    def viewRangeChanged(self) -> None:
        self.prepareGeometryChange()
        self.update()

    def dataBounds(self, *_args: Any, **_kwargs: Any) -> None:
        """Marks never influence the visible range."""

    @override
    def paint(
        self,
        painter: QPainter,
        option: QStyleOptionGraphicsItem,
        /,
        widget: QWidget | None = None,
    ) -> None:
        view = self.boundingRect()
        if view.isEmpty():
            return
        pixel = self.pixelWidth() or 0.0
        visible = (self._ends >= view.left()) & (self._starts <= view.right())
        starts = self._starts[visible]
        widths = np.maximum(self._ends[visible] - starts, pixel)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self._color)
        drawn_to = -np.inf
        for start, width in zip(starts.tolist(), widths.tolist(), strict=True):
            left = max(start, drawn_to)  # marks sharing a pixel do not pile up in color
            if start + width > left:
                painter.drawRect(QRectF(left, view.top(), start + width - left, view.height()))
                drawn_to = start + width


class Timeline(QWidget):
    """Stacked, linked plots of one ``TimelineData``."""

    pause_described = Signal(str)
    range_changed = Signal()

    def __init__(self, theme: Theme, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.data: TimelineData | None = None
        self.theme = theme
        self.plots: dict[Panel, Any] = {}
        self.items: dict[str, list[Any]] = {}
        self._line_items: dict[str, tuple[PlotSeries, Any]] = {}
        self._point_items: dict[str, tuple[PlotSeries, Any]] = {}
        self.crosshairs: dict[Panel, Any] = {}
        self._shown: frozenset[str] = frozenset()
        self._log_pauses = False
        self._syncing = False
        self._splitter = QSplitter(Qt.Orientation.Vertical, self)
        self._splitter.setChildrenCollapsible(False)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self._splitter)

    # ---------------------------------------------------------------- content

    def set_data(self, data: TimelineData | None) -> None:
        """Draw ``data`` from scratch, showing its whole span."""
        self.data = data
        for plot in self.plots.values():
            plot.setParent(None)
            plot.deleteLater()
        self.plots, self.items, self._line_items, self._point_items, self.crosshairs = (
            {},
            {},
            {},
            {},
            {},
        )
        if data is None:
            return
        for panel in PANEL_TITLES:
            self._add_panel(panel, data)
        for series in data.series.values():
            if series.unavailable_reason is None:
                self.items[series.key] = [self._add_series(series)]
        self._add_marks(FULL_GC_KEY, data.full_gc_times, data.full_gc_times, 150)
        self._add_marks(CYCLES_KEY, data.cycle_starts, data.cycle_ends, 55)
        # The gap without log lines is shaded; the solid line is the start of the new run
        self._add_marks(RESTART_KEY, data.restart_gap_starts, data.restart_times, 45)
        self._add_marks(RESTART_KEY, data.restart_times, data.restart_times, 220)
        self._apply_visibility()
        self.set_log_pauses(self._log_pauses)
        self.reset_zoom()

    def set_theme(self, theme: Theme) -> None:
        """Redraw in other colors, keeping the zoom."""
        self.theme = theme
        if self.data is not None:
            window = self.visible_range()
            self.set_data(self.data)
            self.set_visible_range(*window)

    def _add_panel(self, panel: Panel, data: TimelineData) -> None:
        if data.wall_clock:
            axis: Any = (
                LocalDateAxis(data)
                if data.offset_times.size > 1
                else pg.DateAxisItem(orientation="bottom", utcOffset=-data.utc_offset_seconds)
            )
        else:
            axis = UptimeAxis(orientation="bottom")
        plot: Any = pg.PlotWidget(
            self._splitter, axisItems={"bottom": axis, "left": SizeAxis("left")}
        )
        plot.setBackground(self.theme.surface)
        plot.setMenuEnabled(False)
        plot.hideButtons()
        plot.setMinimumHeight(70)
        plot.setMouseEnabled(x=True, y=False)
        plot.showGrid(x=True, y=True, alpha=0.12)
        for name in ("left", "bottom"):
            side = plot.getAxis(name)
            side.setPen(pg.mkPen(self.theme.muted_text))
            side.setTextPen(pg.mkPen(self.theme.muted_text))
            side.enableAutoSIPrefix(False)
        plot.getAxis("left").setWidth(LEFT_AXIS_WIDTH)
        plot.setLabel("left", PANEL_TITLES[panel], color=self.theme.text)
        view = plot.getViewBox()
        view.disableAutoRange()
        margin = max(1.0, (data.end - data.start) * 0.02)
        plot.setLimits(
            xMin=data.start - margin, xMax=data.end + margin, minXRange=MIN_VISIBLE_SECONDS
        )
        view.sigXRangeChanged.connect(self._range_changed)
        crosshair = pg.InfiniteLine(angle=90, pen=pg.mkPen(self.theme.crosshair, width=1))
        crosshair.setVisible(False)
        plot.addItem(crosshair, ignoreBounds=True)
        plot.scene().sigMouseMoved.connect(partial(self._mouse_moved, plot))
        self._splitter.addWidget(plot)
        self._splitter.setStretchFactor(self._splitter.indexOf(plot), PANEL_HEIGHTS[panel])
        self.plots[panel] = plot
        self.crosshairs[panel] = crosshair

    def _add_series(self, series: PlotSeries) -> Any:
        color = self.theme.series[series.key]
        plot = self.plots[series.panel]
        if series.style == "bars":
            item = pg.BarGraphItem(  # filled in by _draw_share, for the time on screen
                x0=[],
                width=1,
                y0=0,
                y1=[],
                brush=pg.mkBrush(color),
                pen=pg.mkPen(self.theme.surface, width=1),
            )
        elif series.style == "points":
            symbol = PAUSE_SYMBOLS.get(series.key, "o")
            y = np.maximum(series.y, LOG_FLOOR_SECONDS) if series.panel == "pauses" else series.y
            dx, dy = thin_scatter_points(
                series.x, y, keep_min=series.panel == "pauses" and self._log_pauses
            )
            item = pg.PlotDataItem(
                dx,
                dy,
                pen=None,
                symbol=symbol,
                symbolSize=11 if series.key == "pause_Full" else 6,
                symbolBrush=pg.mkBrush(color),
                symbolPen=pg.mkPen(color, width=1) if symbol == "+" else None,
            )
            item.setZValue(10 if series.key == "pause_Full" else 5)
            self._point_items[series.key] = (series, item)
        else:
            dashed = series.key in ("heap_max", "floor_trend")
            style = Qt.PenStyle.DashLine if dashed else Qt.PenStyle.SolidLine
            width = 2 if dashed else 1
            if dashed:
                dx, dy = series.x, series.y
            else:
                dx, dy = downsample_peak(series.x, series.y)
            item = pg.PlotDataItem(
                dx, dy, pen=pg.mkPen(color, width=width, style=style), connect="finite"
            )
            if not dashed:
                self._line_items[series.key] = (series, item)
        plot.addItem(item)
        return item

    def _add_marks(self, key: str, starts: FloatArray, ends: FloatArray, alpha: int) -> None:
        if not starts.size:
            return
        color = QColor(self.theme.series[key])
        color.setAlpha(alpha)
        marks: list[Any] = []
        for plot in self.plots.values():
            mark = TimeMarks(starts, ends, color)
            plot.addItem(mark, ignoreBounds=True)
            marks.append(mark)
        self.items.setdefault(key, []).extend(marks)

    # ---------------------------------------------------------------- what is shown

    def set_shown(self, keys: frozenset[str]) -> None:
        """Show exactly the series and markers in ``keys`` (those this log has)."""
        self._shown = keys
        self._apply_visibility()

    def shown_panels(self) -> list[Panel]:
        """Panels with at least one series switched on, top to bottom."""
        if self.data is None:
            return []
        wanted = {
            series.panel
            for series in self.data.series.values()
            if series.key in self._shown and series.key in self.items
        }
        return [panel for panel in PANEL_TITLES if panel in wanted]

    def _apply_visibility(self) -> None:
        for key, items in self.items.items():
            for item in items:
                item.setVisible(key in self._shown)
        panels = self.shown_panels()
        for panel, plot in self.plots.items():
            plot.setVisible(panel in panels)
            is_lowest = bool(panels) and panel == panels[-1]
            axis = plot.getAxis("bottom")
            axis.setStyle(showValues=is_lowest)
            axis.setHeight(None if is_lowest else 8)
            axis.showLabel(is_lowest)
            if is_lowest and self.data is not None:
                clock = format_utc_offset(self.data.utc_offset_seconds)
                text = f"Time ({clock})" if self.data.wall_clock else "Time since JVM start"
                plot.setLabel("bottom", text, color=self.theme.text)
        self._fit_heights()

    def set_log_pauses(self, enabled: bool) -> None:
        """Logarithmic or linear pause lengths."""
        self._log_pauses = enabled
        if "pauses" in self.plots:
            window = self.visible_range()
            plot = self.plots["pauses"]
            plot.setLogMode(x=False, y=enabled)
            plot.disableAutoRange()  # setLogMode switches it back on, which drops the zoom
            self.set_visible_range(*window)

    # ---------------------------------------------------------------- zoom

    def visible_range(self) -> tuple[float, float]:
        """The time span on screen, in seconds."""
        if not self.plots:
            return 0.0, 1.0
        low, high = self.plots["heap"].getViewBox().viewRange()[0]
        return float(low), float(high)

    def set_visible_range(self, low: float, high: float) -> None:
        """Move every panel to the same time span."""
        if self._syncing or not self.plots:
            return
        self._syncing = True
        try:
            for plot in self.plots.values():
                plot.setXRange(low, high, padding=0)
        finally:
            self._syncing = False
        self._fit_heights()
        self.range_changed.emit()

    def zoomed_range(self) -> tuple[float, float] | None:
        """The part of the log on screen, or None when all of it is."""
        if self.data is None:
            return None
        low, high = self.visible_range()
        start, end = max(low, self.data.start), min(high, self.data.end)
        if end <= start or (start == self.data.start and end == self.data.end):
            return None
        return start, end

    def _range_changed(self, _view: object, window: tuple[float, float]) -> None:
        self.set_visible_range(window[0], window[1])

    def reset_zoom(self) -> None:
        """Show the whole log."""
        if self.data is not None:
            margin = max(0.5, (self.data.end - self.data.start) * 0.01)
            self.set_visible_range(self.data.start - margin, self.data.end + margin)

    def show_pause(self, event: GCEvent) -> None:
        """Zoom to ``event`` with its neighbors, and mark and describe it."""
        if self.data is None:
            return
        starts, moment = self.data.pause_starts, event.pause_start.timestamp()
        index = int(np.searchsorted(starts, moment))
        last = starts.size - 1
        neighbors = (
            starts[max(0, index - NEIGHBORS_SHOWN)],
            starts[min(last, index + NEIGHBORS_SHOWN)],
        )
        reach = max(
            1.0,
            event.pause_time_seconds * 2,
            moment - float(neighbors[0]),
            float(neighbors[1]) - moment,
        )
        self.set_visible_range(moment - reach, moment + reach)
        for crosshair in self.crosshairs.values():
            crosshair.setPos(moment)
            crosshair.setVisible(True)
        self.pause_described.emit(self.describe_event(event))

    def _refresh_lines(self, low: float, high: float) -> None:
        """Update visible line curves with NaN-safe, tail-preserving peak downsampling."""
        for key, (series, item) in self._line_items.items():
            if key not in self._shown:
                continue
            sx, sy = visible_slice(series, low, high)
            dx, dy = downsample_peak(sx, sy)
            item.setData(dx, dy, connect="finite")

    def _refresh_points(self, low: float, high: float) -> None:
        """Clip and bucket-thin visible scatter series so 100k+ pauses stay responsive."""
        for key, (series, item) in self._point_items.items():
            if key not in self._shown:
                continue
            sx, sy = visible_slice(series, low, high)
            if series.panel == "pauses":
                sy = np.maximum(sy, LOG_FLOOR_SECONDS)
            dx, dy = thin_scatter_points(
                sx, sy, keep_min=series.panel == "pauses" and self._log_pauses
            )
            item.setData(dx, dy)

    def _fit_heights(self) -> None:
        """Scale each panel to what is visible in it; linear panels always start at zero."""
        if self.data is None:
            return
        low, high = self.visible_range()
        self._refresh_lines(low, high)
        self._refresh_points(low, high)
        share_top = self._draw_share(self.data, low, high)
        for panel, plot in self.plots.items():
            if panel == "share":
                plot.setYRange(0, share_top * 1.06 or 1.0, padding=0)
                continue
            shown = [
                series
                for series in self.data.series.values()
                if series.panel == panel and series.key in self._shown and series.key in self.items
            ]
            values = [visible_values(series, low, high) for series in shown]
            seen = np.concatenate(values) if values else np.array([])
            if not seen.size:
                continue
            top = float(seen.max())
            if panel == "pauses" and self._log_pauses:
                bottom = float(np.maximum(seen, LOG_FLOOR_SECONDS).min())
                plot.setYRange(
                    np.log10(bottom) - 0.1,
                    np.log10(max(top, LOG_FLOOR_SECONDS)) + 0.1,
                    padding=0,
                )
            else:
                plot.setYRange(0, top * 1.06 or 1.0, padding=0)

    def _draw_share(self, data: TimelineData, low: float, high: float) -> float:
        """Redraw the % paused bars as finely as the zoom allows; the tallest bar."""
        bars = self.items.get("paused_share")
        if not bars or "paused_share" not in self._shown:
            return 0.0
        starts, share, _, length = paused_share(data.pause_spans, data.run_spans, (low, high))
        known = np.isfinite(share)
        if not known.any():
            return 0.0
        bars[0].setOpts(x0=starts[known], width=length, y0=0, y1=share[known])
        self.plots["share"].setLabel(
            "left", f"% paused / {window_name(length)}", color=self.theme.text
        )
        return float(share[known].max())

    # ---------------------------------------------------------------- hover

    def _mouse_moved(self, plot: Any, position: QPointF) -> None:
        view = plot.getViewBox()
        inside = view.sceneBoundingRect().contains(position)
        moment = float(view.mapSceneToView(position).x())
        for crosshair in self.crosshairs.values():
            crosshair.setVisible(inside)
            crosshair.setPos(moment)
        if inside:
            pixel = float(view.viewPixelSize()[0])
            self.pause_described.emit(self.describe(moment, pixel * HOVER_REACH_PIXELS))

    def describe(self, moment: float, tolerance_seconds: float) -> str:
        """One line about the restart or the longest pause near ``moment``, if any."""
        if self.data is None:
            return ""
        if RESTART_KEY in self._shown and (
            restart := self.data.restart_near(moment, tolerance_seconds)
        ):
            return describe_restart(restart)
        found = self.data.longest_pause_near(moment, tolerance_seconds)
        if found is None:
            return ""
        index, count = found
        text = self.describe_event(self.data.events[index])
        if count > 1:
            text += f"  ·  longest of {count:,} pauses here, zoom in to separate them"
        return text

    @staticmethod
    def describe_event(event: GCEvent) -> str:
        """One line: when, what, how long, what it did to the heap, where in the log."""
        start = event.pause_start
        parts = [
            format_time(start, event.wall_clock, start.timestamp()),
            f"{event.gc_kind} ({event.cause or 'cause not logged'})",
            format_duration(event.pause_time_seconds),
        ]
        if event.has_heap_data:
            before, after = (
                format_size_kb(event.heap_before_kb),
                format_size_kb(event.heap_after_kb),
            )
            parts.append(f"heap {before} → {after} of {format_size_kb(event.heap_total_kb)}")
        if event.line_number is not None:
            parts.append(f"line {event.line_number:,}")
        return "  ·  ".join(parts)


def visible_slice(series: PlotSeries, low: float, high: float) -> tuple[FloatArray, FloatArray]:
    """Slice of ``series`` covering ``[low, high]`` (with neighbors for lines)."""
    x, y = series.x, series.y
    if not x.size:
        return x, y
    if x.size > 1 and not bool(np.all(np.diff(x) >= 0)):
        # Overlapping JVM runs are grouped per run, so x restarts at each run boundary.
        mask = ((x >= low) & (x <= high)) | ~np.isfinite(y)
        return x[mask], y[mask]
    first = int(np.searchsorted(x, low, side="left"))
    last = int(np.searchsorted(x, high, side="right"))
    if series.style == "line":
        first, last = max(0, first - 1), min(x.size, last + 1)
    return x[first:last], y[first:last]


def visible_values(series: PlotSeries, low: float, high: float) -> FloatArray:
    """Finite values between the two times, with the neighbors a line is drawn from."""
    _, values = visible_slice(series, low, high)
    return values[np.isfinite(values)]
