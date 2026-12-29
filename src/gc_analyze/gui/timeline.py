"""The timeline: stacked panels over one shared time axis."""

# pyqtgraph ships neither type stubs nor a py.typed marker, so what it returns is unknown to
# the type checker. It is used only in this module, which is why these are off only here.
# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false
# pyright: reportUnknownArgumentType=false, reportMissingTypeStubs=false
# pyright: reportUntypedBaseClass=false, reportAttributeAccessIssue=false

from __future__ import annotations

import math
from functools import partial
from typing import Any, override

import numpy as np
import pyqtgraph as pg
from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QSplitter, QStyleOptionGraphicsItem, QVBoxLayout, QWidget

from ..analysis import format_duration, format_size_kb, format_time, window_name
from ..models import GC_KINDS, GCEvent, SideRecord
from ..restarts import describe_restart
from .choices import (
    CHANGE_KEY,
    CYCLES_KEY,
    FAILURE_KEY,
    FULL_GC_KEY,
    PAUSE_SYMBOLS,
    RESTART_KEY,
    SAFEPOINT_KEY,
    THRESHOLD_KEY,
    Theme,
)
from .series import (
    FloatArray,
    Panel,
    PlotSeries,
    TimelineData,
    bucket_rate_samples,
    downsample_peak,
    paused_share,
    thin_scatter_points,
)
from .tables import event_flags

PANEL_TITLES: dict[Panel, str] = {
    "heap": "Heap (GiB)",
    "spaces": "Spaces (GiB)",
    "metaspace": "Metaspace (MiB)",
    "pauses": "Pause (s)",
    "rates": "Rate (MiB/s)",
    "share": "% paused",
}
PANEL_HEIGHTS: dict[Panel, int] = {
    "heap": 5,
    "spaces": 4,
    "metaspace": 2,
    "pauses": 4,
    "rates": 3,
    "share": 2,
}
LEFT_AXIS_WIDTH = 82
HOVER_REACH_PIXELS = 6
CLICK_REACH_PIXELS = 12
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
        total_ms = round(seconds * 1000)
        whole, millis = divmod(total_ms, 1000)
        frac = f".{millis:03d}".rstrip("0") if millis else ""
        if whole < 60:
            return f"{whole}{frac}s"
        sec_part = f"{whole % 60:02d}{frac}s"
        if whole < 3600:
            return f"{whole // 60}m {sec_part}"
        if whole < 86400:
            return f"{whole // 3600}h {whole % 3600 // 60:02d}m {sec_part}"
        return (
            f"{whole // 86400}d {whole % 86400 // 3600:02d}h {whole % 3600 // 60:02d}m {sec_part}"
        )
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
        drawn_to = view.left()
        view_right = view.right()
        for start, width in zip(starts.tolist(), widths.tolist(), strict=True):
            left = max(start, drawn_to)  # marks sharing a pixel do not pile up in color
            right = min(start + width, view_right)
            if right > left:
                painter.drawRect(QRectF(left, view.top(), right - left, view.height()))
                drawn_to = right


class Timeline(QWidget):
    """Stacked, linked plots of one ``TimelineData``."""

    pause_described = Signal(str)
    pause_selected = Signal(object)  # GCEvent
    safepoint_selected = Signal(object)  # SideRecord
    range_changed = Signal()
    selection_changed = Signal(str)

    def __init__(self, theme: Theme, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.data: TimelineData | None = None
        self.theme = theme
        self.plots: dict[Panel, Any] = {}
        self.items: dict[str, list[Any]] = {}
        self._line_items: dict[str, tuple[PlotSeries, Any]] = {}
        self._point_items: dict[str, tuple[PlotSeries, Any]] = {}
        self._pause_threshold_lines: list[tuple[Any, float]] = []
        self._regions: dict[Panel, Any] = {}
        self._select_mode = False
        self._syncing_region = False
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
        self.plots = {}
        self.items = {}
        self._line_items = {}
        self._point_items = {}
        self._pause_threshold_lines = []
        self._regions = {}
        self.crosshairs = {}
        self._select_mode = False
        if data is None:
            return
        for panel in PANEL_TITLES:
            self._add_panel(panel, data)
        for series in data.series.values():
            if series.unavailable_reason is None:
                self.items[series.key] = [self._add_series(series)]
        self._add_marks(FULL_GC_KEY, data.full_gc_times, data.full_gc_times, 150)
        self._add_marks(FAILURE_KEY, data.failure_times, data.failure_times, 180)
        self._add_marks(CYCLES_KEY, data.cycle_starts, data.cycle_ends, 55)
        self._add_marks(CHANGE_KEY, data.change_times, data.change_times, 190)
        # The gap without log lines is shaded; the solid line is the start of the new run
        self._add_marks(RESTART_KEY, data.restart_gap_starts, data.restart_times, 45)
        self._add_marks(RESTART_KEY, data.restart_times, data.restart_times, 220)
        self._add_threshold_lines(data)
        self._apply_visibility()
        self.set_log_pauses(self._log_pauses)
        self.reset_zoom()

    def set_theme(self, theme: Theme) -> None:
        """Redraw in other colors, keeping the zoom and any active range brush."""
        self.theme = theme
        if self.data is not None:
            window = self.visible_range()
            selected = self.selected_range()
            self.set_data(self.data)
            self.set_visible_range(*window)
            if selected is not None:
                self.set_select_mode(True)
                self._syncing_region = True
                try:
                    for region in self._regions.values():
                        region.setRegion(selected)
                finally:
                    self._syncing_region = False
                self._emit_selection_stats(*selected)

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
        title = (
            f"Metaspace ({data.metaspace_unit})" if panel == "metaspace" else PANEL_TITLES[panel]
        )
        plot.setLabel("left", title, color=self.theme.text)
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
        plot.scene().sigMouseClicked.connect(partial(self._mouse_clicked, plot))
        self._splitter.addWidget(plot)
        self._splitter.setStretchFactor(self._splitter.indexOf(plot), PANEL_HEIGHTS[panel])
        self.plots[panel] = plot
        self.crosshairs[panel] = crosshair

    def _add_threshold_lines(self, data: TimelineData) -> None:
        """Horizontal SLA / pause-target / IHOP lines controlled by ``THRESHOLD_KEY``."""
        lines: list[Any] = []
        if "pauses" in self.plots and data.pause_warning_seconds > 0:
            warn_pen = pg.mkPen(self.theme.warning, width=1.2, style=Qt.PenStyle.DashLine)
            warn_line = pg.InfiniteLine(
                pos=data.pause_warning_seconds,
                angle=0,
                pen=warn_pen,
                label=f"Warn {format_duration(data.pause_warning_seconds)}",
                labelOpts={"position": 0.96, "color": self.theme.warning},
            )
            warn_line.setZValue(2)
            self.plots["pauses"].addItem(warn_line, ignoreBounds=True)
            lines.append(warn_line)
            self._pause_threshold_lines.append((warn_line, data.pause_warning_seconds))
        if "pauses" in self.plots and data.max_gc_pause_seconds is not None:
            goal_pen = pg.mkPen(self.theme.muted_text, width=1.2, style=Qt.PenStyle.DotLine)
            goal_line = pg.InfiniteLine(
                pos=data.max_gc_pause_seconds,
                angle=0,
                pen=goal_pen,
                label=f"Target {format_duration(data.max_gc_pause_seconds)}",
                labelOpts={"position": 0.04, "color": self.theme.muted_text},
            )
            goal_line.setZValue(2)
            self.plots["pauses"].addItem(goal_line, ignoreBounds=True)
            lines.append(goal_line)
            self._pause_threshold_lines.append((goal_line, data.max_gc_pause_seconds))
        if data.ihop_panel in self.plots and data.ihop_gb is not None:
            ihop_pen = pg.mkPen(self.theme.cycle, width=1.2, style=Qt.PenStyle.DashLine)
            ihop_line = pg.InfiniteLine(
                pos=data.ihop_gb,
                angle=0,
                pen=ihop_pen,
                label=data.ihop_label,
                labelOpts={"position": 0.96, "color": self.theme.cycle},
            )
            ihop_line.setZValue(2)
            self.plots[data.ihop_panel].addItem(ihop_line, ignoreBounds=True)
            lines.append(ihop_line)
        if lines:
            self.items[THRESHOLD_KEY] = lines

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
                series.x,
                y,
                keep_min=series.key == "floor" or (series.panel == "pauses" and self._log_pauses),
            )
            size = 11 if series.key == "pause_Full" else 8 if series.key == SAFEPOINT_KEY else 6
            needs_pen = symbol in ("+", "x")
            item = pg.PlotDataItem(
                dx,
                dy,
                pen=None,
                symbol=symbol,
                symbolSize=size,
                symbolBrush=pg.mkBrush(color),
                symbolPen=pg.mkPen(color, width=1.4) if needs_pen else None,
            )
            item.setZValue(10 if series.key == "pause_Full" else 6 if needs_pen else 5)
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
                if self.data.wall_clock:
                    clock = (
                        "local, DST-adjusted"
                        if self.data.offset_times.size > 1
                        else format_utc_offset(self.data.utc_offset_seconds)
                    )
                    text = f"Time ({clock})"
                else:
                    text = "Time since JVM start"
                plot.setLabel("bottom", text, color=self.theme.text)
        self._fit_heights()

    def set_log_pauses(self, enabled: bool) -> None:
        """Logarithmic or linear pause lengths."""
        self._log_pauses = enabled
        if "pauses" in self.plots:
            window = self.visible_range()
            plot = self.plots["pauses"]
            plot.setLogMode(x=False, y=enabled)
            for line, raw_seconds in self._pause_threshold_lines:
                pos = math.log10(max(raw_seconds, LOG_FLOOR_SECONDS)) if enabled else raw_seconds
                line.setPos(pos)
            plot.disableAutoRange()  # setLogMode switches it back on, which drops the zoom
            self.set_visible_range(*window)

    # ---------------------------------------------------------------- range selection

    def set_select_mode(self, enabled: bool) -> None:
        """Show or hide a draggable time-range brush synced across all panels."""
        self._select_mode = enabled
        if not enabled or self.data is None:
            for plot, region in self._regions.items():
                self.plots[plot].removeItem(region)
            self._regions.clear()
            self.selection_changed.emit("")
            self.range_changed.emit()
            return
        low, high = self.visible_range()
        span = max(MIN_VISIBLE_SECONDS, high - low)
        start = max(self.data.start, low + span * 0.25)
        end = min(self.data.end, low + span * 0.75)
        if end <= start:
            start, end = self.data.start, self.data.end
        brush_color = QColor(self.theme.series["heap_used"])
        brush_color.setAlpha(40)
        pen = pg.mkPen(self.theme.series["heap_used"], width=1.5)
        for panel, plot in self.plots.items():
            region = pg.LinearRegionItem(
                values=(start, end),
                brush=pg.mkBrush(brush_color),
                pen=pen,
                bounds=(self.data.start, self.data.end),
                swapMode="push",
            )
            region.setZValue(20)
            region.sigRegionChanged.connect(partial(self._region_moved, panel))
            plot.addItem(region, ignoreBounds=True)
            self._regions[panel] = region
        self._emit_selection_stats(start, end)
        self.range_changed.emit()

    def selected_range(self) -> tuple[float, float] | None:
        """The brushed selection ``(low, high)``, or None when range selection is off."""
        if not self._select_mode or not self._regions:
            return None
        region = next(iter(self._regions.values()))
        low, high = region.getRegion()
        return (float(low), float(high)) if high > low else None

    def _region_moved(self, source_panel: Panel, region: Any) -> None:
        if self._syncing_region:
            return
        self._syncing_region = True
        try:
            low, high = region.getRegion()
            for panel, other in self._regions.items():
                if panel != source_panel:
                    other.setRegion((low, high))
        finally:
            self._syncing_region = False
        self._emit_selection_stats(float(low), float(high))
        self.range_changed.emit()

    def _emit_selection_stats(self, low: float, high: float) -> None:
        if self.data is not None:
            self.selection_changed.emit(self.data.window_stats(low, high))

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
        """The brushed range if active, else the zoomed viewport, or None when whole log."""
        if chosen := self.selected_range():
            return chosen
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
        """Zoom to ``event`` with its neighbors, mark, describe and select it."""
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
        self.pause_selected.emit(event)

    def show_moment(self, moment: float) -> None:
        """Jump to ``moment`` (epoch or uptime seconds); selects nearest pause if close."""
        if self.data is None:
            return
        if found := self.data.longest_pause_near(moment, 2.0):
            self.show_pause(self.data.events[found[0]])
            return
        span = max(30.0, (self.data.end - self.data.start) * 0.05)
        self.set_visible_range(moment - span / 2, moment + span / 2)
        for crosshair in self.crosshairs.values():
            crosshair.setPos(moment)
            crosshair.setVisible(True)

    def _refresh_lines(self, low: float, high: float) -> None:
        """Update visible line curves with NaN-safe, tail-preserving peak downsampling."""
        for key, (series, item) in self._line_items.items():
            if key not in self._shown or series.panel == "rates":
                continue
            sx, sy = visible_slice(series, low, high)
            dx, dy = downsample_peak(sx, sy)
            item.setData(dx, dy, connect="finite")

    def _refresh_rates(self, data: TimelineData, low: float, high: float) -> float:
        """Dynamically re-bucket visible allocation/promotion rate curves for ``[low, high]``."""
        peak = 0.0
        for key, samples in (
            ("alloc_rate", data.alloc_samples),
            ("promo_rate", data.promo_samples),
        ):
            if key not in self._shown or key not in self._line_items:
                continue
            _, item = self._line_items[key]
            rx, ry = bucket_rate_samples(
                samples,
                max(high - low, 1.0),
                window=(low, high),
                run_end_by_segment=data.run_end_by_segment,
            )
            item.setData(rx, ry, connect="finite")
            finite = ry[np.isfinite(ry)]
            if finite.size:
                peak = max(peak, float(finite.max()))
        return peak

    def _refresh_points(self, low: float, high: float) -> None:
        """Clip and bucket-thin visible scatter series so 100k+ pauses stay responsive."""
        for key, (series, item) in self._point_items.items():
            if key not in self._shown:
                continue
            sx, sy = visible_slice(series, low, high)
            if series.panel == "pauses":
                sy = np.maximum(sy, LOG_FLOOR_SECONDS)
            dx, dy = thin_scatter_points(
                sx,
                sy,
                keep_min=series.key == "floor" or (series.panel == "pauses" and self._log_pauses),
            )
            item.setData(dx, dy)

    def _fit_heights(self) -> None:
        """Scale each panel to what is visible in it; linear panels always start at zero."""
        if self.data is None:
            return
        low, high = self.visible_range()
        self._refresh_lines(low, high)
        rates_top = self._refresh_rates(self.data, low, high)
        self._refresh_points(low, high)
        share_top = self._draw_share(self.data, low, high)
        for panel, plot in self.plots.items():
            if panel == "share":
                plot.setYRange(0, share_top * 1.06 or 1.0, padding=0)
                continue
            if panel == "rates":
                if rates_top > 0:
                    plot.setYRange(0, rates_top * 1.06, padding=0)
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
            bars[0].setOpts(x0=[], width=1, y0=0, y1=[])
            return 0.0
        bars[0].setOpts(x0=starts[known], width=length, y0=0, y1=share[known])
        self.plots["share"].setLabel(
            "left", f"% paused / {window_name(length)}", color=self.theme.text
        )
        return float(share[known].max())

    # ---------------------------------------------------------------- hover & click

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

    def _visible_pause_kinds(self) -> frozenset[str]:
        return frozenset(kind for kind in GC_KINDS if f"pause_{kind}" in self._shown)

    def _pick_pause_or_safepoint(
        self, moment: float, tolerance_seconds: float
    ) -> tuple[SideRecord | None, tuple[int, int] | None]:
        """Return whichever of safepoint or visible GC pause is longer near ``moment``."""
        if self.data is None:
            return None, None
        sp = (
            self.data.safepoint_near(moment, tolerance_seconds)
            if SAFEPOINT_KEY in self._shown
            else None
        )
        allowed = self._visible_pause_kinds()
        found = (
            self.data.longest_pause_near(moment, tolerance_seconds, allowed_kinds=allowed)
            if allowed
            else None
        )
        if sp is not None and found is not None:
            gc_seconds = float(self.data.pause_seconds[found[0]])
            if gc_seconds >= sp.seconds:
                return None, found
            return sp, None
        return sp, found

    def _mouse_clicked(self, plot: Any, click: Any) -> None:
        if self.data is None or click.button() != Qt.MouseButton.LeftButton:
            return
        pos = click.scenePos()
        view = plot.getViewBox()
        if not view.sceneBoundingRect().contains(pos):
            return
        moment = float(view.mapSceneToView(pos).x())
        pixel = float(view.viewPixelSize()[0])
        sp, found = self._pick_pause_or_safepoint(moment, pixel * CLICK_REACH_PIXELS)
        if sp is not None:
            self.safepoint_selected.emit(sp)
        elif found is not None:
            self.pause_selected.emit(self.data.events[found[0]])

    def describe(self, moment: float, tolerance_seconds: float) -> str:
        """One line about the restart, change, safepoint or longest pause near ``moment``."""
        if self.data is None:
            return ""
        if RESTART_KEY in self._shown and (
            restart := self.data.restart_near(moment, tolerance_seconds)
        ):
            return describe_restart(restart)
        if CHANGE_KEY in self._shown and (
            change := self.data.change_near(moment, tolerance_seconds)
        ):
            return change
        sp, found = self._pick_pause_or_safepoint(moment, tolerance_seconds)
        if sp is not None:
            return self.describe_safepoint(sp)
        if found is None:
            return ""
        index, count = found
        text = self.describe_event(self.data.events[index])
        if count > 1:
            text += f"  ·  longest of {count:,} pauses here, click to inspect or zoom in"
        else:
            text += "  ·  click to inspect raw log"
        return text

    @staticmethod
    def describe_safepoint(record: SideRecord) -> str:
        """One line about a non-GC safepoint."""
        op = record.operation or "non-GC safepoint"
        parts = [
            record.when or "safepoint",
            f"Non-GC safepoint ({op})",
            format_duration(record.seconds),
        ]
        if record.stopping_seconds is not None:
            parts.append(f"time to stop {format_duration(record.stopping_seconds)}")
        parts.append(f"line {record.line_number:,}")
        return "  ·  ".join(parts)

    @staticmethod
    def describe_event(event: GCEvent) -> str:
        """One line: when, what, how long, what it did to the heap, flags, where in the log."""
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
        if flags := event_flags(event):
            parts.append("[" + ", ".join(flags) + "]")
        if event.line_number is not None:
            parts.append(f"line {event.line_number:,}")
        return "  ·  ".join(parts)


def visible_slice(series: PlotSeries, low: float, high: float) -> tuple[FloatArray, FloatArray]:
    """Slice of ``series`` covering ``[low, high]`` (with neighbors for lines)."""
    x, y = series.x, series.y
    if not x.size:
        return x, y
    if not series.is_monotonic:
        # Overlapping JVM runs are grouped per run separated by NaN; slice each run with
        # boundary neighbors so zoomed-in lines and heap_max never vanish across gaps.
        finite = np.isfinite(x) & np.isfinite(y)
        padded = np.concatenate(([False], finite, [False]))
        starts = np.flatnonzero(padded[1:] & ~padded[:-1])
        ends = np.flatnonzero(~padded[1:] & padded[:-1])
        out_x: list[FloatArray] = []
        out_y: list[FloatArray] = []
        for seg_start, seg_end in zip(starts.tolist(), ends.tolist(), strict=True):
            sx, sy = x[seg_start:seg_end], y[seg_start:seg_end]
            first = int(np.searchsorted(sx, low, side="left"))
            last = int(np.searchsorted(sx, high, side="right"))
            if series.style == "line":
                first, last = max(0, first - 1), min(sx.size, last + 1)
            if last <= first:
                continue
            if out_x:
                out_x.append(np.asarray([sx[first]], dtype=np.float64))
                out_y.append(np.asarray([np.nan], dtype=np.float64))
            out_x.append(sx[first:last])
            out_y.append(sy[first:last])
        if not out_x:
            return x[:0], y[:0]
        return np.concatenate(out_x), np.concatenate(out_y)
    first = int(np.searchsorted(x, low, side="left"))
    last = int(np.searchsorted(x, high, side="right"))
    if series.style == "line":
        first, last = max(0, first - 1), min(x.size, last + 1)
    return x[first:last], y[first:last]


def visible_values(series: PlotSeries, low: float, high: float) -> FloatArray:
    """Finite values between the two times, with the neighbors a line is drawn from."""
    _, values = visible_slice(series, low, high)
    return values[np.isfinite(values)]
