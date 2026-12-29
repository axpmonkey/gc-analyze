"""The tabs next to the timeline. Each shows one analysis when given it."""

from __future__ import annotations

import math
from collections.abc import Callable
from pathlib import Path
from typing import override

from PySide6.QtCore import QModelIndex, QObject, QRunnable, Qt, QThreadPool, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QDoubleSpinBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QScrollArea,
    QSplitter,
    QTableView,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from ..analysis import classify_cpu_stall, format_size_kb, format_time
from ..models import GC_KINDS, GCEvent
from ..outputs import AnalysisReport
from .choices import Theme
from .document import (
    CAUSE_SECTIONS,
    MEMORY_SECTIONS,
    PAUSE_SECTIONS,
    sections_html,
    summary_html,
)
from .style import ChoiceBox
from .tables import (
    CauseTotals,
    PauseRange,
    SpaceSizes,
    cause_totals,
    event_flags,
    format_event_details,
    pause_ranges,
    read_event_log_context,
    read_log_context_at,
    sla_pause_ranges,
    space_sizes,
    suggested_range_seconds,
)
from .widgets import Bar, BarList, Column, RowsModel, table_view

ALL_KINDS = "All pauses"
NOT_LOGGED = "not logged"
SLA_MODE = "SLA buckets"
CUSTOM_MODE = "Custom width"
METRIC_TIME = "Time paused"
METRIC_COUNT = "Pause count"
EVENT_FILTERS: tuple[str, ...] = ("All", "Full GCs", "Failures", "> Warning", "CPU stalls")
# Files smaller than this (and uncompressed) read synchronously (<1 ms); larger or gzipped
# logs load raw context on a background worker so the Qt UI thread never freezes.
ASYNC_LOG_CONTEXT_BYTES = 1024 * 1024


def should_load_context_async(source_file: str | None) -> bool:
    """True when reading raw log lines from ``source_file`` could block the UI thread."""
    if not source_file:
        return False
    path = Path(source_file)
    if path.suffix.lower() == ".gz":
        return True
    try:
        return path.stat().st_size > ASYNC_LOG_CONTEXT_BYTES
    except OSError:
        return False


class _LogContextSignals(QObject):
    loaded = Signal(int, str)


class LogContextTask(QRunnable):
    """Read raw GC log lines around one record off the Qt UI thread."""

    def __init__(self, request: int, source_file: str | None, line_number: int | None) -> None:
        super().__init__()
        self.setAutoDelete(False)
        self.signals = _LogContextSignals()
        self._request = request
        self._source_file = source_file
        self._line_number = line_number

    @override
    def run(self) -> None:
        text = read_log_context_at(self._source_file, self._line_number)
        self.signals.loaded.emit(self._request, text)


def format_ms(seconds: float) -> str:
    """'0.642 ms', '60.7 ms', '162,378 ms': comparable down a column."""
    ms = seconds * 1000
    return f"{ms:,.3f} ms" if ms < 10 else f"{ms:,.1f} ms"


def format_total_pause(seconds: float) -> str:
    """Seconds when >= 1 s, else ms so small totals never display as 0.00 s."""
    return format_ms(seconds) if 0 < seconds < 1 else f"{seconds:,.2f} s"


def format_size(kb: int | None) -> str:
    """A size, or a dash for one the log does not give."""
    return "-" if kb is None else format_size_kb(kb)


def report_browser(on_jump: Callable[[float], None]) -> QTextBrowser:
    """Read-only report browser: ``jump://`` navigates Timeline; web links open externally."""
    browser = QTextBrowser()
    browser.setOpenLinks(False)
    browser.setOpenExternalLinks(False)
    browser.setFrameShape(QTextBrowser.Shape.NoFrame)

    def handle_anchor(url: QUrl) -> None:
        if url.scheme() == "jump" and url.host() == "moment":
            raw = url.path().lstrip("/")
            try:
                on_jump(float(raw))
            except ValueError:
                return
        elif url.scheme() in ("http", "https"):
            QDesktopServices.openUrl(url)

    browser.anchorClicked.connect(handle_anchor)
    return browser


class SummaryPage(QWidget):
    """Overview: status, KPI scorecard, story, findings and sections without their own tab."""

    moment_chosen = Signal(float)

    def __init__(self) -> None:
        super().__init__()
        self.report_text = report_browser(self.moment_chosen.emit)
        layout = QVBoxLayout(self)
        layout.addWidget(self.report_text)

    def show_report(self, report: AnalysisReport, theme: Theme) -> None:
        """Show ``report``."""
        self.report_text.setHtml(summary_html(report, theme))


class BarsPage[Row](QWidget):
    """Bars and a table of the same rows, above the report sections on the subject."""

    moment_chosen = Signal(float)

    def __init__(self, columns: list[Column[Row]], sections: tuple[str, ...]) -> None:
        super().__init__()
        self._sections = sections
        self.controls = QHBoxLayout()
        self.bar_list = BarList("#000000")
        self.model: RowsModel[Row] = RowsModel(columns)
        self.table: QTableView = table_view(self.model)
        self.report_text = report_browser(self.moment_chosen.emit)

        bars_area = QScrollArea()
        bars_area.setWidget(self.bar_list)
        bars_area.setWidgetResizable(True)
        bars_area.setFrameShape(QScrollArea.Shape.NoFrame)
        # Both paint a window-colored background by default, unlike the rest of the tab
        bars_area.viewport().setAutoFillBackground(False)
        self.bar_list.setAutoFillBackground(False)
        top = QSplitter(Qt.Orientation.Horizontal)
        top.addWidget(bars_area)
        top.addWidget(self.table)
        top.setSizes([500, 500])
        whole = QSplitter(Qt.Orientation.Vertical)
        whole.addWidget(top)
        whole.addWidget(self.report_text)
        whole.setSizes([400, 400])
        layout = QVBoxLayout(self)
        layout.addLayout(self.controls)
        layout.addWidget(whole, 1)

    def show_rows(self, rows: list[Row], bars: list[Bar], color: str) -> None:
        """Fill the bars and the table."""
        self.bar_list.set_bars(bars, color)
        self.model.set_rows(rows)
        self.table.resizeColumnsToContents()

    def show_sections(self, report: AnalysisReport, theme: Theme) -> None:
        """Fill the report text."""
        self.report_text.setHtml(sections_html(report, self._sections, theme))


class PausesPage(BarsPage[PauseRange]):
    """How long pauses are: SLA buckets or custom width, ranked by time paused or count."""

    def __init__(self) -> None:
        super().__init__(
            [
                Column("Pause length", _range_text, lambda row: row.low_seconds),
                Column("Pauses", lambda row: f"{row.count:,}", lambda row: row.count),
                Column(
                    "% of pauses",
                    lambda row: _percent(row.share_percentage),
                    lambda row: row.share_percentage,
                ),
                Column(
                    "Time paused",
                    lambda row: format_total_pause(row.total_seconds),
                    lambda row: row.total_seconds,
                ),
                Column(
                    "% of time",
                    lambda row: _percent(row.time_share_percentage),
                    lambda row: row.time_share_percentage,
                ),
            ],
            PAUSE_SECTIONS,
        )
        self._events: list[GCEvent] = []
        self._color = "#000000"
        self.kind = ChoiceBox()
        self.bucket_mode = ChoiceBox()
        self.bucket_mode.addItems([SLA_MODE, CUSTOM_MODE])
        self.metric_choice = ChoiceBox()
        self.metric_choice.addItems([METRIC_TIME, METRIC_COUNT])
        self.range_ms = QDoubleSpinBox()
        self.range_ms.setRange(0.1, 1_000_000)
        self.range_ms.setDecimals(1)
        self.range_ms.setSuffix(" ms")
        self.range_ms.setKeyboardTracking(False)
        self.range_ms.setButtonSymbols(QDoubleSpinBox.ButtonSymbols.NoButtons)
        self._width_label = QLabel("  Width")
        self.controls.addWidget(QLabel("Show"))
        self.controls.addWidget(self.kind)
        self.controls.addWidget(QLabel("  Buckets"))
        self.controls.addWidget(self.bucket_mode)
        self.controls.addWidget(self._width_label)
        self.controls.addWidget(self.range_ms)
        self.controls.addWidget(QLabel("  Bar size"))
        self.controls.addWidget(self.metric_choice)
        self.controls.addStretch(1)
        self.kind.activated.connect(self._kind_chosen)
        self.bucket_mode.activated.connect(self.apply_mode)
        self.metric_choice.activated.connect(self._draw)
        self.range_ms.valueChanged.connect(self._draw)
        self._update_width_visibility()

    def show_report(self, report: AnalysisReport, theme: Theme) -> None:
        """Show ``report``, starting from all pauses in SLA buckets by time paused."""
        self._events = report.result.events
        self._color = theme.series["pause_Young"]
        list_kinds(self.kind, self._events)
        self.show_sections(report, theme)
        self._kind_chosen()

    def _chosen(self) -> list[GCEvent]:
        return events_of_kind(self._events, self.kind.currentText())

    def _update_width_visibility(self) -> None:
        custom = self.bucket_mode.currentText() == CUSTOM_MODE
        self._width_label.setVisible(custom)
        self.range_ms.setVisible(custom)

    @Slot()
    def apply_mode(self) -> None:
        """Update bin-width controls and redraw bars for the selected bucket mode."""
        self._update_width_visibility()
        self._draw()

    @Slot()
    def _kind_chosen(self) -> None:
        longest = max((event.pause_time_seconds for event in self._chosen()), default=0.0)
        self.range_ms.blockSignals(True)
        self.range_ms.setValue(suggested_range_seconds(longest) * 1000)
        self.range_ms.blockSignals(False)
        self._draw()

    @Slot()
    def _draw(self) -> None:
        chosen = self._chosen()
        rows = (
            sla_pause_ranges(chosen)
            if self.bucket_mode.currentText() == SLA_MODE
            else pause_ranges(chosen, self.range_ms.value() / 1000)
        )
        by_time = self.metric_choice.currentText() == METRIC_TIME
        if by_time:
            bars = [
                Bar(
                    _range_text(row),
                    row.total_seconds,
                    f"{format_total_pause(row.total_seconds)} "
                    f"({_percent(row.time_share_percentage)}) · {row.count:,}",
                )
                for row in rows
            ]
        else:
            bars = [
                Bar(
                    _range_text(row),
                    row.count,
                    f"{row.count:,} ({_percent(row.share_percentage)})"
                    f" · {format_total_pause(row.total_seconds)}",
                )
                for row in rows
            ]
        self.show_rows(rows, bars, self._color)


class CausesPage(BarsPage[CauseTotals]):
    """What triggered the pauses, and what they cost."""

    def __init__(self) -> None:
        super().__init__(
            [
                Column("Cause", lambda row: row.cause, lambda row: row.cause, is_number=False),
                Column(
                    "Pause types", lambda row: row.kinds, lambda row: row.kinds, is_number=False
                ),
                Column("Count", lambda row: f"{row.count:,}", lambda row: row.count),
                Column(
                    "Average",
                    lambda row: format_ms(row.average_seconds),
                    lambda row: row.average_seconds,
                ),
                Column(
                    "Longest",
                    lambda row: format_ms(row.longest_seconds),
                    lambda row: row.longest_seconds,
                ),
                Column(
                    "Total",
                    lambda row: format_total_pause(row.total_seconds),
                    lambda row: row.total_seconds,
                ),
            ],
            CAUSE_SECTIONS,
        )
        self.controls.addWidget(QLabel("Total pause time by cause"))

    def show_report(self, report: AnalysisReport, theme: Theme) -> None:
        """Show ``report``."""
        rows = cause_totals(report.result.events)
        bars = [
            Bar(
                row.cause,
                row.total_seconds,
                f"{format_total_pause(row.total_seconds)} ({_percent(row.share_percentage)})",
            )
            for row in rows
        ]
        self.show_rows(rows, bars, theme.series["pause_Young"])
        self.show_sections(report, theme)


class MemoryPage(BarsPage[SpaceSizes]):
    """Peak use of the heap and its spaces against configured max or peak committed."""

    def __init__(self) -> None:
        super().__init__(
            [
                Column("Space", lambda row: row.name, lambda row: row.name, is_number=False),
                Column(
                    "Max (-Xmx / limit)",
                    lambda row: format_size(row.max_kb),
                    lambda row: row.max_kb,
                ),
                Column(
                    "Peak committed",
                    lambda row: format_size(row.allocated_kb),
                    lambda row: row.allocated_kb,
                ),
                Column(
                    "Peak before GC",
                    lambda row: format_size(row.peak_before_kb),
                    lambda row: row.peak_before_kb,
                ),
                Column(
                    "Peak after GC",
                    lambda row: format_size(row.peak_after_kb),
                    lambda row: row.peak_after_kb,
                ),
            ],
            MEMORY_SECTIONS,
        )
        self._note = QLabel()
        self.controls.addWidget(self._note)

    def show_report(self, report: AnalysisReport, theme: Theme) -> None:
        """Show ``report``."""
        summary = report.result.summary
        heap = summary.heap
        distinct_caps = {cap for cap in summary.max_heap_by_segment.values() if cap}
        multi_caps = len(distinct_caps) > 1
        shared_max_heap: int | None = None
        if not heap.exceeds_max_heap:
            if heap.max_heap_known and heap.max_heap_kb and len(summary.max_heap_by_segment) <= 1:
                shared_max_heap = heap.max_heap_kb
            elif len(distinct_caps) == 1:
                shared_max_heap = next(iter(distinct_caps))
        meta = summary.metaspace_analysis
        max_meta = meta.max_metaspace_kb if meta and meta.limit_known else None
        rows = space_sizes(
            report.result.events,
            is_g1=summary.is_g1,
            max_heap_kb=shared_max_heap,
            max_metaspace_kb=max_meta,
        )
        if multi_caps:
            self._note.setText(
                "Peak across shown runs (max heap differs by run — see per-run table below)"
            )
        elif shared_max_heap is not None:
            self._note.setText(
                "Peak use against configured max (-Xmx / limit) where known, else peak committed"
            )
        else:
            self._note.setText(
                "Max heap (-Xmx) not in log; bars compare against peak committed (set in Settings…)"
            )
        bars: list[Bar] = []
        for row in rows:
            text = format_size_kb(row.peak_kb)
            if ref := row.reference_kb:
                basis = "max" if row.max_kb is not None else "committed"
                share = row.peak_kb / ref * 100
                text += f" of {format_size_kb(ref)} {basis} ({_percent(share)})"
            bars.append(Bar(row.name, row.peak_kb, text, row.reference_kb))
        self.show_rows(rows, bars, theme.series["heap_used"])
        self.show_sections(report, theme)


class EventsPage(QWidget):
    """Every pause in a searchable, filterable table with raw GC log line inspection."""

    pause_chosen = Signal(object)  # GCEvent

    def __init__(self) -> None:
        super().__init__()
        self._events: list[GCEvent] = []
        self._search_index: dict[int, str] = {}
        self._file_key: tuple[Path, ...] = ()
        self._log_request = 0
        self._log_tasks: dict[int, LogContextTask] = {}
        self._warning_seconds = 5.0
        self.model: RowsModel[GCEvent] = RowsModel(_event_columns())
        self.table: QTableView = table_view(self.model)
        self.kind = ChoiceBox()
        self.quick_filter = ChoiceBox()
        self.quick_filter.addItems(list(EVENT_FILTERS))
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search cause, type, flags, line…")
        self.search_box.setClearButtonEnabled(True)
        self.count_label = QLabel()
        self.count_label.setObjectName("hint")
        self.details_text = QLabel("Select a pause to inspect its metrics and raw GC log lines.")
        self.details_text.setWordWrap(True)
        self.details_text.setTextFormat(Qt.TextFormat.PlainText)
        self.details_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.log_viewer = QPlainTextEdit()
        self.log_viewer.setReadOnly(True)
        self.log_viewer.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.log_viewer.setPlaceholderText("Raw GC log lines for the selected pause appear here.")

        self.kind.activated.connect(self.apply_filters)
        self.quick_filter.activated.connect(self.apply_filters)
        self.search_box.textChanged.connect(self.apply_filters)
        self.table.doubleClicked.connect(self._row_activated)
        self.table.selectionModel().currentRowChanged.connect(self._row_selected)
        self.table.horizontalHeader().sortIndicatorChanged.connect(self._sort_changed)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Show"))
        controls.addWidget(self.kind)
        controls.addWidget(QLabel("  Filter"))
        controls.addWidget(self.quick_filter)
        controls.addWidget(self.search_box, 1)
        controls.addWidget(self.count_label)

        inspector = QWidget()
        inspector_layout = QVBoxLayout(inspector)
        inspector_layout.setContentsMargins(6, 4, 6, 4)
        inspector_layout.setSpacing(6)
        inspector_layout.addWidget(self.details_text)
        inspector_layout.addWidget(self.log_viewer, 1)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(inspector)
        splitter.setSizes([520, 210])

        layout = QVBoxLayout(self)
        layout.addLayout(controls)
        layout.addWidget(splitter, 1)

    def show_report(
        self, report: AnalysisReport, theme: Theme, *, preserve_filters: bool = False
    ) -> None:
        """List the pauses of ``report``."""
        file_key = tuple(loaded.path for loaded in report.result.files)
        if not preserve_filters and file_key != self._file_key:
            self.quick_filter.setCurrentText(EVENT_FILTERS[0])
            self.search_box.blockSignals(True)
            self.search_box.clear()
            self.search_box.blockSignals(False)
        self._file_key = file_key
        self._events = report.result.events
        self._search_index = {id(e): _event_haystack(e) for e in self._events}
        self._warning_seconds = report.result.summary.thresholds.longest_pause_warning_seconds
        list_kinds(self.kind, self._events)
        self.apply_filters()
        # Hide trailing columns that carry no information for this log
        self.table.setColumnHidden(9, not report.result.summary.cpu_times_logged)
        self.table.setColumnHidden(11, report.result.summary.jvm_run_count <= 1)
        self.table.setColumnHidden(13, len(report.result.files) <= 1)
        self.table.resizeColumnsToContents()

    @Slot()
    def apply_filters(self) -> None:
        filtered = events_of_kind(self._events, self.kind.currentText())
        quick = self.quick_filter.currentText()
        if quick == "Full GCs":
            filtered = [e for e in filtered if e.gc_kind == "Full"]
        elif quick == "Failures":
            filtered = [
                e
                for e in filtered
                if e.evacuation_failed
                or e.to_space_exhausted
                or e.promotion_failed
                or e.concurrent_mode_failure
            ]
        elif quick == "> Warning":
            filtered = [e for e in filtered if e.pause_time_seconds >= self._warning_seconds]
        elif quick == "CPU stalls":
            filtered = [
                e
                for e in filtered
                if classify_cpu_stall(e.cpu_user_seconds, e.cpu_sys_seconds, e.cpu_real_seconds)
            ]
        query = self.search_box.text().strip().casefold()
        if query:
            filtered = [
                e for e in filtered if query in self._search_index.get(id(e), _event_haystack(e))
            ]
        self.model.set_rows(filtered)
        self.count_label.setText(f"{len(filtered):,} of {len(self._events):,} pauses")
        if self.model.rows:
            self._show_event_inspector(self.model.rows[0])
        else:
            self._log_request += 1
            self.details_text.setText("No pauses match the current filter.")
            self.log_viewer.clear()

    @Slot(int, Qt.SortOrder)
    def _sort_changed(self, _column: int, _order: Qt.SortOrder) -> None:
        if self.model.rows:
            self._show_event_inspector(self.model.rows[0])

    @Slot(QModelIndex, QModelIndex)
    def _row_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if current.isValid() and 0 <= current.row() < len(self.model.rows):
            self._show_event_inspector(self.model.rows[current.row()])

    def _show_event_inspector(self, event: GCEvent) -> None:
        self._log_request += 1
        request = self._log_request
        self.details_text.setText(format_event_details(event))
        if should_load_context_async(event.source_file):
            self.log_viewer.setPlainText("Loading raw GC log lines…")
            task = LogContextTask(request, event.source_file, event.line_number)
            task.signals.loaded.connect(self._log_context_ready)
            self._log_tasks[request] = task
            QThreadPool.globalInstance().start(task)
        else:
            self.log_viewer.setPlainText(read_event_log_context(event))

    @Slot(int, str)
    def _log_context_ready(self, request: int, text: str) -> None:
        self._log_tasks.pop(request, None)
        if request == self._log_request:
            self.log_viewer.setPlainText(text)

    @Slot(QModelIndex)
    def _row_activated(self, index: QModelIndex) -> None:
        if index.isValid() and 0 <= index.row() < len(self.model.rows):
            self.pause_chosen.emit(self.model.rows[index.row()])


def _event_haystack(event: GCEvent) -> str:
    return " ".join(
        [
            event.gc_kind,
            event.cause or "",
            *event_flags(event),
            str(event.line_number or ""),
            Path(event.source_file).name if event.source_file else "",
        ]
    ).casefold()


def list_kinds(choice: QComboBox, events: list[GCEvent]) -> None:
    """Offer all pauses, then each kind this log has."""
    present = {event.gc_kind for event in events}
    choice.clear()
    choice.addItems([ALL_KINDS, *(kind for kind in GC_KINDS if kind in present)])


def events_of_kind(events: list[GCEvent], kind: str) -> list[GCEvent]:
    """The events of one kind, or all of them."""
    return events if kind == ALL_KINDS else [event for event in events if event.gc_kind == kind]


def _percent(share: float) -> str:
    return f"{share:.1f}%" if share >= 1 or share == 0 else f"{share:.2f}%"


def _range_text(row: PauseRange) -> str:
    if math.isinf(row.high_seconds):
        return f"≥ {row.low_seconds * 1000:,.10g} ms"
    return f"{row.low_seconds * 1000:,.10g} - {row.high_seconds * 1000:,.10g} ms"


def _event_columns() -> list[Column[GCEvent]]:
    def size(title: str, kb: Callable[[GCEvent], int | None]) -> Column[GCEvent]:
        return Column(title, lambda event: format_size(kb(event)), kb)

    def reclaimed_kb(event: GCEvent) -> int | None:
        return (event.heap_before_kb - event.heap_after_kb) if event.has_heap_data else None

    def reclaimed_text(event: GCEvent) -> str:
        delta = reclaimed_kb(event)
        if delta is None:
            return "-"
        if delta < 0:
            return f"-{format_size_kb(-delta)}"
        return format_size_kb(delta)

    def cpu_text(event: GCEvent) -> str:
        if (
            event.cpu_user_seconds is None
            or event.cpu_sys_seconds is None
            or event.cpu_real_seconds is None
        ):
            return "-"
        return (
            f"{event.cpu_user_seconds:.2f} / {event.cpu_sys_seconds:.2f} / "
            f"{event.cpu_real_seconds:.2f}"
        )

    def start_text(event: GCEvent) -> str:
        start = event.pause_start
        # Without a wall clock the timestamp is the uptime (see events.UPTIME_EPOCH)
        return format_time(start, event.wall_clock, start.timestamp())

    return [
        Column("Start", start_text, lambda event: event.pause_start.timestamp(), is_number=False),
        Column("Type", lambda event: event.gc_kind, lambda event: event.gc_kind, is_number=False),
        Column(
            "Cause",
            lambda event: event.cause or NOT_LOGGED,
            lambda event: event.cause,
            is_number=False,
        ),
        Column(
            "Pause",
            lambda event: format_ms(event.pause_time_seconds),
            lambda event: event.pause_time_seconds,
        ),
        size("Heap before", lambda event: event.heap_before_kb if event.has_heap_data else None),
        size("Heap after", lambda event: event.heap_after_kb if event.has_heap_data else None),
        Column("Reclaimed", reclaimed_text, reclaimed_kb),
        size("Committed", lambda event: event.heap_total_kb if event.has_heap_data else None),
        size("Old after", lambda event: event.old_after_kb),
        Column(
            "CPU (u/s/r)",
            cpu_text,
            lambda event: event.cpu_real_seconds,
        ),
        Column(
            "Flags",
            lambda event: ", ".join(event_flags(event)) or "-",
            lambda event: ", ".join(flags) if (flags := event_flags(event)) else None,
            is_number=False,
        ),
        Column("JVM run", lambda event: str(event.segment), lambda event: event.segment),
        Column(
            "Log line",
            lambda event: "-" if event.line_number is None else f"{event.line_number:,}",
            lambda event: event.line_number,
        ),
        Column(
            "File",
            lambda event: Path(event.source_file).name if event.source_file else "-",
            lambda event: Path(event.source_file).name if event.source_file else None,
            is_number=False,
        ),
    ]
