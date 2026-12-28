"""The tabs next to the timeline. Each shows one analysis when given it."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QModelIndex, Qt, Signal, Slot
from PySide6.QtWidgets import (
    QComboBox,
    QDoubleSpinBox,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QSplitter,
    QTableView,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from ..analysis import format_size_kb, format_time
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
    pause_ranges,
    space_sizes,
    suggested_range_seconds,
)
from .widgets import Bar, BarList, Column, RowsModel, table_view

ALL_KINDS = "All pauses"
NOT_LOGGED = "not logged"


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


def report_browser() -> QTextBrowser:
    """Read-only report text; links open in the system browser."""
    browser = QTextBrowser()
    browser.setOpenExternalLinks(True)
    browser.setFrameShape(QTextBrowser.Shape.NoFrame)
    return browser


class SummaryPage(QWidget):
    """Status, findings and the parts of the report without a tab of their own."""

    def __init__(self) -> None:
        super().__init__()
        self.report_text = report_browser()
        layout = QVBoxLayout(self)
        layout.addWidget(self.report_text)

    def show_report(self, report: AnalysisReport, theme: Theme) -> None:
        """Show ``report``."""
        self.report_text.setHtml(summary_html(report))


class BarsPage[Row](QWidget):
    """Bars and a table of the same rows, above the report sections on the subject."""

    def __init__(self, columns: list[Column[Row]], sections: tuple[str, ...]) -> None:
        super().__init__()
        self._sections = sections
        self.controls = QHBoxLayout()
        self.bar_list = BarList("#000000")
        self.model: RowsModel[Row] = RowsModel(columns)
        self.table: QTableView = table_view(self.model)
        self.report_text = report_browser()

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

    def show_sections(self, report: AnalysisReport) -> None:
        """Fill the report text."""
        self.report_text.setHtml(sections_html(report, self._sections))


class PausesPage(BarsPage[PauseRange]):
    """How long pauses are: counts per range of lengths."""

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
            ],
            PAUSE_SECTIONS,
        )
        self._events: list[GCEvent] = []
        self._color = "#000000"
        self.kind = ChoiceBox()
        self.range_ms = QDoubleSpinBox()
        self.range_ms.setRange(0.1, 1_000_000)
        self.range_ms.setDecimals(1)
        self.range_ms.setSuffix(" ms")
        self.range_ms.setKeyboardTracking(False)
        self.range_ms.setButtonSymbols(QDoubleSpinBox.ButtonSymbols.NoButtons)
        self.controls.addWidget(QLabel("Show"))
        self.controls.addWidget(self.kind)
        self.controls.addWidget(QLabel("  Range width"))
        self.controls.addWidget(self.range_ms)
        self.controls.addWidget(QLabel("  Ranges without pauses are left out."))
        self.controls.addStretch(1)
        self.kind.activated.connect(self._kind_chosen)
        self.range_ms.valueChanged.connect(self._draw)

    def show_report(self, report: AnalysisReport, theme: Theme) -> None:
        """Show ``report``, starting from all pauses."""
        self._events = report.result.events
        self._color = theme.series["pause_Young"]
        list_kinds(self.kind, self._events)
        self.show_sections(report)
        self._kind_chosen()

    def _chosen(self) -> list[GCEvent]:
        return events_of_kind(self._events, self.kind.currentText())

    @Slot()
    def _kind_chosen(self) -> None:
        longest = max((event.pause_time_seconds for event in self._chosen()), default=0.0)
        self.range_ms.blockSignals(True)
        self.range_ms.setValue(suggested_range_seconds(longest) * 1000)
        self.range_ms.blockSignals(False)
        self._draw()

    @Slot()
    def _draw(self) -> None:
        rows = pause_ranges(self._chosen(), self.range_ms.value() / 1000)
        bars = [
            Bar(_range_text(row), row.count, f"{row.count:,} ({_percent(row.share_percentage)})")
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
        self.show_sections(report)


class MemoryPage(BarsPage[SpaceSizes]):
    """Peak use of the heap and its spaces against what was allocated for them."""

    def __init__(self) -> None:
        super().__init__(
            [
                Column("Space", lambda row: row.name, lambda row: row.name, is_number=False),
                Column(
                    "Allocated",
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
        self.controls.addWidget(
            QLabel("Peak use, against the largest allocated size where the log gives one (paler)")
        )

    def show_report(self, report: AnalysisReport, theme: Theme) -> None:
        """Show ``report``."""
        rows = space_sizes(report.result.events, is_g1=report.result.summary.is_g1)
        bars: list[Bar] = []
        for row in rows:
            text = format_size_kb(row.peak_kb)
            if row.allocated_kb:
                share = row.peak_kb / row.allocated_kb * 100
                text += f" of {format_size_kb(row.allocated_kb)} ({_percent(share)})"
            bars.append(Bar(row.name, row.peak_kb, text, row.allocated_kb))
        self.show_rows(rows, bars, theme.series["heap_used"])
        self.show_sections(report)


class EventsPage(QWidget):
    """Every pause in a sortable table."""

    pause_chosen = Signal(object)  # GCEvent

    def __init__(self) -> None:
        super().__init__()
        self._events: list[GCEvent] = []
        self.model: RowsModel[GCEvent] = RowsModel(_event_columns())
        self.table: QTableView = table_view(self.model)
        self.kind = ChoiceBox()
        self.kind.activated.connect(self._kind_chosen)
        self.table.doubleClicked.connect(self._row_activated)
        controls = QHBoxLayout()
        controls.addWidget(QLabel("Show"))
        controls.addWidget(self.kind)
        controls.addWidget(QLabel("  Double-click a pause to see it on the timeline."))
        controls.addStretch(1)
        layout = QVBoxLayout(self)
        layout.addLayout(controls)
        layout.addWidget(self.table, 1)

    def show_report(self, report: AnalysisReport, theme: Theme) -> None:
        """List the pauses of ``report``."""
        self._events = report.result.events
        list_kinds(self.kind, self._events)
        self._kind_chosen()
        # Hide the trailing File column when only one input file is loaded.
        self.table.setColumnHidden(10, len(report.result.files) <= 1)
        self.table.resizeColumnsToContents()

    @Slot()
    def _kind_chosen(self) -> None:
        self.model.set_rows(events_of_kind(self._events, self.kind.currentText()))

    @Slot(QModelIndex)
    def _row_activated(self, index: QModelIndex) -> None:
        self.pause_chosen.emit(self.model.rows[index.row()])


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
    return f"{row.low_seconds * 1000:,.10g} - {row.high_seconds * 1000:,.10g} ms"


def _event_columns() -> list[Column[GCEvent]]:
    def size(title: str, kb: Callable[[GCEvent], int | None]) -> Column[GCEvent]:
        return Column(title, lambda event: format_size(kb(event)), kb)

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
        size("Committed", lambda event: event.heap_total_kb if event.has_heap_data else None),
        size("Old after", lambda event: event.old_after_kb),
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
