"""The main window: open a log, choose what to draw, read the timeline."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import cast, override

from PySide6.QtCore import QObject, QRunnable, QSettings, Qt, QThreadPool, Signal, Slot
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QDragEnterEvent,
    QDropEvent,
    QGuiApplication,
    QKeySequence,
)
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QTabWidget,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from ..analysis import format_duration
from ..atomic import write_text_atomic
from ..findings import report_status
from ..models import DiagnosticThresholds, GCEvent
from ..outputs import AnalysisReport, build_report
from ..pipeline import AnalysisResult, analyze_loaded, load_files
from ..segments import LoadedFile
from .choices import (
    ALL_KEYS,
    CHOICE_GROUPS,
    CYCLES_KEY,
    DARK,
    FULL_GC_KEY,
    LIGHT,
    OVERVIEW,
    PRESETS,
    RESTART_KEY,
    Theme,
)
from .document import STATUS_TEXT
from .pages import CausesPage, EventsPage, MemoryPage, PausesPage, SummaryPage
from .series import TimelineData, build_timeline_data
from .style import ChoiceBox, Switch, style_sheet
from .timeline import Timeline

SHOWN_SETTING = "timeline/shown"
LOG_SCALE_SETTING = "timeline/log_pauses"
CUSTOM_PRESET = "Custom"
TIMELINE_TAB = "Timeline"
HTML_FILES = "Web page (*.html)"
HTML_NO_NAMES_FILES = "Web page without log file names (*.html)"
MARKDOWN_FILES = "Markdown report (*.md)"
JSON_FILES = "JSON data (*.json)"
# Choices in the export dialog, in order, with the ending added to a name that has none
EXPORT_SUFFIXES = {
    HTML_FILES: ".html",
    HTML_NO_NAMES_FILES: ".html",
    MARKDOWN_FILES: ".md",
    JSON_FILES: ".json",
}
WELCOME_TEXT = "Open a GC log, or drop one here."


type PathsSignature = tuple[tuple[Path, int, int], ...]


def _paths_signature(paths: list[Path]) -> PathsSignature | None:
    """(resolved path, mtime_ns, size) for cache validation; None if any file cannot be stat'd."""
    entries: list[tuple[Path, int, int]] = []
    for path in paths:
        try:
            stat = path.stat()
        except OSError:
            return None
        entries.append((path.resolve(), stat.st_mtime_ns, stat.st_size))
    return tuple(entries)


@dataclass(frozen=True, slots=True)
class LoadedAnalysis:
    """What the worker hands back to the window."""

    report: AnalysisReport
    data: TimelineData
    files: list[LoadedFile]
    signature: PathsSignature | None = None


@dataclass(frozen=True, slots=True)
class TimeRange:
    """Part of a log, in whole seconds since the Unix epoch."""

    start: int
    end: int
    zone: timezone

    @classmethod
    def around(cls, low: float, high: float, utc_offset_seconds: float) -> TimeRange:
        """The whole seconds that contain ``low`` to ``high``."""
        zone = timezone(timedelta(seconds=utc_offset_seconds)) if utc_offset_seconds else UTC
        return cls(math.floor(low), math.ceil(high), zone)

    def times(self) -> tuple[datetime, datetime]:
        """Start and end in the log's time zone."""
        return (
            datetime.fromtimestamp(self.start, self.zone),
            datetime.fromtimestamp(self.end, self.zone),
        )

    def describe(self) -> str:
        """'2026-01-07 09:20:00 to 2026-01-07 10:15:00'."""
        return " to ".join(f"{moment:%Y-%m-%d %H:%M:%S}" for moment in self.times())


class AnalysisSignals(QObject):
    """Results of ``AnalysisTask``: (request number, analysis or error text)."""

    finished = Signal(int, object)
    failed = Signal(int, str)


class AnalysisTask(QRunnable):
    """Read and analyze logs off the window's thread."""

    def __init__(
        self,
        request: int,
        paths: list[Path],
        segment: str,
        time_range: TimeRange | None = None,
        workload: str = "server",
        loaded_files: list[LoadedFile] | None = None,
        signature: PathsSignature | None = None,
    ) -> None:
        super().__init__()
        self.setAutoDelete(False)  # the window holds it until its result has been delivered
        self.signals = AnalysisSignals()
        self._request, self._paths, self._segment = request, paths, segment
        self._time_range = time_range
        self._workload = workload
        self._loaded_files = loaded_files
        self._signature = signature

    @override
    def run(self) -> None:
        try:
            start = end = None
            if self._time_range is not None:
                start, end = (moment.isoformat() for moment in self._time_range.times())
            files = (
                self._loaded_files if self._loaded_files is not None else load_files(self._paths)
            )
            result = analyze_loaded(
                files,
                segment=self._segment,
                start=start,
                end=end,
                thresholds=DiagnosticThresholds.for_workload(self._workload),
            )
            if not result.events:
                raise ValueError("No GC pauses in this range")
            loaded = LoadedAnalysis(
                build_report(result),
                build_timeline_data(result),
                files,
                self._signature if self._signature is not None else _paths_signature(self._paths),
            )
        except (ValueError, OSError) as exc:
            self.signals.failed.emit(self._request, str(exc))
        except Exception as exc:  # a worker must report every failure or the window waits on
            self.signals.failed.emit(self._request, f"Unexpected {type(exc).__name__}: {exc}")
        else:
            self.signals.finished.emit(self._request, loaded)


def current_theme() -> Theme:
    """Colors matching the system's light or dark appearance."""
    dark = QGuiApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark
    return DARK if dark else LIGHT


def card(*, margin: int = 10) -> tuple[QFrame, QVBoxLayout]:
    """A rounded panel and its layout."""
    frame = QFrame()
    frame.setObjectName("card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(margin, margin, margin, margin)
    return frame, layout


class MainWindow(QMainWindow):
    """Timeline with its controls."""

    analysis_shown = Signal()
    analysis_failed = Signal(str)

    def __init__(self, settings: QSettings | None = None) -> None:
        super().__init__()
        self.settings = settings or QSettings("gc-analyze", "gc-analyze")
        self.timeline = Timeline(current_theme())
        self.checkboxes: dict[str, Switch] = {}
        self.workload_choice = ChoiceBox()
        self.workload_choice.addItems(["server", "web", "low-latency", "batch", "batch-sensitive"])
        self.run_choice = ChoiceBox()
        self.preset_choice = ChoiceBox()
        self.log_scale = Switch("Log scale")
        self.status = QLabel()
        self.headline = QLabel()
        self.readout = QLabel()
        self.message = QLabel(WELCOME_TEXT)
        self.open_button = QPushButton("Open a log…")
        self.summary_page = SummaryPage()
        self.pauses_page = PausesPage()
        self.causes_page = CausesPage()
        self.memory_page = MemoryPage()
        self.events_page = EventsPage()
        self.tabs = QTabWidget()
        self.export_action = QAction("Export report…", self)
        self.analyze_range_action = QAction("Analyze this range", self)
        self.whole_log_action = QAction("Back to whole log", self)
        self.report: AnalysisReport | None = None
        self._pages = QStackedWidget()
        self._paths: list[Path] = []
        self._request = 0
        self._selected_segment = "latest"
        self._requested_segment = "latest"
        self._loading = False
        self._time_range: TimeRange | None = None  # part of the log being shown, None for all
        self._requested_range: TimeRange | None = None
        self._whole_log: LoadedAnalysis | None = None  # to go back to without reading it again
        self._cached_files: tuple[PathsSignature, list[LoadedFile]] | None = None
        self._tasks: dict[int, AnalysisTask] = {}
        self._changing_choices = False

        self.setWindowTitle("gc-analyze")
        self.resize(1280, 820)
        self.setAcceptDrops(True)
        self._build_toolbar()
        self._build_body()
        self.log_scale.setChecked(self.settings.value(LOG_SCALE_SETTING, "false") == "true")
        self._set_choices(self._saved_choices())
        self._apply_theme(current_theme())
        QGuiApplication.styleHints().colorSchemeChanged.connect(self._color_scheme_changed)

    # ---------------------------------------------------------------- layout

    def _build_toolbar(self) -> None:
        toolbar = QToolBar("Main")
        toolbar.setMovable(False)
        self.addToolBar(toolbar)
        open_action = QAction("Open…", self)
        open_action.setShortcut(QKeySequence(QKeySequence.StandardKey.Open))
        open_action.triggered.connect(self.choose_files)
        toolbar.addAction(open_action)
        toolbar.widgetForAction(open_action).setObjectName("primary")
        self.export_action.setShortcut(QKeySequence(QKeySequence.StandardKey.Save))
        self.export_action.setEnabled(False)
        self.export_action.triggered.connect(self.choose_export)
        toolbar.addAction(self.export_action)
        toolbar.addSeparator()
        toolbar.addWidget(QLabel(" Workload "))
        toolbar.addWidget(self.workload_choice)
        self.workload_choice.activated.connect(self._workload_chosen)
        toolbar.addWidget(QLabel(" JVM run "))
        toolbar.addWidget(self.run_choice)
        self.run_choice.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self.run_choice.setEnabled(False)
        self.run_choice.activated.connect(self._run_chosen)
        toolbar.addWidget(QLabel("  Timeline shows "))
        self.preset_choice.addItems([*PRESETS, CUSTOM_PRESET])
        self.preset_choice.activated.connect(self._preset_chosen)
        toolbar.addWidget(self.preset_choice)
        toolbar.addSeparator()
        reset_action = QAction("Reset zoom", self)
        reset_action.setShortcut(QKeySequence("Ctrl+0"))
        reset_action.triggered.connect(self.timeline.reset_zoom)
        toolbar.addAction(reset_action)
        self.analyze_range_action.triggered.connect(self.analyze_visible_range)
        toolbar.addAction(self.analyze_range_action)
        self.whole_log_action.triggered.connect(self.show_whole_log)
        toolbar.addAction(self.whole_log_action)
        self.timeline.range_changed.connect(self._update_range_actions)
        self._update_range_actions()

    def _build_body(self) -> None:
        self.message.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.message.setWordWrap(True)
        self.message.setTextFormat(Qt.TextFormat.PlainText)
        self.headline.setTextFormat(Qt.TextFormat.PlainText)
        self.readout.setTextFormat(Qt.TextFormat.PlainText)
        self.readout.setMinimumHeight(self.readout.fontMetrics().height() + 12)
        self.headline.setObjectName("headline")
        self.readout.setObjectName("readout")
        self.message.setObjectName("welcome")
        self.status.setObjectName("status")
        self.timeline.pause_described.connect(self.readout.setText)

        plot_side, plot_layout = card()
        plot_layout.addWidget(self.timeline, 1)
        plot_layout.addWidget(self.readout)

        timeline_page = QWidget()
        page_layout = QHBoxLayout(timeline_page)
        page_layout.setContentsMargins(0, 0, 0, 0)
        page_layout.setSpacing(12)
        page_layout.addWidget(self._build_choices())
        page_layout.addWidget(plot_side, 1)
        self.tabs.addTab(timeline_page, TIMELINE_TAB)
        for page, title in (
            (self.summary_page, "Summary"),
            (self.pauses_page, "Pauses"),
            (self.causes_page, "Causes"),
            (self.memory_page, "Memory"),
            (self.events_page, "Events"),
        ):
            frame, frame_layout = card(margin=4)
            frame_layout.addWidget(page)
            self.tabs.addTab(frame, title)
        self.events_page.pause_chosen.connect(self._show_pause)
        self.tabs.setDocumentMode(True)
        self.tabs.tabBar().setDrawBase(False)
        analysis_page = QWidget()
        analysis_page.setObjectName("analysis")
        analysis_layout = QVBoxLayout(analysis_page)
        analysis_layout.setContentsMargins(16, 8, 16, 16)
        analysis_layout.setSpacing(10)
        heading = QHBoxLayout()
        heading.setSpacing(12)
        heading.addWidget(self.status)
        heading.addWidget(self.headline, 1)
        analysis_layout.addLayout(heading)
        analysis_layout.addWidget(self.tabs, 1)
        self._pages.addWidget(self._build_welcome())
        self._pages.addWidget(analysis_page)
        self.setCentralWidget(self._pages)

    def _build_welcome(self) -> QWidget:
        page = QWidget()
        page_layout = QVBoxLayout(page)
        page_layout.setContentsMargins(48, 32, 48, 48)
        area = QFrame()
        area.setObjectName("dropArea")
        layout = QVBoxLayout(area)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(20)
        self.open_button.setObjectName("primary")
        self.open_button.clicked.connect(self.choose_files)
        layout.addStretch(1)
        layout.addWidget(self.message)
        layout.addWidget(self.open_button, 0, Qt.AlignmentFlag.AlignHCenter)
        layout.addStretch(1)
        page_layout.addWidget(area)
        return page

    def _build_choices(self) -> QWidget:
        content = QWidget()
        content.setObjectName("choices")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 0, 4, 0)
        layout.setSpacing(10)
        for title, keys in CHOICE_GROUPS:
            group, group_layout = card(margin=12)
            group_layout.setSpacing(1)
            heading = QLabel(title)
            heading.setObjectName("groupTitle")
            group_layout.addWidget(heading)
            for key in keys:
                checkbox = Switch(key)
                checkbox.toggled.connect(self._choice_toggled)
                self.checkboxes[key] = checkbox
                group_layout.addWidget(checkbox)
            if title == "Pauses":
                self.log_scale.toggled.connect(self._log_scale_toggled)
                group_layout.addWidget(self.log_scale)
            layout.addWidget(group)
        layout.addStretch(1)
        self.checkboxes[FULL_GC_KEY].setText("Full GC lines")
        self.checkboxes[CYCLES_KEY].setText("Concurrent cycles")
        self.checkboxes[RESTART_KEY].setText("JVM restarts")
        area = QScrollArea()
        area.setWidget(content)
        area.setWidgetResizable(True)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        area.setFixedWidth(270)
        return area

    # ---------------------------------------------------------------- choices

    def _saved_choices(self) -> frozenset[str]:
        text = self.settings.value(SHOWN_SETTING)
        if not isinstance(text, str):
            return PRESETS[OVERVIEW]
        try:
            saved: object = json.loads(text)
        except ValueError:
            return PRESETS[OVERVIEW]
        if not isinstance(saved, list):
            return PRESETS[OVERVIEW]
        return frozenset(str(key) for key in cast("list[object]", saved)) & ALL_KEYS

    def chosen_keys(self) -> frozenset[str]:
        """Every ticked box, including those this log has no data for."""
        return frozenset(key for key, box in self.checkboxes.items() if box.isChecked())

    def _set_choices(self, keys: frozenset[str]) -> None:
        self._changing_choices = True
        try:
            for key, checkbox in self.checkboxes.items():
                checkbox.setChecked(key in keys)
        finally:
            self._changing_choices = False
        self._choices_changed()

    @Slot()
    def _choice_toggled(self) -> None:
        if not self._changing_choices:
            self._choices_changed()

    def _choices_changed(self) -> None:
        keys = self.chosen_keys()
        name = next((name for name, preset in PRESETS.items() if preset == keys), CUSTOM_PRESET)
        self.preset_choice.setCurrentText(name)
        self.settings.setValue(SHOWN_SETTING, json.dumps(sorted(keys)))
        self.timeline.set_shown(keys)

    @Slot()
    def _preset_chosen(self) -> None:
        preset = PRESETS.get(self.preset_choice.currentText())
        if preset is not None:
            self._set_choices(preset)

    @Slot(bool)
    def _log_scale_toggled(self, enabled: bool) -> None:
        self.settings.setValue(LOG_SCALE_SETTING, "true" if enabled else "false")
        self.timeline.set_log_pauses(enabled)

    def _label_choices(self, data: TimelineData) -> None:
        """Name, color and enable each checkbox for the log on screen."""
        for key, checkbox in self.checkboxes.items():
            series = data.series.get(key)
            if series is not None:
                checkbox.setText(series.label)
                reason = series.unavailable_reason
            elif key == CYCLES_KEY:
                reason = data.cycles_unavailable_reason
            elif key == RESTART_KEY:
                reason = data.restarts_unavailable_reason
            else:
                reason = data.series["pause_Full"].unavailable_reason
            checkbox.setEnabled(reason is None)
            checkbox.setToolTip(reason or "")

    # ---------------------------------------------------------------- opening logs

    @Slot()
    def choose_files(self) -> None:
        """Ask for one or more log files (rotated files belong together)."""
        names, _ = QFileDialog.getOpenFileNames(self, "Open GC logs", "", "All files (*)")
        if names:
            self.open_logs([Path(name) for name in names])

    def open_logs(
        self, paths: list[Path], segment: str = "latest", time_range: TimeRange | None = None
    ) -> None:
        """Analyze ``paths``, or one time range of them, in the background and show the result."""
        self._request += 1
        self._paths = paths
        self._requested_segment = segment
        self._requested_range = time_range
        self._loading = True
        if time_range is None:
            self._whole_log = None
        self.export_action.setEnabled(False)
        self.run_choice.setEnabled(False)
        self.workload_choice.setEnabled(False)
        self.analyze_range_action.setEnabled(False)
        self.whole_log_action.setEnabled(False)
        signature = _paths_signature(paths)
        cached = (
            self._cached_files[1]
            if self._cached_files is not None
            and signature is not None
            and self._cached_files[0] == signature
            else None
        )
        task = AnalysisTask(
            self._request,
            paths,
            segment,
            time_range,
            self.workload_choice.currentText(),
            loaded_files=cached,
            signature=signature,
        )
        task.signals.finished.connect(self._show_analysis)
        task.signals.failed.connect(self._show_failure)
        self._tasks[self._request] = task
        part = f"{time_range.describe()} of " if time_range is not None else ""
        self.message.setText(f"Reading {part}{', '.join(path.name for path in paths)}…")
        self._pages.setCurrentIndex(0)
        QThreadPool.globalInstance().start(task)

    @Slot(int, object)
    def _show_analysis(self, request: int, loaded: LoadedAnalysis) -> None:
        self._tasks.pop(request, None)
        if request != self._request:
            return  # another log was opened in the meantime
        self._loading = False
        self.workload_choice.setEnabled(True)
        if loaded.signature is not None:
            self._cached_files = (loaded.signature, loaded.files)
        self._selected_segment = self._requested_segment
        self._time_range = self._requested_range
        if self._time_range is None:
            self._whole_log = loaded
        self._present(loaded)

    @Slot()
    def _update_range_actions(self) -> None:
        """Offer the range analysis only when it would do something, and say why it cannot."""
        if self._loading or self.report is None:
            self.whole_log_action.setEnabled(False)
            self.analyze_range_action.setEnabled(False)
            return
        data = self.timeline.data
        self.whole_log_action.setEnabled(
            self._time_range is not None and self._whole_log is not None
        )
        if data is not None and not data.wall_clock:
            self.analyze_range_action.setEnabled(False)
            self.analyze_range_action.setToolTip("This log has no dates to select a range by")
            return
        self.analyze_range_action.setEnabled(self.timeline.zoomed_range() is not None)
        self.analyze_range_action.setToolTip(
            "Findings and figures for only the time on screen. Zoom in on the timeline first"
        )

    @Slot()
    def analyze_visible_range(self) -> None:
        """Analyze only the part of the log the timeline shows."""
        data, visible = self.timeline.data, self.timeline.zoomed_range()
        if data is None or visible is None or not data.wall_clock:
            return
        time_range = TimeRange.around(*visible, data.utc_offset_at(visible[0]))
        self.open_logs(self._paths, str(self.run_choice.currentData()), time_range)

    @Slot()
    def show_whole_log(self) -> None:
        """Go back from a time range to the whole log, still zoomed to that range."""
        if self._whole_log is None or self._time_range is None:
            return
        left = self._time_range
        self._time_range = None
        self._present(self._whole_log)
        self.timeline.set_visible_range(left.start, left.end)

    def _present(self, loaded: LoadedAnalysis) -> None:
        """Fill the window with one analysis."""
        self._label_choices(loaded.data)
        self._list_runs(loaded.report.result, loaded.data)
        self.readout.setText("Move over the timeline to read a pause. Scroll to zoom, drag to pan.")
        headline = describe_analysis(loaded.report.result, loaded.data)
        if self._time_range is not None:
            headline = f"Only {self._time_range.describe()}  ·  {headline}"
        self.headline.setText(headline)
        self.setWindowTitle(f"{', '.join(path.name for path in self._paths)} - gc-analyze")
        self._pages.setCurrentIndex(1)
        self.timeline.set_data(loaded.data)
        self.report = loaded.report
        self._fill_tabs(loaded.report)
        self.export_action.setEnabled(True)
        status = report_status(
            loaded.report.findings, loaded.report.result.coverage.unparsed_percentage
        )
        self.status.setText(STATUS_TEXT[status])
        self.status.setProperty("status", status)
        self.status.style().polish(self.status)  # style sheet rules depend on the property
        self._update_range_actions()
        self.analysis_shown.emit()

    @Slot(int, str)
    def _show_failure(self, request: int, text: str) -> None:
        self._tasks.pop(request, None)
        if request != self._request:
            return
        self._loading = False
        self.workload_choice.setEnabled(True)
        if self._requested_range is not None and self.report is not None:
            self._requested_range = self._time_range
            self._pages.setCurrentIndex(1)
            self.export_action.setEnabled(True)
            self.run_choice.setEnabled(self.run_choice.count() > 1)
            self._update_range_actions()
            self.readout.setText(f"Could not analyze this range: {text}")
            self.analysis_failed.emit(text)
            return
        self.report = None
        self._time_range = None
        self._requested_range = None
        self._whole_log = None
        self.timeline.set_data(None)
        self.run_choice.clear()
        self.run_choice.setEnabled(False)
        self.export_action.setEnabled(False)
        self._update_range_actions()
        self.message.setText(f"Could not analyze this log.\n\n{text}\n\n{WELCOME_TEXT}")
        self.setWindowTitle("gc-analyze")
        self.analysis_failed.emit(text)

    def _fill_tabs(self, report: AnalysisReport) -> None:
        theme = self.timeline.theme
        self.summary_page.show_report(report, theme)
        self.pauses_page.show_report(report, theme)
        self.causes_page.show_report(report, theme)
        self.memory_page.show_report(report, theme)
        self.events_page.show_report(report, theme)

    @Slot(object)
    def _show_pause(self, event: GCEvent) -> None:
        self.tabs.setCurrentIndex(0)
        self.timeline.show_pause(event)

    # ---------------------------------------------------------------- export

    @Slot()
    def choose_export(self) -> None:
        """Ask where to save the report, and in which format."""
        name, chosen = QFileDialog.getSaveFileName(
            self, "Export report", "gc-report.html", ";;".join(EXPORT_SUFFIXES)
        )
        if not name:
            return
        path = Path(name)
        expected_suffix = EXPORT_SUFFIXES.get(chosen)
        allowed = (".html", ".htm") if expected_suffix == ".html" else (expected_suffix,)
        if (
            expected_suffix
            and path.suffix.lower() not in allowed
            and (not path.suffix or path.suffix.lower() in {".html", ".htm", ".md", ".json"})
        ):
            path = path.with_suffix(expected_suffix)
        fmt = (
            "html"
            if chosen in (HTML_FILES, HTML_NO_NAMES_FILES)
            else "json"
            if chosen == JSON_FILES
            else "md"
            if chosen == MARKDOWN_FILES
            else None
        )
        try:
            self.export_report(path, hide_log_names=chosen == HTML_NO_NAMES_FILES, fmt=fmt)
        except OSError as exc:
            QMessageBox.warning(self, "Export report", str(exc))

    def export_report(
        self, path: Path, *, hide_log_names: bool = False, fmt: str | None = None
    ) -> None:
        """Write the report on screen, in ``fmt`` or the format the file name asks for."""
        if self.report is None:
            return
        resolved = fmt or (
            "html"
            if path.suffix.lower() in {".html", ".htm"}
            else "json"
            if path.suffix.lower() == ".json"
            else "md"
        )
        match resolved:
            case "html":
                text = self.report.html(hide_log_names=hide_log_names)
            case "json":
                text = self.report.json()
            case _:
                text = self.report.markdown()
        write_text_atomic(path, text)

    def _list_runs(self, result: AnalysisResult, data: TimelineData) -> None:
        shown = {event.segment for event in data.events}
        self.run_choice.clear()
        for run in result.segments:
            self.run_choice.addItem(f"{run.index} ({run.events:,} pauses)", str(run.index))
        # Runs that only have uptime all start at zero, so they cannot share one time axis
        can_all = len(result.segments) > 1 and all(run.wall_clock for run in result.segments)
        if can_all:
            self.run_choice.addItem("All runs", "all")
        if can_all and (self._selected_segment == "all" or len(shown) > 1):
            current = "all"
        else:
            current = str(next(iter(shown)))
        self.run_choice.setCurrentIndex(self.run_choice.findData(current))
        self.run_choice.setEnabled(self.run_choice.count() > 1)

    @Slot()
    def _workload_chosen(self) -> None:
        # Rebuild the whole run so leaving a zoomed range cannot restore stale limits.
        if self._paths and not self._loading:
            self.open_logs(self._paths, segment=str(self.run_choice.currentData() or "latest"))

    @Slot()
    def _run_chosen(self) -> None:
        if self._paths and not self._loading:
            self.open_logs(self._paths, segment=str(self.run_choice.currentData()))

    # ---------------------------------------------------------------- window events

    @Slot()
    def _color_scheme_changed(self) -> None:
        self._apply_theme(current_theme())
        self.timeline.set_theme(current_theme())
        if self.report is not None:
            pause_kind = self.pauses_page.kind.currentText()
            pause_width = self.pauses_page.range_ms.value()
            event_kind = self.events_page.kind.currentText()
            self._fill_tabs(self.report)
            if self.pauses_page.kind.findText(pause_kind) >= 0:
                self.pauses_page.kind.setCurrentText(pause_kind)
                self.pauses_page.range_ms.setValue(pause_width)
            if self.events_page.kind.findText(event_kind) >= 0:
                self.events_page.kind.setCurrentText(event_kind)
                self.events_page.kind.activated.emit(self.events_page.kind.currentIndex())

    @override
    def closeEvent(self, event: QCloseEvent) -> None:
        self._request += 1
        QThreadPool.globalInstance().waitForDone()
        super().closeEvent(event)

    def _apply_theme(self, theme: Theme) -> None:
        self.setStyleSheet(style_sheet(theme))
        for key, checkbox in self.checkboxes.items():
            checkbox.set_colors(theme.series[key], theme)
        self.log_scale.set_colors(theme.muted_text, theme)

    @override
    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()

    @override
    def dropEvent(self, event: QDropEvent) -> None:
        paths = [Path(url.toLocalFile()) for url in event.mimeData().urls() if url.isLocalFile()]
        if paths:
            event.acceptProposedAction()
            self.open_logs(paths)


def describe_analysis(result: AnalysisResult, data: TimelineData) -> str:
    """Collector, pauses, span and overhead, plus how much of the log was not understood."""
    summary = result.summary
    span_seconds = (
        summary.runtime_seconds if summary.runtime_seconds > 0 else (data.end - data.start)
    )
    parts = [
        result.gc_type,
        f"{summary.total_event_count:,} pauses in {format_duration(span_seconds)}",
        f"longest {format_duration(summary.overall_pauses.maximum)}",
    ]
    if summary.overhead_measured:
        parts.append(f"paused {summary.gc_overhead_pct:.2f}% of the time")
        if not summary.overhead_assessed:
            parts.append("limited observation")
    if count := len(result.restarts):
        parts.append(f"{count:,} JVM restart{'s' if count > 1 else ''}")
    missed = result.coverage.candidate_lines - result.coverage.parsed_candidate_lines
    if missed:
        parts.append(f"{missed:,} GC line{'s' if missed > 1 else ''} not understood")
    return "  ·  ".join(parts)
