"""The main window: open a log, choose what to draw, read the timeline."""

from __future__ import annotations

import json
import math
import threading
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
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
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
from ..jvm_config import parse_size_argument
from ..models import DiagnosticThresholds, GCEvent, SideRecord
from ..outputs import AnalysisReport, build_report
from ..pipeline import AnalysisResult, analyze_loaded, load_files, parse_time_option
from ..report import format_status_pill
from ..segments import LoadedFile
from .choices import (
    ALL_KEYS,
    CHANGE_KEY,
    CHOICE_GROUPS,
    CYCLES_KEY,
    DARK,
    FAILURE_KEY,
    FULL_GC_KEY,
    LIGHT,
    OVERVIEW,
    PRESETS,
    RESTART_KEY,
    THRESHOLD_KEY,
    Theme,
)
from .pages import (
    CausesPage,
    EventsPage,
    LogContextTask,
    MemoryPage,
    PausesPage,
    SummaryPage,
    should_load_context_async,
)
from .series import TimelineData, build_timeline_data
from .style import ChoiceBox, Switch, style_sheet
from .tables import (
    format_event_details,
    format_safepoint_details,
    read_event_log_context,
    read_log_context_at,
)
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


@dataclass(frozen=True, slots=True)
class AnalysisSettings:
    """Optional accuracy overrides mirroring CLI flags (--max-heap, --jvm-start, SLA limits)."""

    max_heap_text: str = ""
    jvm_start_text: str = ""
    pause_warning_ms: str = ""
    pause_critical_ms: str = ""
    heap_warning_pct: str = ""
    heap_critical_pct: str = ""

    def has_overrides(self) -> bool:
        """True when any override is set."""
        return any(
            (
                self.max_heap_text.strip(),
                self.jvm_start_text.strip(),
                self.pause_warning_ms.strip(),
                self.pause_critical_ms.strip(),
                self.heap_warning_pct.strip(),
                self.heap_critical_pct.strip(),
            )
        )

    def resolve(self, workload: str) -> tuple[int | None, datetime | None, DiagnosticThresholds]:
        """Validate and parse into ``(max_heap_bytes, jvm_start, thresholds)``."""
        max_heap_bytes = (
            parse_size_argument(self.max_heap_text.strip()) if self.max_heap_text.strip() else None
        )
        jvm_start = (
            parse_time_option(self.jvm_start_text.strip(), "JVM start", None)
            if self.jvm_start_text.strip()
            else None
        )
        policy = DiagnosticThresholds.for_workload(workload)
        updates: dict[str, float] = {}
        for field_name, raw, scale, label in (
            (
                "longest_pause_warning_seconds",
                self.pause_warning_ms,
                1000.0,
                "Single pause warning",
            ),
            (
                "longest_pause_critical_seconds",
                self.pause_critical_ms,
                1000.0,
                "Single pause critical",
            ),
            ("heap_warning_percentage", self.heap_warning_pct, 1.0, "Heap warning %"),
            ("heap_critical_percentage", self.heap_critical_pct, 1.0, "Heap critical %"),
        ):
            text = raw.strip()
            if not text:
                continue
            try:
                value = float(text)
            except ValueError as exc:
                raise ValueError(f"{label} must be a number") from exc
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{label} must be positive")
            if scale == 1.0 and value > 100:
                raise ValueError(f"{label} must be at most 100")
            updates[field_name] = value / scale
        thresholds = policy.model_copy(update=updates)
        if thresholds.longest_pause_warning_seconds >= thresholds.longest_pause_critical_seconds:
            raise ValueError("Single pause warning limit must be below the critical limit")
        if thresholds.heap_warning_percentage >= thresholds.heap_critical_percentage:
            raise ValueError("Heap warning % must be below heap critical %")
        return max_heap_bytes, jvm_start, thresholds


class AnalysisSettingsDialog(QDialog):
    """Compact dialog exposing CLI accuracy options (--max-heap, --jvm-start, thresholds)."""

    def __init__(
        self, current: AnalysisSettings, workload: str, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self._workload = workload
        self.setWindowTitle("Analysis Settings")
        self.setMinimumWidth(440)
        self.max_heap_input = QLineEdit(current.max_heap_text)
        self.max_heap_input.setPlaceholderText("e.g. 4g or 2048m (blank = read from log)")
        self.jvm_start_input = QLineEdit(current.jvm_start_text)
        self.jvm_start_input.setPlaceholderText("e.g. 2026-11-10T14:00:00-05:00 (uptime-only logs)")
        self.pause_warn_input = QLineEdit(current.pause_warning_ms)
        self.pause_warn_input.setPlaceholderText("blank = workload default")
        self.pause_crit_input = QLineEdit(current.pause_critical_ms)
        self.pause_crit_input.setPlaceholderText("blank = workload default")
        self.heap_warn_input = QLineEdit(current.heap_warning_pct)
        self.heap_warn_input.setPlaceholderText("blank = 80")
        self.heap_crit_input = QLineEdit(current.heap_critical_pct)
        self.heap_crit_input.setPlaceholderText("blank = 95")
        self.error_label = QLabel()
        self.error_label.setWordWrap(True)

        form = QFormLayout()
        form.addRow("Max heap (-Xmx)", self.max_heap_input)
        form.addRow("JVM start time", self.jvm_start_input)
        form.addRow("Single pause warning (ms)", self.pause_warn_input)
        form.addRow("Single pause critical (ms)", self.pause_crit_input)
        form.addRow("Post-GC heap warning (%)", self.heap_warn_input)
        form.addRow("Post-GC heap critical (%)", self.heap_crit_input)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel
            | QDialogButtonBox.StandardButton.RestoreDefaults
        )
        buttons.accepted.connect(self._validate_and_accept)
        buttons.rejected.connect(self.reject)
        restore = buttons.button(QDialogButtonBox.StandardButton.RestoreDefaults)
        restore.clicked.connect(self._clear_all)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.addLayout(form)
        layout.addWidget(self.error_label)
        layout.addWidget(buttons)

    def _clear_all(self) -> None:
        for field in (
            self.max_heap_input,
            self.jvm_start_input,
            self.pause_warn_input,
            self.pause_crit_input,
            self.heap_warn_input,
            self.heap_crit_input,
        ):
            field.clear()
        self.error_label.clear()

    def values(self) -> AnalysisSettings:
        """Current form values."""
        return AnalysisSettings(
            max_heap_text=self.max_heap_input.text().strip(),
            jvm_start_text=self.jvm_start_input.text().strip(),
            pause_warning_ms=self.pause_warn_input.text().strip(),
            pause_critical_ms=self.pause_crit_input.text().strip(),
            heap_warning_pct=self.heap_warn_input.text().strip(),
            heap_critical_pct=self.heap_crit_input.text().strip(),
        )

    @Slot()
    def _validate_and_accept(self) -> None:
        try:
            self.values().resolve(self._workload)
        except ValueError as exc:
            self.error_label.setText(str(exc))
            return
        self.accept()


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
    jvm_start_key: str = ""


@dataclass(frozen=True, slots=True)
class TimeRange:
    """Part of a log, in seconds since the Unix epoch (whole seconds for spans >= 2 s)."""

    start: float
    end: float
    zone: timezone
    end_zone: timezone | None = None

    @classmethod
    def around(
        cls,
        low: float,
        high: float,
        utc_offset_seconds: float,
        end_utc_offset_seconds: float | None = None,
    ) -> TimeRange:
        """Whole seconds containing ``low``..``high`` for multi-second spans, else exact ms."""
        zone = timezone(timedelta(seconds=utc_offset_seconds)) if utc_offset_seconds else UTC
        end_offset = (
            utc_offset_seconds if end_utc_offset_seconds is None else end_utc_offset_seconds
        )
        end_zone = timezone(timedelta(seconds=end_offset)) if end_offset else UTC
        if high - low < 2.0:
            start_s = math.floor(low * 1000) / 1000.0
            end_s = math.ceil(high * 1000) / 1000.0
            if end_s <= start_s:
                end_s = start_s + 0.001
            return cls(start_s, end_s, zone, end_zone)
        return cls(float(math.floor(low)), float(math.ceil(high)), zone, end_zone)

    def times(self) -> tuple[datetime, datetime]:
        """Start and end in the log's time zone(s)."""
        return (
            datetime.fromtimestamp(self.start, self.zone),
            datetime.fromtimestamp(self.end, self.end_zone or self.zone),
        )

    def describe(self) -> str:
        """'2026-01-07 09:20:00 to 2026-01-07 10:15:00' (includes ms for sub-second spans)."""
        start_dt, end_dt = self.times()
        if start_dt.microsecond or end_dt.microsecond:
            return " to ".join(
                f"{moment:%Y-%m-%d %H:%M:%S}.{moment.microsecond // 1000:03d}"
                for moment in (start_dt, end_dt)
            )
        return " to ".join(f"{moment:%Y-%m-%d %H:%M:%S}" for moment in (start_dt, end_dt))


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
        analysis_settings: AnalysisSettings | None = None,
        loaded_files: list[LoadedFile] | None = None,
        signature: PathsSignature | None = None,
    ) -> None:
        super().__init__()
        self.setAutoDelete(False)  # the window holds it until its result has been delivered
        self.signals = AnalysisSignals()
        self._request, self._paths, self._segment = request, paths, segment
        self._time_range = time_range
        self._workload = workload
        self._settings = analysis_settings or AnalysisSettings()
        self._loaded_files = loaded_files
        self._signature = signature
        self._cancelled = threading.Event()

    def cancel(self) -> None:
        """Request early abort when superseded or when the window closes."""
        self._cancelled.set()

    @override
    def run(self) -> None:
        if self._cancelled.is_set():
            return
        try:
            max_heap_bytes, jvm_start, thresholds = self._settings.resolve(self._workload)
            start = end = None
            if self._time_range is not None:
                start, end = (moment.isoformat() for moment in self._time_range.times())
            files = (
                self._loaded_files
                if self._loaded_files is not None
                else load_files(self._paths, jvm_start=jvm_start)
            )
            if self._cancelled.is_set():
                return
            result = analyze_loaded(
                files,
                segment=self._segment,
                start=start,
                end=end,
                thresholds=thresholds,
                max_heap_bytes=max_heap_bytes,
            )
            if self._cancelled.is_set():
                return
            if not result.events:
                raise ValueError("No GC pauses in this range")
            loaded = LoadedAnalysis(
                build_report(result),
                build_timeline_data(result),
                files,
                self._signature if self._signature is not None else _paths_signature(self._paths),
                self._settings.jvm_start_text,
            )
        except (ValueError, OSError) as exc:
            if not self._cancelled.is_set():
                self.signals.failed.emit(self._request, str(exc))
        except Exception as exc:  # a worker must report every failure or the window waits on
            if not self._cancelled.is_set():
                self.signals.failed.emit(self._request, f"Unexpected {type(exc).__name__}: {exc}")
        else:
            if not self._cancelled.is_set():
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
        self.selection_readout = QLabel()
        self.inspector_frame = QFrame()
        self.inspector_details = QLabel()
        self.inspector_log = QPlainTextEdit()
        self.message = QLabel(WELCOME_TEXT)
        self.open_button = QPushButton("Open a log…")
        self.summary_page = SummaryPage()
        self.pauses_page = PausesPage()
        self.causes_page = CausesPage()
        self.memory_page = MemoryPage()
        self.events_page = EventsPage()
        self.tabs = QTabWidget()
        self.export_action = QAction("Export…", self)
        self.settings_action = QAction("Settings…", self)
        self.select_range_action = QAction("Select range", self)
        self.analyze_range_action = QAction("Analyze range", self)
        self.whole_log_action = QAction("Whole log", self)
        self.report: AnalysisReport | None = None
        self._analysis_settings = AnalysisSettings()
        self._pages = QStackedWidget()
        self._paths: list[Path] = []
        self._request = 0
        self._selected_segment = "latest"
        self._requested_segment = "latest"
        self._loading = False
        self._time_range: TimeRange | None = None  # part of the log being shown, None for all
        self._requested_range: TimeRange | None = None
        self._whole_log: LoadedAnalysis | None = None  # to go back to without reading it again
        self._cached_files: tuple[PathsSignature, str, list[LoadedFile]] | None = None
        self._tasks: dict[int, AnalysisTask] = {}
        self._log_request = 0
        self._log_tasks: dict[int, LogContextTask] = {}
        self._current_workload = "server"
        self._changing_choices = False

        self.setWindowTitle("gc-analyze")
        self.resize(1320, 860)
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
        self.settings_action.setToolTip("Set max heap (-Xmx), JVM start time, or custom SLA limits")
        self.settings_action.triggered.connect(self.edit_settings)
        toolbar.addAction(self.settings_action)
        toolbar.addSeparator()
        toolbar.addWidget(QLabel(" Workload "))
        toolbar.addWidget(self.workload_choice)
        self.workload_choice.activated.connect(self._workload_chosen)
        toolbar.addWidget(QLabel(" Run "))
        toolbar.addWidget(self.run_choice)
        self.run_choice.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self.run_choice.setMinimumContentsLength(10)
        self.run_choice.setEnabled(False)
        self.run_choice.activated.connect(self._run_chosen)
        toolbar.addSeparator()
        reset_action = QAction("Reset zoom", self)
        reset_action.setShortcut(QKeySequence("Ctrl+0"))
        reset_action.triggered.connect(self.timeline.reset_zoom)
        toolbar.addAction(reset_action)
        self.select_range_action.setCheckable(True)
        self.select_range_action.setEnabled(False)
        self.select_range_action.setToolTip("Highlight a time range on the timeline for live stats")
        self.select_range_action.toggled.connect(self._select_range_toggled)
        toolbar.addAction(self.select_range_action)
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
        self.selection_readout.setTextFormat(Qt.TextFormat.PlainText)
        self.selection_readout.setObjectName("hint")
        self.selection_readout.setVisible(False)
        self.headline.setObjectName("headline")
        self.readout.setObjectName("readout")
        self.message.setObjectName("welcome")
        self.status.setObjectName("status")
        self.timeline.pause_described.connect(self.readout.setText)
        self.timeline.pause_selected.connect(self._inspect_pause)
        self.timeline.safepoint_selected.connect(self._inspect_safepoint)
        self.timeline.selection_changed.connect(self._selection_updated)

        self._build_pause_inspector()

        plot_side, plot_layout = card()
        plot_layout.addWidget(self.timeline, 1)
        plot_layout.addWidget(self.selection_readout)
        plot_layout.addWidget(self.readout)
        plot_layout.addWidget(self.inspector_frame)

        timeline_page = QWidget()
        page_layout = QHBoxLayout(timeline_page)
        page_layout.setContentsMargins(0, 0, 0, 0)
        page_layout.setSpacing(12)
        page_layout.addWidget(self._build_choices())
        page_layout.addWidget(plot_side, 1)
        self.tabs.addTab(timeline_page, TIMELINE_TAB)
        for page, title in (
            (self.summary_page, "Overview"),
            (self.pauses_page, "Pauses"),
            (self.causes_page, "Causes"),
            (self.memory_page, "Memory"),
            (self.events_page, "Events"),
        ):
            frame, frame_layout = card(margin=4)
            frame_layout.addWidget(page)
            self.tabs.addTab(frame, title)
        self.events_page.pause_chosen.connect(self._show_pause)
        for report_page in (
            self.summary_page,
            self.pauses_page,
            self.causes_page,
            self.memory_page,
        ):
            report_page.moment_chosen.connect(self._show_moment)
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

    def _build_pause_inspector(self) -> None:
        self.inspector_frame.setObjectName("card")
        self.inspector_frame.setVisible(False)
        self.inspector_details.setWordWrap(True)
        self.inspector_details.setTextFormat(Qt.TextFormat.PlainText)
        self.inspector_details.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.inspector_log.setReadOnly(True)
        self.inspector_log.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.inspector_log.setMaximumHeight(130)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(lambda: self.inspector_frame.setVisible(False))
        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)
        header.addWidget(self.inspector_details, 1)
        header.addWidget(close_btn, 0, Qt.AlignmentFlag.AlignTop)
        layout = QVBoxLayout(self.inspector_frame)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)
        layout.addLayout(header)
        layout.addWidget(self.inspector_log)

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
        preset_card, preset_layout = card(margin=12)
        preset_layout.setSpacing(6)
        preset_title = QLabel("Preset")
        preset_title.setObjectName("groupTitle")
        self.preset_choice.addItems([*PRESETS, CUSTOM_PRESET])
        self.preset_choice.activated.connect(self._preset_chosen)
        preset_layout.addWidget(preset_title)
        preset_layout.addWidget(self.preset_choice)
        layout.addWidget(preset_card)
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
        self.checkboxes[FAILURE_KEY].setText("GC failures")
        self.checkboxes[CYCLES_KEY].setText("Concurrent cycles")
        self.checkboxes[CHANGE_KEY].setText("Detected changes")
        self.checkboxes[THRESHOLD_KEY].setText("Threshold lines")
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

    @Slot(bool)
    def _select_range_toggled(self, enabled: bool) -> None:
        self.timeline.set_select_mode(enabled)

    @Slot(str)
    def _selection_updated(self, text: str) -> None:
        self.selection_readout.setText(text)
        self.selection_readout.setVisible(bool(text))

    def _load_inspector_log(
        self, details: str, source_file: str | None, line_number: int | None
    ) -> None:
        self._log_request += 1
        request = self._log_request
        self.inspector_details.setText(details)
        self.inspector_frame.setVisible(True)
        if should_load_context_async(source_file):
            self.inspector_log.setPlainText("Loading raw GC log lines…")
            task = LogContextTask(request, source_file, line_number)
            task.signals.loaded.connect(self._inspector_log_ready)
            self._log_tasks[request] = task
            QThreadPool.globalInstance().start(task)
        else:
            self.inspector_log.setPlainText(read_log_context_at(source_file, line_number))

    @Slot(int, str)
    def _inspector_log_ready(self, request: int, text: str) -> None:
        self._log_tasks.pop(request, None)
        if request == self._log_request:
            self.inspector_log.setPlainText(text)

    @Slot(object)
    def _inspect_pause(self, event: GCEvent) -> None:
        if not should_load_context_async(event.source_file):
            self._log_request += 1
            self.inspector_details.setText(format_event_details(event))
            self.inspector_log.setPlainText(read_event_log_context(event))
            self.inspector_frame.setVisible(True)
            return
        self._load_inspector_log(format_event_details(event), event.source_file, event.line_number)

    @Slot(object)
    def _inspect_safepoint(self, record: SideRecord) -> None:
        self._load_inspector_log(
            format_safepoint_details(record), record.source_file, record.line_number
        )

    def _label_choices(self, data: TimelineData) -> None:
        """Name, color and enable each checkbox for the log on screen."""
        for key, checkbox in self.checkboxes.items():
            series = data.series.get(key)
            if series is not None:
                checkbox.setText(series.label)
                reason = series.unavailable_reason
            elif key == CYCLES_KEY:
                reason = data.cycles_unavailable_reason
            elif key == FAILURE_KEY:
                reason = data.failures_unavailable_reason
            elif key == CHANGE_KEY:
                reason = data.changes_unavailable_reason
            elif key == THRESHOLD_KEY:
                reason = (
                    None
                    if data.pause_warning_seconds > 0
                    or data.max_gc_pause_seconds is not None
                    or data.ihop_gb is not None
                    else "No pause or heap threshold available"
                )
            elif key == RESTART_KEY:
                reason = data.restarts_unavailable_reason
            else:
                reason = data.series["pause_Full"].unavailable_reason
            checkbox.setEnabled(reason is None)
            checkbox.setToolTip(reason or "")

    # ---------------------------------------------------------------- settings

    @Slot()
    def edit_settings(self) -> None:
        """Configure optional accuracy overrides (--max-heap, --jvm-start, SLA thresholds)."""
        dialog = AnalysisSettingsDialog(
            self._analysis_settings, self.workload_choice.currentText(), self
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        self._analysis_settings = dialog.values()
        self.settings_action.setText(
            "Settings… *" if self._analysis_settings.has_overrides() else "Settings…"
        )
        if self._paths:
            segment = (
                self._requested_segment
                if self._loading
                else str(self.run_choice.currentData() or self._selected_segment or "latest")
            )
            self.open_logs(self._paths, segment=segment)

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
        for pending_task in self._tasks.values():
            pending_task.cancel()
        self._paths = paths
        self._requested_segment = segment
        self._requested_range = time_range
        self._loading = True
        if time_range is None:
            self._whole_log = None
        self.export_action.setEnabled(False)
        self.run_choice.setEnabled(False)
        self.workload_choice.setEnabled(False)
        self.select_range_action.setChecked(False)
        self.select_range_action.setEnabled(False)
        self.analyze_range_action.setEnabled(False)
        self.whole_log_action.setEnabled(False)
        signature = _paths_signature(paths)
        jvm_start_key = self._analysis_settings.jvm_start_text
        cached = (
            self._cached_files[2]
            if self._cached_files is not None
            and signature is not None
            and self._cached_files[0] == signature
            and self._cached_files[1] == jvm_start_key
            else None
        )
        task = AnalysisTask(
            self._request,
            paths,
            segment,
            time_range,
            self.workload_choice.currentText(),
            analysis_settings=self._analysis_settings,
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
            self._cached_files = (loaded.signature, loaded.jvm_start_key, loaded.files)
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
            self.select_range_action.setEnabled(False)
            return
        data = self.timeline.data
        self.select_range_action.setEnabled(data is not None)
        self.whole_log_action.setEnabled(
            self._time_range is not None and self._whole_log is not None
        )
        if data is not None and not data.wall_clock:
            self.analyze_range_action.setEnabled(False)
            self.analyze_range_action.setToolTip(
                "This log has no dates; set JVM start time in Settings… to analyze a range"
            )
            return
        self.analyze_range_action.setEnabled(self.timeline.zoomed_range() is not None)
        self.analyze_range_action.setToolTip(
            "Findings and figures for only the selected or zoomed time range"
        )

    @Slot()
    def analyze_visible_range(self) -> None:
        """Analyze only the selected or visible part of the timeline."""
        data, visible = self.timeline.data, self.timeline.zoomed_range()
        if data is None or visible is None or not data.wall_clock:
            return
        time_range = TimeRange.around(
            *visible,
            data.utc_offset_at(visible[0]),
            data.utc_offset_at(visible[1]),
        )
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
        self.inspector_frame.setVisible(False)
        self.selection_readout.setVisible(False)
        self.select_range_action.setChecked(False)
        self.readout.setText(
            "Hover to read a pause · Click to inspect raw log · Scroll to zoom, drag to pan."
        )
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
        pill = format_status_pill(status, loaded.report.result.summary.observation_confidence)
        self.status.setText(pill)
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

    def _fill_tabs(self, report: AnalysisReport, *, preserve_filters: bool = False) -> None:
        theme = self.timeline.theme
        self.summary_page.show_report(report, theme)
        self.pauses_page.show_report(report, theme)
        self.causes_page.show_report(report, theme)
        self.memory_page.show_report(report, theme)
        self.events_page.show_report(report, theme, preserve_filters=preserve_filters)

    @Slot(object)
    def _show_pause(self, event: GCEvent) -> None:
        self.tabs.setCurrentIndex(0)
        self.timeline.show_pause(event)

    @Slot(float)
    def _show_moment(self, moment: float) -> None:
        self.tabs.setCurrentIndex(0)
        self.timeline.show_moment(moment)

    # ---------------------------------------------------------------- export

    @Slot()
    def choose_export(self) -> None:
        """Ask where to save the report, and in which format."""
        name, chosen = QFileDialog.getSaveFileName(
            self, "Export report", "gc-report.html", ";;".join(EXPORT_SUFFIXES)
        )
        if not name:
            return
        raw_path = Path(name)
        path = raw_path
        expected_suffix = EXPORT_SUFFIXES.get(chosen)
        allowed = (".html", ".htm") if expected_suffix == ".html" else (expected_suffix,)
        if (
            expected_suffix
            and path.suffix.lower() not in allowed
            and (not path.suffix or path.suffix.lower() in {".html", ".htm", ".md", ".json"})
        ):
            path = path.with_suffix(expected_suffix)
        if path != raw_path and path.exists():
            answer = QMessageBox.question(
                self,
                "Export report",
                f"{path.name} already exists. Replace it?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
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
        # Validate against custom threshold overrides before discarding the current report.
        chosen = self.workload_choice.currentText()
        try:
            self._analysis_settings.resolve(chosen)
        except ValueError as exc:
            self.workload_choice.setCurrentText(self._current_workload)
            self.readout.setText(
                f"Cannot switch to {chosen!r} with current Settings overrides: {exc}"
            )
            return
        self._current_workload = chosen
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
        self.select_range_action.blockSignals(True)
        self.select_range_action.setChecked(self.timeline.selected_range() is not None)
        self.select_range_action.blockSignals(False)
        if self.report is not None:
            pause_kind = self.pauses_page.kind.currentText()
            pause_mode = self.pauses_page.bucket_mode.currentText()
            pause_metric = self.pauses_page.metric_choice.currentText()
            pause_width = self.pauses_page.range_ms.value()
            event_kind = self.events_page.kind.currentText()
            event_filter = self.events_page.quick_filter.currentText()
            event_search = self.events_page.search_box.text()
            self._fill_tabs(self.report, preserve_filters=True)
            if self.pauses_page.kind.findText(pause_kind) >= 0:
                self.pauses_page.kind.setCurrentText(pause_kind)
            if self.pauses_page.bucket_mode.findText(pause_mode) >= 0:
                self.pauses_page.bucket_mode.setCurrentText(pause_mode)
            if self.pauses_page.metric_choice.findText(pause_metric) >= 0:
                self.pauses_page.metric_choice.setCurrentText(pause_metric)
            self.pauses_page.range_ms.setValue(pause_width)
            self.pauses_page.apply_mode()
            if self.events_page.kind.findText(event_kind) >= 0:
                self.events_page.kind.setCurrentText(event_kind)
            if self.events_page.quick_filter.findText(event_filter) >= 0:
                self.events_page.quick_filter.setCurrentText(event_filter)
            self.events_page.search_box.setText(event_search)
            self.events_page.apply_filters()

    @override
    def closeEvent(self, event: QCloseEvent) -> None:
        self._request += 1
        self._log_request += 1
        for pending_task in self._tasks.values():
            pending_task.cancel()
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
