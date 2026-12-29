"""One report object per run; every output format is rendered from it.

``build_report`` turns an ``AnalysisResult`` into an ``AnalysisReport``: the findings, the
report sections and the machine-readable ``ReportDocument``. The terminal (Rich), Markdown,
brief Markdown and JSON outputs and the exit code all come from that one object, so they
cannot disagree.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel

from . import __version__
from .findings import Status, build_diagnosis, build_findings, report_status
from .html_report import clean_section, log_name_cleaner, render_html
from .markdown import render_brief_markdown, render_markdown
from .models import (
    CandidateCoverage,
    FileCoverage,
    Finding,
    GCSummary,
    JVMRestart,
    SegmentInfo,
    Story,
)
from .pipeline import AnalysisResult
from .report import KpiCard, ReportContext, Section, build_kpi_cards, build_sections
from .story import build_story

REPORT_SCHEMA_VERSION = 3


class ReportDocument(BaseModel):
    """The report as data (``--json``): conclusions first, then the figures behind them.

    Every percentage in ``summary`` sits next to the field that names its denominator
    (``heap.max_heap_source``, ``old_pct_basis``, ``floor_trend.capacity_source``, ...).
    """

    schema_version: int = REPORT_SCHEMA_VERSION
    tool: Literal["gc-analyze"] = "gc-analyze"
    version: str = __version__
    inputs: list[str]
    gc_type: str
    segment_label: str
    window_label: str | None
    status: Status
    exit_code: int
    diagnosis: str
    story: Story | None  # linked findings, when the log shows a chain
    findings: list[Finding]
    summary: GCSummary
    comparison_label: str
    comparison: GCSummary | None
    segments: list[SegmentInfo]
    restarts: list[JVMRestart]
    coverage: CandidateCoverage
    file_coverages: list[FileCoverage]


# Exit codes follow the monitoring-plugin convention (OK, WARNING, CRITICAL, UNKNOWN), so a
# monitoring system can run the command as a check
EXIT_OK = 0
EXIT_WARNING = 1  # warning findings, or too many GC lines not understood
EXIT_CRITICAL = 2  # critical findings
EXIT_CANNOT_ANALYZE = 3  # usage error, unreadable or unsupported log, failed output


def exit_code(findings: list[Finding], unparsed_pct: float) -> int:
    """EXIT_OK, EXIT_WARNING or EXIT_CRITICAL for a completed analysis.

    The same findings the report lists decide the code: informational findings do not count.
    """
    status = report_status(findings, unparsed_pct)
    if status == "critical":
        return EXIT_CRITICAL
    if status == "warning":
        return EXIT_WARNING
    return EXIT_OK


@dataclass
class AnalysisReport:
    """Everything one run concludes, ready to render in any format."""

    result: AnalysisResult
    findings: list[Finding]
    sections: list[Section]
    kpi_cards: list[KpiCard] = field(default_factory=list[KpiCard])
    diagnosis: str | None = None
    story: Story | None = None
    _story_computed: bool = False

    @property
    def exit_code(self) -> int:
        """Process exit code for these findings and this parse coverage."""
        return exit_code(self.findings, self.result.coverage.unparsed_percentage)

    def document(self) -> ReportDocument:
        """The report as data."""
        result = self.result
        status = report_status(self.findings, result.coverage.unparsed_percentage)
        diagnosis = (
            self.diagnosis
            if self.diagnosis is not None
            else build_diagnosis(result.summary, self.findings, result.coverage)
        )
        story = (
            self.story
            if self._story_computed
            else build_story(result.summary, self.findings, result.events)
        )
        return ReportDocument(
            inputs=[str(loaded.path) for loaded in result.files],
            gc_type=result.gc_type,
            segment_label=result.segment_label,
            window_label=result.window_label,
            status=status,
            exit_code=self.exit_code,
            diagnosis=diagnosis,
            story=story,
            findings=self.findings,
            summary=result.summary,
            comparison_label=result.comparison_label,
            comparison=result.comparison,
            segments=result.segments,
            restarts=result.restarts,
            coverage=result.coverage,
            file_coverages=result.file_coverages,
        )

    def json(self) -> str:
        """``document()`` as indented JSON (deterministic: no generation time)."""
        return self.document().model_dump_json(indent=2) + "\n"

    def markdown(self, *, brief: bool = False) -> str:
        """The full or brief Markdown report, with log file names but not their folders."""
        render = render_brief_markdown if brief else render_markdown
        clean = log_name_cleaner(
            [loaded.path for loaded in self.result.files], hide_log_names=False
        )
        return render([clean_section(section, clean) for section in self.sections])

    def html(self, *, hide_log_names: bool = False) -> str:
        """The full report with a timeline picture, as one self-contained web page."""
        return render_html(
            self.result,
            self.findings,
            self.sections,
            kpi_cards=self.kpi_cards,
            hide_log_names=hide_log_names,
        )


def build_report(result: AnalysisResult) -> AnalysisReport:
    """Findings and report sections for ``result``."""
    summary = result.summary
    findings = build_findings(summary, result.gc_type, result.events, result.coverage)
    context = ReportContext(
        summary=summary,
        gc_type=result.gc_type,
        events=result.events,
        coverage=result.coverage,
        file_coverages=result.file_coverages,
        segments=result.segments,
        restarts=result.restarts,
        segment_label=result.segment_label,
        window_label=result.window_label,
        comparison=result.comparison,
        comparison_label=result.comparison_label,
        inputs=[str(loaded.path) for loaded in result.files],
        findings=findings,
    )
    story = build_story(summary, findings, result.events)
    diagnosis = build_diagnosis(summary, findings, result.coverage)
    return AnalysisReport(
        result=result,
        findings=findings,
        sections=build_sections(context),
        kpi_cards=build_kpi_cards(context),
        diagnosis=diagnosis,
        story=story,
        _story_computed=True,
    )
