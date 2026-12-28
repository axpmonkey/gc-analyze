"""Report sections as HTML for the tabs. The sections are the ones every other output uses."""

from __future__ import annotations

from html import escape

from ..findings import report_status
from ..models import Finding
from ..outputs import AnalysisReport
from ..report import Section, finding_lines

# Which tab shows which report section; anything not named here is on the Summary tab
PAUSE_SECTIONS: tuple[str, ...] = ("pauses", "impact", "violations", "top_pauses")
CAUSE_SECTIONS: tuple[str, ...] = ("full_gc_causes", "causes")
MEMORY_SECTIONS: tuple[str, ...] = (
    *("heap", "leak", "floor", "old_gen", "metaspace"),
    *("allocation", "floors"),
)
ELSEWHERE: frozenset[str] = frozenset({*PAUSE_SECTIONS, *CAUSE_SECTIONS, *MEMORY_SECTIONS})

STATUS_TEXT = {"ok": "✓ No problems found", "warning": "⚠ Warnings", "critical": "✖ Critical"}
SEVERITY_TEXT = {"info": "Info", "warning": "⚠ Warning", "critical": "✖ Critical"}
MUTED = "#808080"


def _text(value: str) -> str:
    return escape(value).replace("\n", "<br>")


def _pairs(rows: list[tuple[str, str]]) -> str:
    cells = "".join(
        f'<tr><td style="color:{MUTED}; padding-right:24px">{_text(label)}</td>'
        f"<td>{_text(value)}</td></tr>"
        for label, value in rows
    )
    return f'<table cellspacing="0" cellpadding="3">{cells}</table>'


def _table(headers: list[str], rows: list[list[str]]) -> str:
    head = "".join(f'<th align="left">{_text(header)}</th>' for header in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_text(cell)}</td>" for cell in row) + "</tr>" for row in rows
    )
    return f'<table cellspacing="0" cellpadding="5"><tr>{head}</tr>{body}</table>'


def _finding(finding: Finding) -> str:
    title = f"<h4>{SEVERITY_TEXT[finding.severity]}: {_text(finding.title)}</h4>"
    return title + _pairs(finding_lines(finding))


def section_html(section: Section) -> str:
    """One report section, title included."""
    if section.kind == "kv":
        body = _pairs(section.rows)
    elif section.kind == "table":
        body = _table(section.headers, section.table_rows)
    elif section.kind == "bullets":
        body = "<ul>" + "".join(f"<li>{_text(item)}</li>" for item in section.items) + "</ul>"
    elif section.kind == "findings" and section.findings:
        body = "".join(_finding(finding) for finding in section.findings)
    else:
        body = f"<p>{_text(section.text)}</p>"
    return f"<h3>{_text(section.title)}</h3>{body}"


def sections_html(report: AnalysisReport, wanted: tuple[str, ...]) -> str:
    """The named sections this report has, in the order named."""
    by_id = {section.id: section for section in report.sections}
    return "".join(section_html(by_id[name]) for name in wanted if name in by_id)


def summary_html(report: AnalysisReport) -> str:
    """Status, then every section that has no tab of its own."""
    status = STATUS_TEXT[report_status(report.findings, report.result.coverage.unparsed_percentage)]
    rest = [section for section in report.sections if section.id not in ELSEWHERE]
    return f"<h2>{status}</h2>" + "".join(section_html(section) for section in rest)
