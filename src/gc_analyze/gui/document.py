"""Report sections as themed HTML for the GUI tabs.

Every section comes from the same ``AnalysisReport`` as CLI, Markdown and HTML exports so
figures never disagree. Timestamps are linked with ``jump://`` URLs so clicking one jumps
directly to that moment on the Timeline.
"""

from __future__ import annotations

import re
from datetime import datetime
from html import escape

from ..findings import report_status
from ..models import Finding
from ..outputs import AnalysisReport
from ..report import (
    STATUS_LABELS,
    KpiCard,
    Section,
    finding_lines,
    format_reference_entries,
    format_status_pill,
)
from .choices import LIGHT, Theme

# Which tab shows which report section; anything not named here is on the Overview tab
PAUSE_SECTIONS: tuple[str, ...] = ("pauses", "impact", "violations", "top_pauses")
CAUSE_SECTIONS: tuple[str, ...] = ("full_gc_causes", "causes")
MEMORY_SECTIONS: tuple[str, ...] = (
    *("heap", "leak", "floor", "old_gen", "metaspace"),
    *("allocation", "floors"),
)
ELSEWHERE: frozenset[str] = frozenset({*PAUSE_SECTIONS, *CAUSE_SECTIONS, *MEMORY_SECTIONS})

STATUS_TEXT = STATUS_LABELS
SEVERITY_TEXT = {"info": "Info", "warning": "⚠ Warning", "critical": "✖ Critical"}

ISO_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})")
UPTIME_STAMP = re.compile(r"\buptime (\d+(?:\.\d+)?)s\b")
JVM_FLAG = re.compile(r"(?<!\S)-X[\w:+=.*-]+")


def _link_segment(segment: str, *, allow_jump: bool, theme: Theme) -> str:
    """Escape text, style JVM flags, and turn timestamps into clickable ``jump://`` links."""
    accent = theme.series["heap_used"]
    if not allow_jump:
        escaped = escape(segment)
        return JVM_FLAG.sub(lambda m: f"<code>{m[0]}</code>", escaped)
    out: list[str] = []
    pos = 0
    pattern = re.compile(f"({ISO_TIMESTAMP.pattern})|({UPTIME_STAMP.pattern})")
    for match in pattern.finditer(segment):
        if match.start() > pos:
            chunk = escape(segment[pos : match.start()])
            out.append(JVM_FLAG.sub(lambda m: f"<code>{m[0]}</code>", chunk))
        raw = match.group(0)
        href: str | None = None
        if match.group(1):
            try:
                epoch = datetime.fromisoformat(raw).timestamp()
            except ValueError:
                href = None
            else:
                href = f"jump://moment/{epoch:.6f}"
        elif match.group(3):
            href = f"jump://moment/{float(match.group(3)):.6f}"
        if href:
            out.append(
                f'<a href="{href}" style="color:{accent}; text-decoration:none">{escape(raw)}</a>'
            )
        else:
            out.append(escape(raw))
        pos = match.end()
    if pos < len(segment):
        chunk = escape(segment[pos:])
        out.append(JVM_FLAG.sub(lambda m: f"<code>{m[0]}</code>", chunk))
    return "".join(out)


def _text(value: str, theme: Theme, *, allow_jump: bool = True) -> str:
    return _link_segment(value, allow_jump=allow_jump, theme=theme).replace("\n", "<br>")


def _reference_html(value: str, theme: Theme) -> str:
    accent = theme.series["heap_used"]
    links: list[str] = []
    for title, url in format_reference_entries(value):
        if url:
            links.append(
                f'<a href="{escape(url, quote=True)}" style="color:{accent}">{escape(title)}</a>'
            )
        else:
            links.append(escape(title))
    return " · ".join(links)


def _doc_style(theme: Theme) -> str:
    accent = theme.series["heap_used"]
    return (
        "<style>"
        f"body {{ color: {theme.text}; font-family: system-ui, -apple-system, sans-serif; "
        "font-size: 13px; line-height: 1.45; margin: 8px 12px; }}"
        f"h2 {{ font-size: 17px; margin: 4px 0 8px 0; color: {theme.text}; }}"
        f"h3 {{ font-size: 14px; margin: 16px 0 6px 0; padding-bottom: 3px; "
        f"border-bottom: 1px solid {theme.border}; color: {theme.text}; }}"
        f"h4 {{ font-size: 13px; margin: 0 0 6px 0; }}"
        f"a {{ color: {accent}; }}"
        f"code {{ font-family: Menlo, Consolas, monospace; "
        f"background-color: {theme.hover}; padding: 1px 4px; }}"
        f"table.data {{ border-collapse: collapse; width: 100%; margin-bottom: 8px; }}"
        f"table.data th {{ text-align: left; color: {theme.muted_text}; "
        f"border-bottom: 1px solid {theme.border}; padding: 5px 10px 5px 0; font-weight: 600; }}"
        f"table.data td {{ padding: 4px 10px 4px 0; border-bottom: 1px solid {theme.border}; "
        "vertical-align: top; }}"
        f"td.label {{ color: {theme.muted_text}; padding-right: 20px; white-space: nowrap; "
        "vertical-align: top; }}"
        "ul { margin: 4px 0 8px 18px; padding: 0; }"
        "li { margin-bottom: 4px; }"
        "</style>"
    )


def _kpi_html(cards: list[KpiCard], theme: Theme) -> str:
    if not cards:
        return ""
    cells: list[str] = []
    for card in cards:
        border = theme.border
        bg = theme.window
        val_color = theme.text
        if card.style == "critical":
            border = theme.critical
            bg = theme.critical_soft
            val_color = theme.critical
        elif card.style == "warning":
            border = theme.warning
            bg = theme.warning_soft
            val_color = theme.warning
        cells.append(
            f'<td style="background-color:{bg}; border:1px solid {border}; '
            f'padding:8px 10px; vertical-align:top;">'
            f'<div style="font-size:11px; color:{theme.muted_text}; text-transform:uppercase;">'
            f"{escape(card.label)}</div>"
            f'<div style="font-size:14px; font-weight:600; color:{val_color}; margin:2px 0;">'
            f"{escape(card.value)}</div>"
            f'<div style="font-size:11px; color:{theme.muted_text};">{escape(card.detail)}</div>'
            "</td>"
        )
    return (
        '<table cellspacing="6" cellpadding="0" width="100%" style="margin:6px -6px 10px -6px;">'
        f"<tr>{''.join(cells)}</tr></table>"
    )


def _pairs(rows: list[tuple[str, str]], theme: Theme) -> str:
    cells = "".join(
        f'<tr><td class="label">{_text(label, theme, allow_jump=False)}</td>'
        f"<td>{_text(value, theme)}</td></tr>"
        for label, value in rows
    )
    return f'<table cellspacing="0" cellpadding="3">{cells}</table>'


def _table(headers: list[str], rows: list[list[str]], theme: Theme) -> str:
    head = "".join(f"<th>{_text(header, theme, allow_jump=False)}</th>" for header in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_text(cell, theme)}</td>" for cell in row) + "</tr>" for row in rows
    )
    return f'<table class="data"><tr>{head}</tr>{body}</table>'


def _finding(finding: Finding, theme: Theme) -> str:
    border = (
        theme.critical
        if finding.severity == "critical"
        else theme.warning
        if finding.severity == "warning"
        else theme.border
    )
    bg = (
        theme.critical_soft
        if finding.severity == "critical"
        else theme.warning_soft
        if finding.severity == "warning"
        else theme.window
    )
    title_color = (
        theme.critical
        if finding.severity == "critical"
        else theme.warning
        if finding.severity == "warning"
        else theme.text
    )
    rows_html = "".join(
        f'<tr><td class="label">{escape(label)}</td><td>'
        f"{_reference_html(value, theme) if label == 'Reference' else _text(value, theme)}"
        "</td></tr>"
        for label, value in finding_lines(finding)
    )
    return (
        f'<table cellspacing="0" cellpadding="0" width="100%" style="margin:8px 0;"><tr>'
        f'<td width="4" style="background-color:{border};"></td>'
        f'<td style="background-color:{bg}; border:1px solid {theme.border}; '
        'border-left:none; padding:8px 12px;">'
        f'<h4 style="color:{title_color};">{SEVERITY_TEXT[finding.severity]}: '
        f"{_text(finding.title, theme)}</h4>"
        f'<table cellspacing="0" cellpadding="2">{rows_html}</table>'
        "</td></tr></table>"
    )


def section_html(section: Section, theme: Theme = LIGHT) -> str:
    """One report section, title included."""
    if section.kind == "kv":
        body = _pairs(section.rows, theme)
    elif section.kind == "table":
        body = _table(section.headers, section.table_rows, theme)
    elif section.kind == "bullets":
        body = (
            "<ul>" + "".join(f"<li>{_text(item, theme)}</li>" for item in section.items) + "</ul>"
        )
    elif section.kind == "findings" and section.findings:
        body = "".join(_finding(finding, theme) for finding in section.findings)
    else:
        body = f"<p>{_text(section.text, theme)}</p>"
    return f"<h3>{escape(section.title)}</h3>{body}"


def sections_html(report: AnalysisReport, wanted: tuple[str, ...], theme: Theme = LIGHT) -> str:
    """The named sections this report has, in the order named."""
    by_id = {section.id: section for section in report.sections}
    body = "".join(section_html(by_id[name], theme) for name in wanted if name in by_id)
    return f"<html><head>{_doc_style(theme)}</head><body>{body}</body></html>"


def summary_html(report: AnalysisReport, theme: Theme = LIGHT) -> str:
    """Status, KPI scorecard, data-trust notice, and every section without its own tab."""
    status = report_status(report.findings, report.result.coverage.unparsed_percentage)
    summary = report.result.summary
    pill = format_status_pill(status, summary.observation_confidence)
    status_color = (
        theme.critical
        if status == "critical"
        else theme.warning
        if status == "warning"
        else theme.text
    )
    trust_html = ""
    if summary.observation_limits:
        trust_html = (
            f'<p style="color:{theme.muted_text}; margin:2px 0 8px 0;">'
            f"<b>Observation limits:</b> {escape(', '.join(summary.observation_limits))}</p>"
        )
    kpis = _kpi_html(report.kpi_cards, theme)
    rest = [section for section in report.sections if section.id not in ELSEWHERE]
    body = "".join(section_html(section, theme) for section in rest)
    return (
        f"<html><head>{_doc_style(theme)}</head><body>"
        f'<h2 style="color:{status_color};">{escape(pill)}</h2>'
        f"{trust_html}{kpis}{body}</body></html>"
    )
