"""The report as one HTML file: no scripts, nothing loaded from anywhere, prints cleanly.

It is built from the same sections as every other output. Text from the log is escaped, and
the page's own security policy blocks every request, so opening it contacts no server.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from html import escape
from pathlib import Path

from . import __version__
from .chart import chart_unavailable_reason, kind_class, mark, timeline_svg
from .findings import report_status
from .gui.choices import DARK, LIGHT, Theme
from .markdown import evenly_spaced_rows
from .models import GC_KINDS, Finding
from .pipeline import AnalysisResult
from .report import (
    STATUS_LABELS,
    KpiCard,
    Section,
    finding_lines,
    format_reference_entries,
    format_status_pill,
)

MAX_TABLE_ROWS = 200
STATUS_TEXT = STATUS_LABELS
SEVERITY_TEXT = {"info": "Info", "warning": "⚠ Warning", "critical": "✖ Critical"}
WEB_ADDRESS = re.compile(r"https://[^\s;<>\"']+[^\s;<>\"'.,)]")

JVM_FLAG = re.compile(r"(?<!\S)-X[\w:+=.*-]+")

type CleanText = Callable[[str], str]


def _colors(theme: Theme) -> str:
    values = {
        "window": theme.window,
        "surface": theme.surface,
        "line": theme.border,
        "soft": theme.hover,
        "warning": theme.warning,
        "warning-soft": theme.warning_soft,
        "critical": theme.critical,
        "critical-soft": theme.critical_soft,
        "text": theme.text,
        "muted": theme.muted_text,
        "heap": theme.series["heap_used"],
        "full-gc": theme.full_gc,
        **{kind_class(kind): theme.series[f"pause_{kind}"] for kind in GC_KINDS},
    }
    return "".join(f"--{name}:{value};" for name, value in values.items())


STYLE = """
body { margin: 2rem auto; max-width: 1040px; padding: 0 1rem; background: var(--window);
  color: var(--text); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
h1 { font-size: 1.6rem; margin: 0; }
header, section { background: var(--surface); border: 1px solid var(--line);
  border-radius: 14px; padding: 1.25rem 1.5rem; margin: 0 0 1rem; }
h2 { font-size: 1.15rem; margin: 0 0 .6rem; }
h3 { font-size: 1rem; margin: 0 0 .4rem; }
a { color: inherit; }
code { font: inherit; white-space: nowrap; }
.muted { color: var(--muted); }
.warning { color: var(--warning); }
.critical { color: var(--critical); }
.status { display: inline-block; font-weight: 600; margin: .9rem 0 0; padding: .3rem .9rem;
  border-radius: 999px; background: var(--soft); }
.status.warning { background: var(--warning-soft); }
.status.critical { background: var(--critical-soft); }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: .65rem; margin: 1rem 0 0; }
.kpi-card { background: var(--window); border: 1px solid var(--line); border-radius: 10px;
  padding: .65rem .8rem; }
.kpi-card.is-warning { border-color: var(--warning); }
.kpi-card.is-critical { border-color: var(--critical); }
.kpi-label { font-size: .78rem; color: var(--muted); text-transform: uppercase;
  letter-spacing: .04em; }
.kpi-value { font-size: 1.05rem; font-weight: 600; margin: .15rem 0; }
.kpi-detail { font-size: .82rem; color: var(--muted); }
.finding { border: 1px solid var(--line); border-left-width: 4px; border-radius: 10px;
  padding: .8rem 1rem; margin: .8rem 0; }
.is-warning { border-color: var(--warning); }
.is-critical { border-color: var(--critical); }
.wide { overflow-x: auto; }
table { border-collapse: collapse; font-variant-numeric: tabular-nums; }
th, td { text-align: left; vertical-align: top; padding: .3rem .9rem .3rem 0;
  border-bottom: 1px solid var(--line); overflow-wrap: anywhere; min-width: 4.5rem; }
tbody tr:last-child > * { border-bottom: 0; }
tbody th { font-weight: 400; color: var(--muted); width: 16rem; }
.finding tbody th { width: 6rem; }
svg { display: block; width: 100%; height: auto; }
svg text { font-size: 12px; fill: var(--muted); }
.grid, .tick { stroke: var(--line); fill: none; }
.heap { stroke: var(--heap); fill: none; stroke-width: 1.2; stroke-linejoin: round; }
.max-heap { stroke: var(--text); fill: none; stroke-width: 1.8; stroke-dasharray: 6 4; }
.full-gc { stroke: var(--full-gc); fill: none; opacity: .45; }
.gap { fill: var(--text); opacity: .12; }
.restart { stroke: var(--text); fill: none; }
.legend { display: flex; flex-wrap: wrap; gap: .2rem 1.2rem; margin: .3rem 0; }
.legend svg { display: inline-block; width: 18px; height: 12px; margin-right: .35rem; }
"""
PRINT_STYLE = """
body { margin: 0; padding: 0; max-width: none; font-size: 10pt; background: none; }
header, section { border: 0; padding: 0; margin: 0 0 1.5rem; }
tr, svg, h3 { break-inside: avoid; }
h2, h3, .legend { break-after: avoid; }
.wide { overflow: visible; }
"""


def _style() -> str:
    pauses = "\n".join(
        f".{name} {{ fill: var(--{name}); stroke: var(--{name}); }}"
        for name in map(kind_class, GC_KINDS)
    )
    light, dark = _colors(LIGHT), _colors(DARK)
    return (
        f":root {{ color-scheme: light dark; {light} }}\n"
        f"@media (prefers-color-scheme: dark) {{ :root {{ {dark} }} }}\n"
        f"{STYLE}{pauses}\n"
        f"@media print {{ :root {{ color-scheme: light; {light} }}{PRINT_STYLE}}}\n"
    )


def _format_plain_segment(segment: str) -> str:
    escaped = escape(segment)
    return JVM_FLAG.sub(lambda found: f"<code>{found[0]}</code>", escaped)


def _text(value: str, clean: CleanText) -> str:
    """Escaped text with line breaks kept and documentation addresses made clickable."""
    raw = clean(value)
    parts: list[str] = []
    pos = 0
    for match in WEB_ADDRESS.finditer(raw):
        if match.start() > pos:
            parts.append(_format_plain_segment(raw[pos : match.start()]))
        url = escape(match.group(0), quote=True)
        parts.append(f'<a href="{url}">{url}</a>')
        pos = match.end()
    if pos < len(raw):
        parts.append(_format_plain_segment(raw[pos:]))
    return "".join(parts).replace("\n", "<br>")


def _pairs(rows: list[tuple[str, str]], clean: CleanText) -> str:
    body = "".join(
        f'<tr><th scope="row">{_text(label, clean)}</th><td>{_text(value, clean)}</td></tr>'
        for label, value in rows
    )
    return f'<div class="wide"><table><tbody>{body}</tbody></table></div>'


def _table(section: Section, clean: CleanText) -> str:
    head = "".join(f'<th scope="col">{_text(header, clean)}</th>' for header in section.headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_text(cell, clean)}</td>" for cell in row) + "</tr>"
        for row in section.table_rows
    )
    return (
        f'<div class="wide"><table><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def _reference_html(value: str, clean: CleanText) -> str:
    links: list[str] = []
    for title, url in format_reference_entries(clean(value)):
        if url:
            links.append(f'<a href="{escape(url, quote=True)}">{escape(title)}</a>')
        else:
            links.append(escape(title))
    return " · ".join(links)


def _finding(finding: Finding, clean: CleanText) -> str:
    body = "".join(
        f'<tr><th scope="row">{escape(label)}</th><td>'
        f"{_reference_html(value, clean) if label == 'Reference' else _text(value, clean)}"
        "</td></tr>"
        for label, value in finding_lines(finding)
    )
    return (
        f'<div class="finding is-{finding.severity}"><h3><span class="{finding.severity}">'
        f"{SEVERITY_TEXT[finding.severity]}</span>: {_text(finding.title, clean)}</h3>"
        f'<div class="wide"><table><tbody>{body}</tbody></table></div></div>'
    )


def _kpi_html(cards: list[KpiCard] | None, clean: CleanText) -> str:
    if not cards:
        return ""
    parts: list[str] = []
    for card in cards:
        alert = card.style if card.style in ("warning", "critical") else ""
        card_class = f"kpi-card is-{alert}" if alert else "kpi-card"
        val_class = f"kpi-value {alert}" if alert else "kpi-value"
        parts.append(
            f'<div class="{card_class}">'
            f'<div class="kpi-label">{escape(card.label)}</div>'
            f'<div class="{val_class}">{_text(card.value, clean)}</div>'
            f'<div class="kpi-detail">{_text(card.detail, clean)}</div></div>'
        )
    return f'<div class="kpi-grid">{"".join(parts)}</div>'


def _section(section: Section, clean: CleanText) -> str:
    if section.kind == "table" and len(section.table_rows) > MAX_TABLE_ROWS:
        section = evenly_spaced_rows(section, MAX_TABLE_ROWS)
    if section.kind == "kv":
        body = _pairs(section.rows, clean)
    elif section.kind == "table" and section.table_rows:
        body = _table(section, clean)
    elif section.kind == "bullets":
        items = "".join(f"<li>{_text(item, clean)}</li>" for item in section.items)
        body = f"<ul>{items}</ul>"
    elif section.kind == "findings" and section.findings:
        body = "".join(_finding(finding, clean) for finding in section.findings)
    else:
        body = f"<p>{_text(section.text or 'None.', clean)}</p>"
    return f"<section><h2>{_text(section.title, clean)}</h2>{body}</section>"


def _legend(result: AnalysisResult) -> str:
    def entry(css_class: str, path: str, label: str) -> str:
        return (
            f'<span><svg viewBox="0 0 18 12" aria-hidden="true"><path class="{css_class}" '
            f'd="{path}"/></svg>{label}</span>'
        )

    entries: list[str] = []
    has_heap = result.summary.heap.events_with_heap_data > 0
    shown = {event.segment for event in result.events}
    if has_heap:
        entries.append(entry("heap", "M1 9L8 3V9L16 3", "Heap before and after each pause"))
        if any(result.summary.max_heap_by_segment.get(run) for run in shown):
            entries.append(entry("max-heap", "M0 6H18", "Max heap"))
    counts = result.summary.counts_by_kind
    entries += [
        entry(kind_class(kind), mark(kind, 9, 6), f"{kind} ({counts[kind]:,})")
        for kind in GC_KINDS
        if counts.get(kind)
    ]
    if counts.get("Full"):
        entries.append(entry("full-gc", "M9 0V12", "Start of a Full GC"))
    if any(r.gap_seconds is not None and {r.previous_run, r.run} <= shown for r in result.restarts):
        entries.append(entry("restart", "M9 0V12", "JVM restart (gap in the log shaded)"))
    return f'<div class="legend">{"".join(entries)}</div>'


def _timeline(result: AnalysisResult) -> str:
    if reason := chart_unavailable_reason(result.events):
        return f'<section><h2>Heap and pauses over time</h2><p class="muted">{reason}</p></section>'
    svg = timeline_svg(result.events, result.restarts, result.summary.max_heap_by_segment)
    first = min(result.events, key=lambda event: event.pause_start)
    all_dated = all(event.wall_clock for event in result.events)
    if all_dated:
        offsets = {event.timestamp.utcoffset() for event in result.events}
        if len(offsets) > 1:
            clock = (
                f"Times are in the log's local time (adjusted across UTC offset changes), "
                f"from {first.pause_start:%Y-%m-%d}."
            )
        else:
            clock = (
                f"Times are {first.timestamp.tzname() or 'UTC'}, from {first.pause_start:%Y-%m-%d}."
            )
    else:
        clock = "Times are since JVM start."
    return (
        f"<section><h2>Heap and pauses over time</h2>{_legend(result)}{svg}"
        f'<p class="muted">{clock} Where pauses are too close to separate, the longest of each '
        "kind is drawn.</p></section>"
    )


_NUMERIC_OR_SYMBOL_NAME = re.compile(r"^\d+(?:\.\d+)+$|^System\.gc$")


def log_name_cleaner(paths: list[Path], *, hide_log_names: bool) -> CleanText:
    """Replace each log's full path with its name, or with "log 1", "log 2", ... to hide it."""
    if not paths:
        return lambda text: text
    full_replacements: dict[str, str] = {}
    name_replacements: dict[str, str] = {}
    short_replacements: dict[str, str] = {}
    name_counts: dict[str, int] = {}
    for path in paths:
        name_counts[path.name] = name_counts.get(path.name, 0) + 1
    for number, path in enumerate(paths, start=1):
        shown = f"log {number}" if hide_log_names else path.name
        full_str = str(path)
        if full_str != path.name:
            full_replacements[full_str] = shown
        if hide_log_names:
            # Duplicate basenames across directories can only be disambiguated via full path;
            # numeric/extensionless/System.gc names only match in filename slots so metrics
            # ("1.0 s") and JVM causes ("System.gc()") are never corrupted.
            if name_counts[path.name] > 1 and full_str != path.name:
                continue
            if "." in path.name and not _NUMERIC_OR_SYMBOL_NAME.match(path.name):
                name_replacements.setdefault(path.name, shown)
            else:
                short_replacements.setdefault(path.name, shown)
    all_replacements = {**short_replacements, **name_replacements, **full_replacements}
    if not all_replacements:
        return lambda text: text
    parts = [
        rf"(?<![A-Za-z0-9_./\\-]){re.escape(key)}(?![A-Za-z0-9_./\\-])"
        for key in sorted(full_replacements, key=len, reverse=True)
    ]
    parts.extend(
        rf"(?<![A-Za-z0-9_.-]){re.escape(key)}(?![A-Za-z0-9_.-])"
        for key in sorted(name_replacements, key=len, reverse=True)
        if key not in full_replacements
    )
    parts.extend(
        rf"(?:^|(?<=, )|(?<=: )){re.escape(key)}(?=$|:L\d+|, )"
        for key in sorted(short_replacements, key=len, reverse=True)
        if key not in full_replacements
    )
    found = re.compile("|".join(parts))
    return lambda text: found.sub(lambda match: all_replacements[match[0]], text)


def _clean_finding(finding: Finding, clean: CleanText) -> Finding:
    return finding.model_copy(
        update={
            "title": clean(finding.title),
            "when": clean(finding.when),
            "evidence": [clean(item) for item in finding.evidence],
            "action": clean(finding.action),
            "source": clean(finding.source),
        }
    )


def clean_section(section: Section, clean: CleanText) -> Section:
    """The section with ``clean`` applied to all of its text."""
    return replace(
        section,
        text=clean(section.text),
        rows=[(clean(label), clean(value)) for label, value in section.rows],
        table_rows=[[clean(cell) for cell in row] for row in section.table_rows],
        items=[clean(item) for item in section.items],
        findings=[_clean_finding(finding, clean) for finding in section.findings],
    )


def render_html(
    result: AnalysisResult,
    findings: list[Finding],
    sections: list[Section],
    *,
    kpi_cards: list[KpiCard] | None = None,
    hide_log_names: bool = False,
    generated: datetime | None = None,
) -> str:
    """The full report as one self-contained page."""
    clean = log_name_cleaner(
        [loaded.path for loaded in result.files], hide_log_names=hide_log_names
    )
    by_id = {section.id: section for section in sections}
    status = report_status(findings, result.coverage.unparsed_percentage)
    status_pill = format_status_pill(status, result.summary.observation_confidence)
    logs = ", ".join(_text(str(loaded.path), clean) for loaded in result.files)
    stamp = (generated or datetime.now(UTC)).isoformat(timespec="seconds")
    warning = (
        f'<p class="warning"><strong>{_text(by_id["unparsed"].text, clean)}</strong></p>'
        if "unparsed" in by_id
        else ""
    )
    diagnosis = f"<p>{_text(by_id['diagnosis'].text, clean)}</p>" if "diagnosis" in by_id else ""
    first = "".join(
        _section(by_id[name], clean) for name in ("summary", "story", "actions") if name in by_id
    )
    placed = {"summary", "header", "unparsed", "diagnosis", "story", "actions"}
    rest = [section for section in sections if section.id not in placed]
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>GC Analysis Report</title><style>{_style()}</style></head><body>"
        f"<header><h1>GC Analysis Report</h1>"
        f'<div class="muted">{logs} · {_text(by_id["header"].text, clean)}</div>'
        f'<div class="muted">Generated {stamp} by gc-analyze {__version__}</div>'
        f'<div class="status {status}">{escape(status_pill)}</div>'
        f"{_kpi_html(kpi_cards, clean)}{warning}{diagnosis}</header>"
        f"{first}{_timeline(result)}{''.join(_section(section, clean) for section in rest)}"
        "</body></html>\n"
    )
