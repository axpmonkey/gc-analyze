"""Markdown rendering of the report sections (full report and --brief)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from .report import Section, finding_lines, format_reference_entries, sanitize_text

# --brief: what goes into a case file, in this order
BRIEF_SECTION_IDS: tuple[str, ...] = (
    "header",
    "unparsed",
    "diagnosis",
    "story",
    "actions",
    "summary",
    "findings",
    "timeline",
    "comparison",
    "notes",
    "coverage",
    "segments",
    "restarts",
    "full_gc_causes",
    "top_pauses",
    "floor",
    "floors",
    "config",
)
BRIEF_MAX_BYTES = 5000
BRIEF_TOP_PAUSES = 10
# Every critical and warning finding is listed (up to this many); info findings fill what is left
BRIEF_FINDINGS = 12
BRIEF_FLOORS = 12
BRIEF_TIMELINE_ROWS = 5


@dataclass(frozen=True)
class BriefDetail:
    """How much detail the brief keeps; findings and the summary are never cut."""

    floors: int  # 0 leaves the floors table out (the floor trend headline stays)
    top_pauses: int
    finding_times: bool
    timeline_rows: int = BRIEF_TIMELINE_ROWS
    info_findings: bool = True  # False lists only critical and warning findings
    data_notes: bool = True
    actions: bool = True


# Tried in order until the brief fits: detail tables shrink first, then the findings lose
# their times, then informational findings and data notes go; critical and warning findings,
# the diagnosis and the summary always stay.
BRIEF_SHRINK_STEPS: tuple[BriefDetail, ...] = (
    BriefDetail(BRIEF_FLOORS, BRIEF_TOP_PAUSES, True),
    BriefDetail(6, BRIEF_TOP_PAUSES, True),
    BriefDetail(4, 5, True),
    BriefDetail(4, 3, True),
    BriefDetail(4, 3, False),
    BriefDetail(4, 3, False, data_notes=False),
    BriefDetail(3, 3, False, data_notes=False),
    BriefDetail(0, 3, False, data_notes=False),
    BriefDetail(0, 3, False, timeline_rows=2, data_notes=False),
    BriefDetail(0, 3, False, timeline_rows=2, info_findings=False, data_notes=False),
    BriefDetail(0, 3, False, timeline_rows=2, info_findings=False, data_notes=False, actions=False),
)
# Flags that matter when reading a GC problem; the rest of the config is left out of --brief
BRIEF_CONFIG_LABELS: tuple[str, ...] = (
    "Initial Heap Size",
    "Maximum Heap Size",
    "New Generation Size",
    "Max New Generation Size",
    "Metaspace Size",
    "Max Metaspace Size",
    "Max GC Pause Target",
    "G1 Heap Region Size",
    "Initiating Heap Occupancy %",
    "CMS Initiating Occupancy Fraction",
    "Max RAM %",
)


def _cell(text: str) -> str:
    return sanitize_text(text).replace("|", "\\|").replace("\n", " ")


def _inline(text: str) -> str:
    return sanitize_text(text).replace("\n", " ")


def _render_section(section: Section) -> str:
    title = sanitize_text(section.title)
    if section.id == "header":
        return f"**GC Type:** {sanitize_text(section.text)}\n\n"
    if section.id == "unparsed":
        return f"> **{sanitize_text(section.text)}**\n\n"
    if section.kind == "kv":
        lines = [f"## {title}\n\n"]
        lines += [
            f"- **{_inline(k)}:** {_inline(v)}\n" if v else f"- **{_inline(k)}**\n"
            for k, v in section.rows
        ]
        return "".join(lines) + "\n"
    if section.kind == "table":
        if not section.table_rows:
            return f"## {title}\n\n_None._\n\n"
        lines = [
            f"## {title}\n\n",
            "| " + " | ".join(_cell(h) for h in section.headers) + " |\n",
            "|" + "|".join("---" for _ in section.headers) + "|\n",
        ]
        lines += ["| " + " | ".join(_cell(c) for c in row) + " |\n" for row in section.table_rows]
        return "".join(lines) + "\n"
    if section.kind == "bullets":
        return f"## {title}\n\n" + "".join(f"- {_inline(i)}\n" for i in section.items) + "\n"
    if section.kind == "findings":
        if not section.findings:
            return f"## {title}\n\n{section.text}\n\n"
        parts = [f"## {title}\n\n"]
        for number, finding in enumerate(section.findings, 1):
            parts.append(f"### {number}. [{finding.severity.upper()}] {_inline(finding.title)}\n\n")
            for label, value in finding_lines(finding):
                if label == "Reference":
                    formatted = "; ".join(
                        f"[{_inline(ref_title)}]({ref_url})" if ref_url else _inline(ref_title)
                        for ref_title, ref_url in format_reference_entries(value)
                    )
                    parts.append(f"- **{label}:** {formatted}\n")
                else:
                    parts.append(f"- **{label}:** {_inline(value)}\n")
            parts.append("\n")
        return "".join(parts)
    body = sanitize_text(section.text).replace("\n", "  \n")
    return f"## {title}\n\n{body}\n\n"


def render_markdown(sections: list[Section], generated: datetime | None = None) -> str:
    """Full Markdown report."""
    stamp = (generated or datetime.now(UTC)).isoformat(timespec="seconds")
    parts = ["# GC Analysis Report\n\n", f"**Generated:** {stamp}\n\n"]
    parts += [_render_section(section) for section in sections]
    return "".join(parts)


def evenly_spaced_rows(section: Section, limit: int) -> Section:
    """The table with ``limit`` of its rows, first and last kept; its title says so."""
    rows = section.table_rows
    total = section.total_rows if section.total_rows is not None else len(rows)
    base_title = (
        section.title.split(" (", 1)[0] if section.total_rows is not None else section.title
    )
    if limit <= 0 or not rows:
        sampled: list[list[str]] = []
    elif limit == 1:
        sampled = [rows[0]]
    else:
        step = (len(rows) - 1) / (limit - 1)
        sampled = [rows[round(index * step)] for index in range(limit)]
    return Section(
        id=section.id,
        title=f"{base_title} ({len(sampled)} of {total}, evenly spaced)",
        kind=section.kind,
        headers=section.headers,
        table_rows=sampled,
        total_rows=total,
    )


def _brief_section(section: Section, detail: BriefDetail) -> Section:
    floors_limit = detail.floors
    if section.id == "findings" and section.findings:
        # Keep each finding with one piece of evidence. The full report has the rest.
        serious = [f for f in section.findings if f.severity != "info"]
        info = [f for f in section.findings if f.severity == "info"] if detail.info_findings else []
        shown = serious + info[: max(0, BRIEF_FINDINGS - len(serious))]
        items = [
            f"[{f.severity.upper()}] {f.title}"
            + (f" ({f.when})" if f.when and (detail.finding_times or f.severity != "info") else "")
            + (f" [{f.confidence} confidence]" if f.confidence else "")
            + (f". {f.evidence[0]}" if f.evidence and f.evidence[0] != f.title else "")
            for f in shown
        ]
        hidden = len(section.findings) - len(shown)
        if hidden:
            items.append(f"... and {hidden} more in the full report")
        return Section(id="brief_findings", title="Findings", kind="bullets", items=items)
    if section.id == "timeline" and len(section.table_rows) > detail.timeline_rows:
        # the slices where the application was stopped most, kept in time order
        weights = section.row_weights or [0.0] * len(section.table_rows)
        ranked = sorted(
            range(len(section.table_rows)), key=lambda index: weights[index], reverse=True
        )[: detail.timeline_rows]
        rows = [section.table_rows[index] for index in sorted(ranked)]
        return Section(
            id=section.id,
            title=(
                f"{section.title}: the {len(rows)} with the highest pause share "
                f"(of {len(section.table_rows)})"
            ),
            kind=section.kind,
            headers=section.headers,
            table_rows=rows,
        )
    if section.id == "top_pauses":
        rows = section.table_rows[: detail.top_pauses]
        return Section(
            id=section.id,
            title=f"Top {len(rows)} Longest Pauses",
            kind=section.kind,
            headers=section.headers,
            table_rows=rows,
        )
    if section.id == "floors" and len(section.table_rows) > floors_limit:
        return evenly_spaced_rows(section, floors_limit)
    if section.id == "config":
        rows = [(k, v) for k, v in section.rows if k.startswith(BRIEF_CONFIG_LABELS)]
        return Section(id=section.id, title="Key JVM Flags", kind="kv", rows=rows)
    if section.id == "coverage":
        keep = ("GC event lines found", "GC event lines parsed", "GC event lines NOT parsed")
        rows = [(k, v) for k, v in section.rows if k in keep]
        rows += [(k, v) for k, v in section.rows if k == "Unparsed sample"][:2]
        return Section(id=section.id, title="Data Quality", kind="kv", rows=rows)
    return section


def render_brief_markdown(sections: list[Section], generated: datetime | None = None) -> str:
    """Target 5 KB while preserving the summary and warning evidence."""
    by_id = {s.id: s for s in sections}
    text = ""
    chosen: list[Section] = []
    for detail in BRIEF_SHRINK_STEPS:
        chosen = []
        for i in BRIEF_SECTION_IDS:
            if (
                i not in by_id
                or (i == "floors" and detail.floors == 0)
                or (i == "notes" and not detail.data_notes)
                or (i == "actions" and not detail.actions)
            ):
                continue
            brief_sec = _brief_section(by_id[i], detail)
            if brief_sec.id == "config" and not brief_sec.rows:
                continue
            chosen.append(brief_sec)
        text = render_markdown(chosen, generated).replace(
            "# GC Analysis Report", "# GC Analysis (brief)", 1
        )
        if len(text.encode()) <= BRIEF_MAX_BYTES:
            return text
    minimal = BRIEF_SHRINK_STEPS[-1]
    by_brief = {
        i: _brief_section(by_id[i], minimal)
        for i in BRIEF_SECTION_IDS
        if i in by_id and not (i == "floors" and minimal.floors == 0)
    }
    for kept in (
        (
            "header",
            "unparsed",
            "summary",
            "findings",
            "diagnosis",
            "story",
            "actions",
            "coverage",
            "segments",
        ),
        ("header", "unparsed", "summary", "findings"),
    ):
        text = render_markdown(
            [by_brief[i] for i in kept if i in by_brief],
            generated,
        ).replace("# GC Analysis Report", "# GC Analysis (brief)", 1)
        if len(text.encode()) <= BRIEF_MAX_BYTES:
            return text
    return text
