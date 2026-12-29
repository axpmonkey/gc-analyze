"""The timeline as one static SVG picture, for the HTML report.

Drawn from the pauses in plain Python, so it needs none of the desktop window's libraries. A
long log has many pauses per pixel: each column of the picture keeps its highest and lowest
heap and its longest pause of each kind, so peaks are never averaged away.
"""

from __future__ import annotations

import math
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .models import GC_KINDS, GCEvent, JVMRestart

WIDTH = 1000.0
LEFT, RIGHT = 62.0, 976.0
HEAP_TOP, HEAP_BOTTOM = 10.0, 230.0
PAUSE_TOP, PAUSE_BOTTOM = 256.0, 416.0
HEIGHT = 448.0
KB_PER_GB = 1024.0 * 1024.0
KB_PER_MB = 1024.0
MAX_TIME_TICKS = 9
TIME_STEPS_SECONDS: tuple[int, ...] = (
    *(1, 2, 5, 10, 30, 60, 120, 300, 600, 900, 1800),
    *(3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800, 2592000, 31536000),
)

type Point = tuple[float, float]


@dataclass(frozen=True, slots=True)
class Scale:
    """Time and values to picture coordinates."""

    start: float
    end: float
    top_value: float
    top: float
    bottom: float

    def x(self, moment: float) -> float:
        return LEFT + (moment - self.start) / (self.end - self.start) * (RIGHT - LEFT)

    def y(self, value: float) -> float:
        return self.bottom - value / self.top_value * (self.bottom - self.top)


def value_step(top_value: float, wanted: int = 4) -> float:
    """A 1, 2 or 5 times a power of ten that gives about ``wanted`` grid lines."""
    rough = top_value / wanted
    power = 10.0 ** math.floor(math.log10(rough))
    return next(factor * power for factor in (1.0, 2.0, 5.0, 10.0) if factor * power >= rough)


type SeqPoint = tuple[int, Point]
type ColumnExtrema = tuple[SeqPoint, SeqPoint, SeqPoint, SeqPoint]


def _thin_stream(points: Iterable[Point]) -> list[Point]:
    """Stream-thin ``points`` to at most 4 points per pixel column in O(width) memory."""
    # Each column keeps (first, lowest_y_point, highest_y_point, last) with arrival order indices
    columns: dict[int, ColumnExtrema] = {}
    for seq, point in enumerate(points):
        col = int(point[0])
        entry = columns.get(col)
        item = (seq, point)
        if entry is None:
            columns[col] = (item, item, item, item)
        else:
            first, low, high, _ = entry
            if point[1] < low[1][1]:
                low = item
            if point[1] > high[1][1]:
                high = item
            columns[col] = (first, low, high, item)
    kept: list[Point] = []
    for first, low, high, last in columns.values():
        unique = {item[0]: item[1] for item in (first, low, high, last)}
        kept.extend(unique[seq] for seq in sorted(unique))
    return kept


def thin_out(points: list[Point]) -> list[Point]:
    """At most four points per picture column: its first, lowest, highest and last."""
    return _thin_stream(points)


def _by_run(events: list[GCEvent]) -> dict[int, list[GCEvent]]:
    runs: dict[int, list[GCEvent]] = {}
    for event in events:
        runs.setdefault(event.segment, []).append(event)
    return runs


def _offset_at(
    moment: float,
    offset_times: list[float],
    offset_values: list[float],
    default: float,
) -> float:
    if not offset_times:
        return default
    index = bisect_right(offset_times, moment) - 1
    return offset_values[max(0, index)]


def _time_ticks(
    start: float,
    end: float,
    offset: float,
    *,
    dated: bool,
    offset_times: list[float] | None = None,
    offset_values: list[float] | None = None,
) -> list[tuple[float, str]]:
    wanted = (end - start) / MAX_TIME_TICKS
    step = next((s for s in TIME_STEPS_SECONDS if s >= wanted), TIME_STEPS_SECONDS[-1])
    first = math.ceil((start + offset) / step) * step
    ticks: list[tuple[float, str]] = []
    times = offset_times or []
    values = offset_values or []
    for number in range(MAX_TIME_TICKS + 2):
        local_target = first + number * step
        utc_moment = local_target - offset
        if dated and times:
            local_offset = _offset_at(utc_moment, times, values, offset)
            if step >= 86400:
                # Re-align daily ticks to local midnight after a DST transition so date labels
                # ("29 Oct", "5 Nov") are never replaced by "23:00" / "01:00".
                utc_moment = local_target - local_offset
                local_offset = _offset_at(utc_moment, times, values, offset)
            label_local = utc_moment + local_offset
        else:
            label_local = utc_moment + (offset if dated else 0.0)
        if utc_moment < start:
            continue
        if utc_moment > end:
            break
        ticks.append((utc_moment, _tick_text(label_local, step, dated=dated)))
    return ticks


def _tick_text(local: float, step: int, *, dated: bool) -> str:
    if not dated:
        hours, minutes, seconds = int(local // 3600), int(local % 3600 // 60), int(local % 60)
        return f"{hours}:{minutes:02d}:{seconds:02d}" if step < 60 else f"{hours}h {minutes:02d}m"
    moment = datetime.fromtimestamp(local, UTC)
    if local % 86400 == 0:
        return f"{moment.day} {moment:%b}"
    return f"{moment:%H:%M:%S}" if step < 60 else f"{moment:%H:%M}"


def mark(kind: str, x: float, y: float) -> str:
    """Path of one pause: each kind has its own shape, so color is never the only difference."""
    at = f"M{x:.1f} {y:.1f}"
    match kind:
        case "Full":
            return f"{at}m0 -5l5 5l-5 5l-5 -5z"
        case "Mixed":
            return f"{at}m0 -3.5l3.5 6h-7z"
        case "Remark":
            return f"{at}m-2.5 -2.5h5v5h-5z"
        case "Cleanup":
            return f"{at}m-3 0h6m-3 -3v6"
        case "Initial Mark":
            return f"{at}m0 3.5l3.5 -6h-7z"
        case _:
            return f"{at}m-2.5 0a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0"


def kind_class(kind: str) -> str:
    """CSS class of a pause kind."""
    return f"pause-{kind.lower().replace(' ', '-')}"


def _grid(scale: Scale, unit: str) -> list[str]:
    step = value_step(scale.top_value)
    parts: list[str] = []
    for number in range(int(scale.top_value / step + 1e-9) + 1):
        value, y = number * step, scale.y(number * step)
        parts.append(f'<path class="grid" d="M{LEFT} {y:.1f}H{RIGHT}"/>')
        parts.append(f'<text x="{LEFT - 6}" y="{y + 4:.1f}" text-anchor="end">{value:g}</text>')
    middle = (scale.top + scale.bottom) / 2
    parts.append(
        f'<text x="14" y="{middle}" text-anchor="middle" '
        f'transform="rotate(-90 14 {middle})">{unit}</text>'
    )
    return parts


def _heap_panel(
    runs: dict[int, list[GCEvent]], max_heap_by_run: dict[int, int | None], span: Point
) -> list[str]:
    sized = {
        run: chosen
        for run, events in runs.items()
        if (chosen := [e for e in events if e.has_heap_data])
    }
    if not sized:
        return [
            f'<text x="{(LEFT + RIGHT) / 2}" y="120" text-anchor="middle">'
            "No heap sizes logged</text>"
        ]
    limits = {run: limit for run in runs if (limit := max_heap_by_run.get(run))}
    peak_kb = max(
        max(e.heap_before_kb, e.heap_after_kb) for events in sized.values() for e in events
    )
    top_kb = max([peak_kb, *limits.values()])
    unit_kb, unit = (KB_PER_GB, "Heap (GiB)") if top_kb >= KB_PER_GB else (KB_PER_MB, "Heap (MiB)")
    scale = Scale(*span, max(top_kb / unit_kb * 1.05, 1e-6), HEAP_TOP, HEAP_BOTTOM)
    parts = _grid(scale, unit)
    for events in sized.values():
        drawn = _thin_stream(
            (scale.x(moment), scale.y(value))
            for event in events
            for moment, value in (
                (event.pause_start.timestamp(), event.heap_before_kb / unit_kb),
                (event.pause_end.timestamp(), event.heap_after_kb / unit_kb),
            )
        )
        path = "L".join(f"{x:.1f} {y:.1f}" for x, y in drawn)
        parts.append(f'<path class="heap" d="M{path}"/>')
    for run, limit in limits.items():
        first = min(event.pause_start.timestamp() for event in runs[run])
        last = max(event.pause_end.timestamp() for event in runs[run])
        y = scale.y(limit / unit_kb)
        parts.append(
            f'<path class="max-heap" d="M{scale.x(first):.1f} {y:.1f}H{scale.x(last):.1f}"/>'
        )
    return parts


def _pause_panel(events: list[GCEvent], span: Point) -> list[str]:
    longest = max(event.pause_time_seconds for event in events)
    scale = Scale(*span, max(longest * 1.08, 1e-6), PAUSE_TOP, PAUSE_BOTTOM)
    parts = _grid(scale, "Pause (s)")
    by_kind: dict[str, dict[int, Point]] = {}
    for event in events:
        columns = by_kind.setdefault(event.gc_kind, {})
        point = (scale.x(event.pause_start.timestamp()), scale.y(event.pause_time_seconds))
        column = int(point[0])
        if column not in columns or point[1] < columns[column][1]:
            columns[column] = point
    for kind in sorted(GC_KINDS, key=lambda name: name == "Full"):  # Full GCs on top
        columns = by_kind.get(kind)
        if columns:
            shapes = "".join(mark(kind, x, y) for x, y in columns.values())
            parts.append(f'<path class="{kind_class(kind)}" d="{shapes}"/>')
    return parts


def _events_across(events: list[GCEvent], restarts: list[JVMRestart], span: Point) -> list[str]:
    """Full GC lines and restart gaps, behind the data in both panels."""
    scale = Scale(*span, 1.0, 0.0, 1.0)
    runs = {event.segment for event in events}
    parts: list[str] = []
    for restart in restarts:
        if (
            restart.last_seen_at is None
            or restart.started_at is None
            or not {restart.previous_run, restart.run} <= runs
        ):
            continue
        raw_left, raw_right = (
            scale.x(moment.timestamp()) for moment in (restart.last_seen_at, restart.started_at)
        )
        if raw_right <= LEFT or raw_left >= RIGHT:
            continue
        left, right = max(LEFT, min(RIGHT, raw_left)), max(LEFT, min(RIGHT, raw_right))
        for top, bottom in ((HEAP_TOP, HEAP_BOTTOM), (PAUSE_TOP, PAUSE_BOTTOM)):
            parts.append(
                f'<path class="gap" d="M{left:.1f} {top}H{right:.1f}V{bottom}H{left:.1f}z"/>'
            )
            if LEFT <= raw_right <= RIGHT:
                parts.append(f'<path class="restart" d="M{raw_right:.1f} {top}V{bottom}"/>')
    columns = {
        int(scale.x(event.pause_start.timestamp())): scale.x(event.pause_start.timestamp())
        for event in events
        if event.gc_kind == "Full"
    }
    lines = "".join(
        f"M{x:.1f} {HEAP_TOP}V{HEAP_BOTTOM}M{x:.1f} {PAUSE_TOP}V{PAUSE_BOTTOM}"
        for x in columns.values()
    )
    if lines:
        parts.append(f'<path class="full-gc" d="{lines}"/>')
    return parts


def chart_unavailable_reason(events: list[GCEvent]) -> str | None:
    """Why these pauses cannot be drawn on one time line, or None when they can."""
    if not events:
        return "There are no pauses to draw."
    has_dated = any(e.wall_clock for e in events)
    all_dated = all(e.wall_clock for e in events)
    if has_dated and not all_dated:
        return (
            "Some pauses have wall-clock dates and others only uptime, so they cannot share "
            "one time line."
        )
    if len({event.segment for event in events}) > 1 and not all_dated:
        return "This log has no dates, so its JVM runs cannot share one time line."
    return None


def timeline_svg(
    events: list[GCEvent], restarts: list[JVMRestart], max_heap_by_run: dict[int, int | None]
) -> str:
    """Heap and pauses over time. Colors come from the page's style sheet, by class."""
    ordered = sorted(events, key=lambda event: event.pause_start)
    start = ordered[0].pause_start.timestamp()
    end = max(max((event.pause_end.timestamp() for event in ordered), default=start), start + 1.0)
    span = (start, end)
    dated = all(event.wall_clock for event in ordered)
    offset_delta = ordered[0].timestamp.utcoffset() if dated else None
    offset = (offset_delta or timedelta()).total_seconds()
    offset_times: list[float] = []
    offset_values: list[float] = []
    if dated:
        for event in ordered:
            event_offset = (event.timestamp.utcoffset() or timedelta()).total_seconds()
            if not offset_values or event_offset != offset_values[-1]:
                offset_times.append(event.pause_start.timestamp())
                offset_values.append(event_offset)
    parts = _events_across(ordered, restarts, span)
    parts += _heap_panel(_by_run(ordered), max_heap_by_run, span)
    parts += _pause_panel(ordered, span)
    scale = Scale(start, end, 1.0, 0.0, 1.0)
    for moment, text in _time_ticks(
        start,
        end,
        offset,
        dated=dated,
        offset_times=offset_times if len(offset_values) > 1 else None,
        offset_values=offset_values if len(offset_values) > 1 else None,
    ):
        x = scale.x(moment)
        parts.append(f'<path class="tick" d="M{x:.1f} {PAUSE_BOTTOM}v5"/>')
        parts.append(
            f'<text x="{x:.1f}" y="{PAUSE_BOTTOM + 18}" text-anchor="middle">{text}</text>'
        )
    label = f"Heap use and {len(ordered):,} GC pauses over time"
    return (
        f'<svg viewBox="0 0 {WIDTH:g} {HEIGHT:g}" role="img" aria-label="{label}">'
        + "".join(parts)
        + "</svg>"
    )
