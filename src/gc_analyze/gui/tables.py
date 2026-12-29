"""The numbers behind the tabs, computed from pauses without any Qt."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..analysis import COLLECTING_KINDS, classify_cpu_stall, format_duration, format_size_kb
from ..events import OLD_AFTER_ABOVE_CAPACITY
from ..models import GCEvent, SideRecord
from ..reader import read_lines_at

# Range widths offered first for the pause histogram: the smallest giving at most this many
SUGGESTED_MAX_RANGES = 20
NANOSECONDS = 1_000_000_000
# Human SLA boundaries matching analysis._pause_bands
SLA_BOUNDARIES_SECONDS: tuple[float, ...] = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0)
LOG_CONTEXT_BEFORE = 10
LOG_CONTEXT_AFTER = 8


@dataclass(frozen=True, slots=True)
class PauseRange:
    """Pauses at least ``low_seconds`` and shorter than ``high_seconds`` (``inf`` = unbounded)."""

    low_seconds: float
    high_seconds: float
    count: int
    share_percentage: float
    total_seconds: float = 0.0
    time_share_percentage: float = 0.0


@dataclass(frozen=True, slots=True)
class CauseTotals:
    """Every pause logged with one cause."""

    cause: str
    kinds: str
    count: int
    average_seconds: float
    longest_seconds: float
    total_seconds: float
    share_percentage: float  # of all pause time


@dataclass(frozen=True, slots=True)
class SpaceSizes:
    """Largest sizes seen for the heap or one of its spaces; None when not logged."""

    name: str
    max_kb: int | None  # configured limit (-Xmx, -XX:MaxMetaspaceSize), when known
    allocated_kb: int | None  # largest observed committed/allocated size
    peak_before_kb: int | None
    peak_after_kb: int | None

    @property
    def peak_kb(self) -> int:
        """The most this space held at either end of a pause."""
        return max(self.peak_before_kb or 0, self.peak_after_kb or 0)

    @property
    def reference_kb(self) -> int | None:
        """Configured max if known, else largest committed size."""
        return self.max_kb if self.max_kb is not None else self.allocated_kb


def suggested_range_seconds(longest_seconds: float) -> float:
    """A 1-2-5 range width that spreads the pauses over a readable number of rows."""
    width_ms = 1
    while True:
        for factor in (1, 2, 5):
            if longest_seconds * 1000 <= width_ms * factor * SUGGESTED_MAX_RANGES:
                return width_ms * factor / 1000
        width_ms *= 10


def sla_pause_ranges(events: list[GCEvent]) -> list[PauseRange]:
    """Group pauses into human SLA latency buckets (<10ms, 10-50ms, ..., >=5s)."""
    if not events:
        return []
    bounds: list[tuple[float, float | None]] = list(
        zip((0.0, *SLA_BOUNDARIES_SECONDS), (*SLA_BOUNDARIES_SECONDS, None), strict=True)
    )
    counts = [0] * len(bounds)
    totals = [0.0] * len(bounds)
    all_seconds = 0.0
    for event in events:
        duration = event.pause_time_seconds
        all_seconds += duration
        placed = len(bounds) - 1
        for index, (_, upper) in enumerate(bounds):
            if upper is not None and duration < upper:
                placed = index
                break
        counts[placed] += 1
        totals[placed] += duration
    total_count = len(events)
    return [
        PauseRange(
            low_seconds=lower,
            high_seconds=math.inf if upper is None else upper,
            count=counts[index],
            share_percentage=counts[index] / total_count * 100,
            total_seconds=totals[index],
            time_share_percentage=totals[index] / all_seconds * 100 if all_seconds > 0 else 0.0,
        )
        for index, (lower, upper) in enumerate(bounds)
        if counts[index] > 0
    ]


def pause_ranges(events: list[GCEvent], width_seconds: float) -> list[PauseRange]:
    """Pauses counted by length, shortest first; ranges without pauses are left out.

    Counted in whole nanoseconds: in floating point, a 0.06 s pause would land below 0.06.
    """
    width = round(width_seconds * NANOSECONDS)
    if width <= 0:
        raise ValueError("The range width must be above zero")
    if not events:
        return []
    counts: Counter[int] = Counter()
    totals: dict[int, float] = {}
    all_seconds = 0.0
    for event in events:
        bucket = round(event.pause_time_seconds * NANOSECONDS) // width
        counts[bucket] += 1
        totals[bucket] = totals.get(bucket, 0.0) + event.pause_time_seconds
        all_seconds += event.pause_time_seconds
    return [
        PauseRange(
            low_seconds=index * width / NANOSECONDS,
            high_seconds=(index + 1) * width / NANOSECONDS,
            count=count,
            share_percentage=count / len(events) * 100,
            total_seconds=totals[index],
            time_share_percentage=totals[index] / all_seconds * 100 if all_seconds > 0 else 0.0,
        )
        for index, count in sorted(counts.items())
    ]


def cause_totals(events: list[GCEvent]) -> list[CauseTotals]:
    """Pauses grouped by cause, the most time-consuming first."""
    by_cause: dict[str, list[GCEvent]] = {}
    for event in events:
        by_cause.setdefault(event.cause or "(cause not logged)", []).append(event)
    all_seconds = sum(event.pause_time_seconds for event in events)
    rows: list[CauseTotals] = []
    for cause, caused in by_cause.items():
        seconds = [event.pause_time_seconds for event in caused]
        total = sum(seconds)
        rows.append(
            CauseTotals(
                cause=cause,
                kinds=", ".join(
                    kind for kind, _ in Counter(e.gc_kind for e in caused).most_common()
                ),
                count=len(caused),
                average_seconds=total / len(caused),
                longest_seconds=max(seconds),
                total_seconds=total,
                share_percentage=total / all_seconds * 100 if all_seconds else 0.0,
            )
        )
    return sorted(rows, key=lambda row: (-row.total_seconds, row.cause))


def _largest(events: list[GCEvent], size: Callable[[GCEvent], int | None]) -> int | None:
    return max((kb for event in events if (kb := size(event)) is not None), default=None)


def space_sizes(
    events: list[GCEvent],
    *,
    is_g1: bool,
    max_heap_kb: int | None = None,
    max_metaspace_kb: int | None = None,
) -> list[SpaceSizes]:
    """Heap and spaces: configured max, peak committed and peaks before/after GC.

    "After" peaks use only pauses that collect, like the report. G1 moves regions between
    young and old within the heap, so neither has an allocated size of its own.
    """
    with_heap = [event for event in events if event.has_heap_data]
    collecting = [event for event in with_heap if event.gc_kind in COLLECTING_KINDS]
    in_collections = [event for event in events if event.gc_kind in COLLECTING_KINDS]

    def survivor_after(event: GCEvent) -> int | None:
        if event.survivor_after_kb is not None:
            return event.survivor_after_kb
        if event.survivor_capacity_kb is None or event.survivor_used_percentage is None:
            return None
        return round(event.survivor_capacity_kb * event.survivor_used_percentage / 100)

    rows = [
        SpaceSizes(
            "Heap",
            max_heap_kb,
            _largest(with_heap, lambda e: e.heap_total_kb),
            _largest(with_heap, lambda e: e.heap_before_kb),
            _largest(collecting, lambda e: e.heap_after_kb),
        ),
        SpaceSizes(
            "Young",
            None,
            _largest(events, lambda e: e.young_total_kb),
            _largest(events, lambda e: e.young_before_kb),
            _largest(in_collections, lambda e: e.young_after_kb),
        ),
        SpaceSizes(
            "Eden",
            None,
            None,
            _largest(events, lambda e: e.eden_before_kb),
            _largest(in_collections, lambda e: e.eden_after_kb),
        ),
        SpaceSizes(
            "Survivor",
            None,
            _largest(events, lambda e: e.survivor_capacity_kb),
            _largest(events, lambda e: e.survivor_before_kb),
            _largest(in_collections, survivor_after),
        ),
        SpaceSizes(
            "Old (with humongous)" if is_g1 else "Old",
            None,
            None if is_g1 else _largest(events, lambda e: e.old_total_kb),
            _largest(events, lambda e: e.old_before_kb),
            _largest(
                in_collections,
                lambda e: (
                    None if OLD_AFTER_ABOVE_CAPACITY in e.data_inconsistencies else e.old_after_kb
                ),
            ),
        ),
        SpaceSizes(
            "Humongous",
            None,
            None,
            _largest(events, lambda e: e.humongous_before_kb),
            _largest(in_collections, lambda e: e.humongous_after_kb),
        ),
        SpaceSizes(
            "Metaspace",
            max_metaspace_kb,
            None,
            _largest(events, lambda e: e.metaspace_before_kb),
            _largest(events, lambda e: e.metaspace_after_kb),
        ),
    ]
    return [row for row in rows if (row.peak_before_kb, row.peak_after_kb) != (None, None)]


def event_flags(event: GCEvent) -> list[str]:
    """Short diagnostic badges for one pause (failures, concurrent start, CPU anomalies)."""
    flags: list[str] = []
    if event.evacuation_failed:
        reason = f" ({event.evacuation_failure_reason})" if event.evacuation_failure_reason else ""
        flags.append(f"Evac fail{reason}")
    if event.to_space_exhausted:
        flags.append("To-space exhausted")
    if event.promotion_failed:
        flags.append("Promotion fail")
    if event.concurrent_mode_failure:
        flags.append("CMF")
    if event.concurrent_start:
        flags.append("Concurrent start")
    if event.humongous_detected:
        flags.append("Humongous")
    flags.extend(
        classify_cpu_stall(event.cpu_user_seconds, event.cpu_sys_seconds, event.cpu_real_seconds)
    )
    return flags


def format_event_details(event: GCEvent) -> str:
    """Compact multi-line summary of every parsed metric for ``event``."""
    parts: list[str] = [
        f"{event.gc_kind} ({event.cause or 'cause not logged'})  ·  "
        f"{format_duration(event.pause_time_seconds)}"
    ]
    if event.has_heap_data:
        reclaimed = event.heap_before_kb - event.heap_after_kb
        sign = "+" if reclaimed < 0 else ""
        parts.append(
            f"Heap: {format_size_kb(event.heap_before_kb)} → {format_size_kb(event.heap_after_kb)} "
            f"of {format_size_kb(event.heap_total_kb)} "
            f"(freed {sign}{format_size_kb(abs(reclaimed))})"
            if reclaimed >= 0
            else f"Heap: {format_size_kb(event.heap_before_kb)} → "
            f"{format_size_kb(event.heap_after_kb)} of {format_size_kb(event.heap_total_kb)} "
            f"(grew {format_size_kb(-reclaimed)})"
        )
    spaces: list[str] = []
    for label, before, after in (
        ("Young", event.young_before_kb, event.young_after_kb),
        ("Eden", event.eden_before_kb, event.eden_after_kb),
        ("Survivor", event.survivor_before_kb, event.survivor_after_kb),
        ("Old", event.old_before_kb, event.old_after_kb),
        ("Humongous", event.humongous_before_kb, event.humongous_after_kb),
        ("Metaspace", event.metaspace_before_kb, event.metaspace_after_kb),
    ):
        if before is not None and after is not None:
            spaces.append(f"{label} {format_size_kb(before)}→{format_size_kb(after)}")
        elif after is not None:
            spaces.append(f"{label} {format_size_kb(after)}")
    if spaces:
        parts.append("Spaces: " + " · ".join(spaces))
    if (
        event.cpu_user_seconds is not None
        and event.cpu_sys_seconds is not None
        and event.cpu_real_seconds is not None
    ):
        ratio = (
            f" ({(event.cpu_user_seconds + event.cpu_sys_seconds) / event.cpu_real_seconds:.1f}x)"
            if event.cpu_real_seconds > 0
            else ""
        )
        parts.append(
            f"CPU: user={event.cpu_user_seconds:.2f}s  sys={event.cpu_sys_seconds:.2f}s  "
            f"real={event.cpu_real_seconds:.2f}s{ratio}"
        )
    if flags := event_flags(event):
        parts.append("Flags: " + ", ".join(flags))
    return "\n".join(parts)


def read_log_context_at(
    source_file: str | None,
    line_number: int | None,
    *,
    before: int = LOG_CONTEXT_BEFORE,
    after: int = LOG_CONTEXT_AFTER,
) -> str:
    """Raw GC log lines around ``line_number`` (1-based) in ``source_file``."""
    if not source_file or line_number is None:
        return "Source line location unavailable for this record."
    path = Path(source_file)
    if not path.exists():
        return f"Log file is no longer available at {path}."
    target_zero = max(0, line_number - 1)
    start = max(0, target_zero - before)
    wanted = range(start, target_zero + after + 1)
    try:
        lines = read_lines_at(path, wanted)
    except OSError as exc:
        return f"Could not read {path.name}: {exc}"
    if not lines:
        return f"Line {line_number} not found in {path.name}."
    width = len(str(max(lines) + 1))
    formatted = [
        f"{'▶' if idx == target_zero else ' '} {idx + 1:>{width}} | {text.rstrip()}"
        for idx, text in sorted(lines.items())
    ]
    return f"{path.name} (line {line_number:,})\n" + "\n".join(formatted)


def format_safepoint_details(record: SideRecord) -> str:
    """Compact summary of a non-GC safepoint record."""
    op = record.operation or "non-GC safepoint"
    parts = [f"Non-GC safepoint ({op})  ·  {format_duration(record.seconds)}"]
    if record.when:
        parts.append(f"When: {record.when}")
    if record.stopping_seconds is not None:
        parts.append(f"Time to reach safepoint: {format_duration(record.stopping_seconds)}")
    if record.at_safepoint_seconds is not None:
        parts.append(f"Time at safepoint: {format_duration(record.at_safepoint_seconds)}")
    return "\n".join(parts)


def read_event_log_context(
    event: GCEvent,
    *,
    before: int = LOG_CONTEXT_BEFORE,
    after: int = LOG_CONTEXT_AFTER,
) -> str:
    """Raw GC log lines around ``event.line_number`` for direct verification."""
    if not event.source_file or event.line_number is None:
        return "Source line location unavailable for this pause."
    return read_log_context_at(event.source_file, event.line_number, before=before, after=after)
