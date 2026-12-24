"""The numbers behind the tabs, computed from pauses without any Qt."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from ..analysis import COLLECTING_KINDS
from ..models import GCEvent

# Range widths offered first for the pause histogram: the smallest giving at most this many
SUGGESTED_MAX_RANGES = 20
NANOSECONDS = 1_000_000_000


@dataclass(frozen=True, slots=True)
class PauseRange:
    """Pauses at least ``low_seconds`` and shorter than ``high_seconds``."""

    low_seconds: float
    high_seconds: float
    count: int
    share_percentage: float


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
    allocated_kb: int | None
    peak_before_kb: int | None
    peak_after_kb: int | None

    @property
    def peak_kb(self) -> int:
        """The most this space held at either end of a pause."""
        return max(self.peak_before_kb or 0, self.peak_after_kb or 0)


def suggested_range_seconds(longest_seconds: float) -> float:
    """A 1-2-5 range width that spreads the pauses over a readable number of rows."""
    width_ms = 1
    while True:
        for factor in (1, 2, 5):
            if longest_seconds * 1000 <= width_ms * factor * SUGGESTED_MAX_RANGES:
                return width_ms * factor / 1000
        width_ms *= 10


def pause_ranges(events: list[GCEvent], width_seconds: float) -> list[PauseRange]:
    """Pauses counted by length, shortest first; ranges without pauses are left out.

    Counted in whole nanoseconds: in floating point, a 0.06 s pause would land below 0.06.
    """
    width = round(width_seconds * NANOSECONDS)
    if width <= 0:
        raise ValueError("The range width must be above zero")
    counts = Counter(round(event.pause_time_seconds * NANOSECONDS) // width for event in events)
    return [
        PauseRange(
            low_seconds=index * width / NANOSECONDS,
            high_seconds=(index + 1) * width / NANOSECONDS,
            count=count,
            share_percentage=count / len(events) * 100,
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


def space_sizes(events: list[GCEvent], *, is_g1: bool) -> list[SpaceSizes]:
    """Heap and spaces: allocated size and peaks. A space the log never mentions is left out.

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
            _largest(with_heap, lambda e: e.heap_total_kb),
            _largest(with_heap, lambda e: e.heap_before_kb),
            _largest(collecting, lambda e: e.heap_after_kb),
        ),
        SpaceSizes(
            "Young",
            _largest(events, lambda e: e.young_total_kb),
            _largest(events, lambda e: e.young_before_kb),
            _largest(in_collections, lambda e: e.young_after_kb),
        ),
        SpaceSizes(
            "Eden",
            None,
            _largest(events, lambda e: e.eden_before_kb),
            _largest(in_collections, lambda e: e.eden_after_kb),
        ),
        SpaceSizes(
            "Survivor",
            _largest(events, lambda e: e.survivor_capacity_kb),
            _largest(events, lambda e: e.survivor_before_kb),
            _largest(in_collections, survivor_after),
        ),
        SpaceSizes(
            "Old (with humongous)" if is_g1 else "Old",
            None if is_g1 else _largest(events, lambda e: e.old_total_kb),
            _largest(events, lambda e: e.old_before_kb),
            _largest(in_collections, lambda e: e.old_after_kb),
        ),
        SpaceSizes(
            "Humongous",
            None,
            _largest(events, lambda e: e.humongous_before_kb),
            _largest(in_collections, lambda e: e.humongous_after_kb),
        ),
        SpaceSizes(
            "Metaspace",
            None,
            _largest(events, lambda e: e.metaspace_before_kb),
            _largest(events, lambda e: e.metaspace_after_kb),
        ),
    ]
    return [row for row in rows if (row.peak_before_kb, row.peak_after_kb) != (None, None)]
