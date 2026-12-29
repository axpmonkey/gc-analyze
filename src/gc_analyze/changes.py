"""Lasting changes in how long pauses take, and when they began.

Pauses of one kind are cut into blocks of equal count. Each block gives two figures: its
median ("typical") and its longest pause ("slowest"), because a change often shows in only one
of them. Pettitt's rank test finds the most likely change point in a row of blocks. It is not
fooled by a few extreme pauses, but values that drift or follow the time of day also pass it,
so a change must also be large and must hold: nearly every block after it has to differ from
nearly every block before it.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from itertools import pairwise
from statistics import median
from typing import Literal

from .models import GC_KINDS, GCEvent, PauseChange, PauseChangeMeasure

MIN_PAUSES_PER_BLOCK = 10
MIN_BLOCKS = 12
MAX_BLOCKS = 48
MIN_BLOCKS_PER_SIDE = 4
SIGNIFICANCE = 0.001
# Share of (before, after) block pairs that differ in the direction of the change
MIN_SEPARATION = 0.95
MIN_RATIO = 1.5
MIN_DIFFERENCE_SECONDS = 0.05


def find_change_point(values: list[float]) -> tuple[int, float]:
    """Pettitt's test: (first index after the most likely change, approximate p-value)."""
    count = len(values)
    if count < 2:
        return 0, 1.0
    best_index, best_statistic, statistic = 0, 0, 0
    for index, value in enumerate(values[:-1]):
        statistic += sum((value > other) - (value < other) for other in values)
        if abs(statistic) > abs(best_statistic):
            best_index, best_statistic = index + 1, statistic
    p_value = 2 * math.exp(-6 * best_statistic**2 / (count**3 + count**2))
    return best_index, min(1.0, p_value)


def _separation(before: list[float], after: list[float]) -> float:
    """Share of (before, after) pairs that rise; 0.5 means no difference."""
    rising = sum((b < a) + 0.5 * (b == a) for b in before for a in after)
    return rising / (len(before) * len(after))


def _block_values(name: Literal["typical", "slowest"], blocks: list[list[GCEvent]]) -> list[float]:
    figure: Callable[[list[float]], float] = median if name == "typical" else max
    return [figure([event.pause_time_seconds for event in block]) for block in blocks]


def _measure(
    name: Literal["typical", "slowest"], blocks: list[list[GCEvent]]
) -> tuple[int, PauseChangeMeasure] | None:
    values = _block_values(name, blocks)
    index, p_value = find_change_point(values)
    before, after = values[:index], values[index:]
    if p_value >= SIGNIFICANCE or min(len(before), len(after)) < MIN_BLOCKS_PER_SIDE:
        return None
    old, new = median(before), median(after)
    if abs(new - old) < MIN_DIFFERENCE_SECONDS or max(old, new) < MIN_RATIO * min(old, new):
        return None
    separation = _separation(before, after)
    if max(separation, 1 - separation) < MIN_SEPARATION:
        return None
    # Reject smooth monotonic drift: a real regime change jumps at the boundary, whereas a
    # linear ramp splits at the midpoint with only a tiny step between adjacent blocks.
    edge_width = max(2, min(3, len(before) // 3, len(after) // 3))
    local_shift = median(after[:edge_width]) - median(before[-edge_width:])
    direction = 1.0 if new > old else -1.0
    if local_shift * direction < 0.5 * abs(new - old):
        return None
    return index, PauseChangeMeasure(name=name, before_seconds=old, after_seconds=new)


# Maximum block-index gap for combining "typical" and "slowest" into a single PauseChange
MAX_COMBINED_INDEX_GAP = 2


def _build_change(
    kind: str,
    pauses: list[GCEvent],
    edges: list[int],
    block_count: int,
    index: int,
    measures: list[PauseChangeMeasure],
) -> PauseChange:
    earlier, later = pauses[: edges[index]], pauses[edges[index] :]
    first = later[0]
    return PauseChange(
        kind=kind,
        began=first.timestamp,
        wall_clock=first.wall_clock,
        uptime_seconds=first.uptime_seconds,
        pauses_before=len(earlier),
        pauses_after=len(later),
        pauses_per_block=len(pauses) // block_count,
        hours_before=_hours(earlier[0], first),
        hours_after=_hours(first, later[-1]),
        measures=measures,
        heap_before_gc_kb=(_median_heap(earlier), _median_heap(later)),
        pauses_per_hour=(_per_hour(earlier), _per_hour(later)),
    )


def find_pause_changes(events: list[GCEvent], *, warmup_seconds: float) -> list[PauseChange]:
    """Lasting changes in pause length within one JVM run, by kind of pause.

    ``events`` are in time order. Start-up pauses are left out.
    """
    changes: list[PauseChange] = []
    for kind in GC_KINDS:
        pauses = [
            event
            for event in events
            if event.gc_kind == kind
            and (event.uptime_seconds is None or event.uptime_seconds >= warmup_seconds)
        ]
        block_count = min(MAX_BLOCKS, len(pauses) // MIN_PAUSES_PER_BLOCK)
        if block_count < MIN_BLOCKS:
            continue
        edges = [round(index * len(pauses) / block_count) for index in range(block_count + 1)]
        blocks = [pauses[start:end] for start, end in pairwise(edges)]
        found = [result for name in ("typical", "slowest") if (result := _measure(name, blocks))]
        if not found:
            continue
        if len(found) == 2:
            (idx_a, meas_a), (idx_b, meas_b) = found
            same_direction = (meas_a.after_seconds > meas_a.before_seconds) == (
                meas_b.after_seconds > meas_b.before_seconds
            )
            if same_direction and abs(idx_a - idx_b) <= MAX_COMBINED_INDEX_GAP:
                # Recompute both measures at the shared change point so before/after match began
                index = idx_a if _ratio(meas_a) >= _ratio(meas_b) else idx_b
                aligned = [
                    PauseChangeMeasure(
                        name=measure.name,
                        before_seconds=median(values[:index]),
                        after_seconds=median(values[index:]),
                    )
                    for _, measure in found
                    for values in (_block_values(measure.name, blocks),)
                ]
                changes.append(_build_change(kind, pauses, edges, block_count, index, aligned))
            else:
                for index, measure in found:
                    changes.append(
                        _build_change(kind, pauses, edges, block_count, index, [measure])
                    )
        else:
            index, measure = found[0]
            changes.append(_build_change(kind, pauses, edges, block_count, index, [measure]))
    return changes


def _ratio(measure: PauseChangeMeasure) -> float:
    low, high = sorted((measure.before_seconds, measure.after_seconds))
    return high / low if low > 0 else math.inf


def _median_heap(events: list[GCEvent]) -> int | None:
    sizes = [event.heap_before_kb for event in events if event.has_heap_data]
    return round(median(sizes)) if sizes else None


def _hours(first: GCEvent, last: GCEvent) -> float:
    return (last.timestamp - first.timestamp).total_seconds() / 3600


def _per_hour(events: list[GCEvent]) -> float | None:
    hours = _hours(events[0], events[-1])
    return (len(events) - 1) / hours if hours > 0 else None
