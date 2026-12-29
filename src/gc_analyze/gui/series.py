"""Everything the timeline can draw, computed from an ``AnalysisResult`` without any Qt.

Times are seconds since the Unix epoch, or JVM uptime in seconds for a log without a wall
clock. A series the log cannot supply is kept with the reason, so the window can say why it
is missing instead of drawing it as zero.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from statistics import median
from typing import Literal

import numpy as np
from numpy.typing import NDArray

from ..analysis import (
    classify_safepoints,
    format_duration,
    format_size_kb,
    merge_intervals,
    percentile_sorted,
)
from ..events import OLD_AFTER_ABOVE_CAPACITY
from ..models import GC_KINDS, FloorPoint, FloorTrend, GCEvent, JVMRestart, SideRecord
from ..pipeline import AnalysisResult
from .choices import SAFEPOINT_KEY

type FloatArray = NDArray[np.float64]
type Panel = Literal["heap", "spaces", "metaspace", "pauses", "rates", "share"]
type SeriesStyle = Literal["line", "points", "bars"]
type SizePair = tuple[int | None, int | None]  # KB before and after a pause
type RateSample = tuple[int, float, float, float]  # (segment, moment, kb, mutator_seconds)

KB_PER_MB = 1024.0
KB_PER_GB = 1024.0 * 1024.0
NOT_RECORDED = "This log does not record it"
# Slice lengths for the share of time paused; the shortest giving at most SHARE_MAX_SLICES
SHARE_SLICE_SECONDS: tuple[float, ...] = (
    *(1.0, 5.0, 10.0, 30.0, 60.0, 300.0, 600.0, 900.0, 1800.0),
    *(3600.0, 7200.0, 10800.0, 21600.0, 43200.0, 86400.0),
)
SHARE_MAX_SLICES = 240
RATE_MAX_SLICES = 180


@dataclass(frozen=True, slots=True)
class PlotSeries:
    """One line, set of points or set of bars that can be switched on and off."""

    key: str
    label: str
    panel: Panel
    style: SeriesStyle
    x: FloatArray
    y: FloatArray
    unavailable_reason: str | None = None
    is_monotonic: bool = True


@dataclass(frozen=True, slots=True)
class TimelineData:
    """The analyzed pauses, ready to plot."""

    series: dict[str, PlotSeries]
    events: list[GCEvent]  # by pause start, in step with the arrays below
    pause_starts: FloatArray
    pause_seconds: FloatArray
    full_gc_times: FloatArray
    failure_times: FloatArray
    failures_unavailable_reason: str | None
    change_times: FloatArray
    change_descriptions: list[str]
    changes_unavailable_reason: str | None
    safepoint_events: list[SideRecord]
    safepoint_times: FloatArray
    safepoint_seconds: FloatArray
    cycle_starts: FloatArray
    cycle_ends: FloatArray
    cycles_unavailable_reason: str | None
    restarts: list[JVMRestart]  # those inside the time shown, in step with the two arrays below
    restart_gap_starts: FloatArray  # last log line of the earlier run
    restart_times: FloatArray  # start of the new run
    restarts_unavailable_reason: str | None
    pause_spans: list[tuple[float, float]]  # sorted and non-overlapping, like run_spans
    run_spans: list[tuple[float, float]]
    wall_clock: bool
    utc_offset_seconds: float
    start: float
    end: float
    metaspace_unit: Literal["MiB", "GiB"] = "MiB"
    pause_warning_seconds: float = 5.0
    max_gc_pause_seconds: float | None = None
    ihop_gb: float | None = None
    ihop_label: str = ""
    ihop_panel: Panel = "heap"
    offset_times: FloatArray = field(default_factory=lambda: np.asarray([], dtype=np.float64))
    offset_values: FloatArray = field(default_factory=lambda: np.asarray([], dtype=np.float64))
    pause_ends: FloatArray = field(default_factory=lambda: np.asarray([], dtype=np.float64))
    max_pause_seconds: float = 0.0
    alloc_samples: list[RateSample] = field(default_factory=list[RateSample])
    promo_samples: list[RateSample] = field(default_factory=list[RateSample])
    run_end_by_segment: dict[int, float] = field(default_factory=dict[int, float])

    def _effective_pause_ends(self) -> FloatArray:
        if self.pause_ends.size == self.pause_starts.size:
            return self.pause_ends
        return self.pause_starts + self.pause_seconds

    def _effective_max_pause(self) -> float:
        if self.max_pause_seconds > 0:
            return self.max_pause_seconds
        return float(self.pause_seconds.max()) if self.pause_seconds.size else 0.0

    def utc_offset_at(self, moment: float) -> float:
        """UTC offset in seconds at ``moment``, accounting for DST transitions in the log."""
        if not self.offset_times.size:
            return self.utc_offset_seconds
        index = int(np.searchsorted(self.offset_times, moment, side="right")) - 1
        return float(self.offset_values[max(0, index)])

    def restart_near(self, moment: float, tolerance_seconds: float) -> JVMRestart | None:
        """The restart whose gap or start is within reach of ``moment``."""
        near = np.flatnonzero(
            (self.restart_gap_starts - tolerance_seconds <= moment)
            & (moment <= self.restart_times + tolerance_seconds)
        )
        return self.restarts[int(near[0])] if near.size else None

    def change_near(self, moment: float, tolerance_seconds: float) -> str | None:
        """Description of a detected regime or floor step change near ``moment``."""
        if not self.change_times.size:
            return None
        distances = np.abs(self.change_times - moment)
        index = int(np.argmin(distances))
        if float(distances[index]) <= tolerance_seconds:
            return self.change_descriptions[index]
        return None

    def safepoint_near(self, moment: float, tolerance_seconds: float) -> SideRecord | None:
        """Longest non-GC safepoint within reach of ``moment``."""
        if not self.safepoint_times.size:
            return None
        low = int(np.searchsorted(self.safepoint_times, moment - tolerance_seconds, side="left"))
        high = int(np.searchsorted(self.safepoint_times, moment + tolerance_seconds, side="right"))
        if high <= low:
            return None
        best = low + int(np.argmax(self.safepoint_seconds[low:high]))
        return self.safepoint_events[best]

    def longest_pause_near(
        self,
        moment: float,
        tolerance_seconds: float,
        *,
        allowed_kinds: frozenset[str] | None = None,
    ) -> tuple[int, int] | None:
        """(event index, pauses in reach): the longest pause overlapping ``moment ± tolerance``.

        Matches both pause starts and pause ends (so clicking a unified-log pause-end
        timestamp of a >2 s pause still selects that pause).
        """
        if not self.pause_starts.size:
            return None
        max_pause = self._effective_max_pause()
        ends = self._effective_pause_ends()
        low = int(
            np.searchsorted(self.pause_starts, moment - tolerance_seconds - max_pause, side="left")
        )
        high = int(np.searchsorted(self.pause_starts, moment + tolerance_seconds, side="right"))
        if high <= low:
            return None
        rel = np.flatnonzero(ends[low:high] >= moment - tolerance_seconds)
        if not rel.size:
            return None
        candidates = low + rel
        if allowed_kinds is not None:
            filtered = [
                int(idx)
                for idx in candidates.tolist()
                if self.events[int(idx)].gc_kind in allowed_kinds
            ]
            if not filtered:
                return None
            best = max(filtered, key=lambda idx: float(self.pause_seconds[idx]))
            return best, len(filtered)
        best = int(candidates[int(np.argmax(self.pause_seconds[candidates]))])
        return best, int(candidates.size)

    def window_stats(self, low: float, high: float) -> str:
        """Concise live stats for a highlighted time span ``[low, high]``.

        Includes pauses that straddle ``low`` or ``high`` (matching ``filter_window`` and
        ``pause_spans``) so count, max pause and % paused always agree.
        """
        if high <= low:
            return ""
        max_pause = self._effective_max_pause()
        ends = self._effective_pause_ends()
        cand_low = int(np.searchsorted(self.pause_starts, low - max_pause, side="left"))
        cand_high = int(np.searchsorted(self.pause_starts, high, side="right"))
        indices = [
            idx
            for idx in range(cand_low, cand_high)
            if float(ends[idx]) > low and float(self.pause_starts[idx]) < high
        ]
        if not indices:
            return f"Selection ({format_duration(high - low)}): no GC pauses"
        slice_pauses = sorted(float(self.pause_seconds[idx]) for idx in indices)
        count = len(slice_pauses)
        longest = slice_pauses[-1]
        edges = _array([low, high])
        paused = float(np.diff(_overlap_up_to(self.pause_spans, edges))[0])
        observed = float(np.diff(_overlap_up_to(self.run_spans, edges))[0])
        share = f" · {paused / observed * 100:.1f}% paused" if observed > 0 else ""
        full_count = sum(1 for idx in indices if self.events[idx].gc_kind == "Full")
        full_text = f" · {full_count} Full" if full_count else ""
        p99 = (
            f" · P99 {format_duration(percentile_sorted(slice_pauses, 99))}"
            if count >= 100
            else f" · P95 {format_duration(percentile_sorted(slice_pauses, 95))}"
        )
        return (
            f"Selected {format_duration(high - low)}: {count:,} pauses{full_text}"
            f"{p99} · Max {format_duration(longest)}{share}"
        )


def _array(values: list[float]) -> FloatArray:
    return np.asarray(values, dtype=np.float64)


def downsample_peak(
    x: FloatArray, y: FloatArray, max_buckets: int = 2000
) -> tuple[FloatArray, FloatArray]:
    """NaN-safe, tail-preserving peak downsampling per contiguous finite run segment.

    Unlike pyqtgraph's built-in peak downsampling (which contaminates buckets containing NaN
    run separators and drops the final ``len % ds`` tail points), this splits on NaN, keeps
    every segment's remainder tail, and preserves exact min/max extremes in every bucket.
    """
    if x.size <= max_buckets * 2:
        return x, y
    finite = np.isfinite(x) & np.isfinite(y)
    if not finite.any():
        return x[:0], y[:0]
    padded = np.concatenate(([False], finite, [False]))
    starts = np.flatnonzero(padded[1:] & ~padded[:-1])
    ends = np.flatnonzero(~padded[1:] & padded[:-1])
    total_finite = int(np.sum(ends - starts))
    if total_finite <= max_buckets * 2:
        return x, y
    out_x: list[FloatArray] = []
    out_y: list[FloatArray] = []
    for seg_index, (seg_start, seg_end) in enumerate(
        zip(starts.tolist(), ends.tolist(), strict=True)
    ):
        if seg_index > 0:
            out_x.append(np.asarray([x[seg_start]], dtype=np.float64))
            out_y.append(np.asarray([np.nan], dtype=np.float64))
        sx, sy = x[seg_start:seg_end], y[seg_start:seg_end]
        budget = max(2, round(max_buckets * (sx.size / total_finite)))
        if sx.size <= budget * 2:
            out_x.append(sx)
            out_y.append(sy)
            continue
        # Pin exact first and last endpoints so connecting lines across idle gaps stay anchored.
        out_x.append(sx[:1])
        out_y.append(sy[:1])
        inner_x, inner_y = sx[1:-1], sy[1:-1]
        ds = max(2, inner_x.size // budget)
        n = inner_x.size // ds
        full = n * ds
        if n > 0:
            y2 = inner_y[:full].reshape((n, ds))
            x_mid = inner_x[ds // 2 : full : ds]
            x1 = np.repeat(x_mid, 2)
            y1 = np.empty(n * 2, dtype=np.float64)
            y1[0::2] = y2.max(axis=1)
            y1[1::2] = y2.min(axis=1)
            out_x.append(x1)
            out_y.append(y1)
        if full < inner_x.size:
            tail_x = inner_x[full:]
            tail_y = inner_y[full:]
            mid = tail_x[tail_x.size // 2]
            out_x.append(np.asarray([mid, mid], dtype=np.float64))
            out_y.append(np.asarray([tail_y.max(), tail_y.min()], dtype=np.float64))
        out_x.append(sx[-1:])
        out_y.append(sy[-1:])
    return np.concatenate(out_x), np.concatenate(out_y)


def thin_scatter_points(
    x: FloatArray, y: FloatArray, max_buckets: int = 1500, *, keep_min: bool = False
) -> tuple[FloatArray, FloatArray]:
    """Keep the longest point per time bucket (and shortest when ``keep_min`` is set).

    Preserves exact ``(x, y)`` coordinates of real pauses without synthesizing points, so
    zoomed-out views of 100k+ pauses stay responsive without hiding spikes.
    """
    if x.size <= max_buckets * 2 or max_buckets <= 0:
        return x, y
    finite = np.isfinite(x) & np.isfinite(y)
    if not finite.all():
        x, y = x[finite], y[finite]
        if x.size <= max_buckets * 2:
            return x, y
    if x.size > 1 and not bool(np.all(np.diff(x) >= 0)):
        order = np.argsort(x, kind="stable")
        x, y = x[order], y[order]
    low, high = float(x[0]), float(x[-1])
    span = high - low
    if span <= 0:
        best = int(np.argmax(y))
        if keep_min:
            low_idx = int(np.argmin(y))
            if low_idx != best:
                chosen_pair = sorted((low_idx, best))
                return x[chosen_pair], y[chosen_pair]
        return x[best : best + 1], y[best : best + 1]
    bucket = np.minimum(((x - low) / span * max_buckets).astype(np.int64), max_buckets - 1)
    change = np.flatnonzero(bucket[1:] != bucket[:-1]) + 1
    starts = np.concatenate(([0], change))
    ends = np.concatenate((change, [x.size]))
    indices: list[int] = []
    for start, end in zip(starts.tolist(), ends.tolist(), strict=True):
        seg_y = y[start:end]
        max_idx = start + int(np.argmax(seg_y))
        if keep_min:
            min_idx = start + int(np.argmin(seg_y))
            if min_idx < max_idx:
                indices.append(min_idx)
                indices.append(max_idx)
            elif min_idx > max_idx:
                indices.append(max_idx)
                indices.append(min_idx)
            else:
                indices.append(max_idx)
        else:
            indices.append(max_idx)
    chosen = np.asarray(indices, dtype=np.intp)
    return x[chosen], y[chosen]


def _before_after_line(
    events: list[GCEvent],
    sizes: Callable[[GCEvent], SizePair],
    *,
    unit_kb: float = KB_PER_GB,
) -> tuple[FloatArray, FloatArray]:
    """Occupancy rising to each pause and dropping across it, broken between JVM runs.

    Groups by JVM run so overlapping runs (two servers opened together) keep intact lines
    instead of shattering into NaN-separated singletons.
    """
    by_run: dict[int, list[GCEvent]] = {}
    for event in events:
        by_run.setdefault(event.segment, []).append(event)
    ordered_runs = sorted(by_run.values(), key=lambda run: run[0].pause_start.timestamp())
    out_x: list[FloatArray] = []
    out_y: list[FloatArray] = []
    for run_events in ordered_runs:
        xs: list[float] = []
        ys: list[float] = []
        for event in run_events:
            before, after = sizes(event)
            if before is None and after is None:
                continue
            start, end = event.pause_start.timestamp(), event.pause_end.timestamp()
            if before is not None:
                xs.append(start)
                ys.append(before / unit_kb)
            if after is not None:
                xs.append(end)
                ys.append(after / unit_kb)
        if not xs:
            continue
        # Log clocks resolve milliseconds, so back-to-back pauses within one run can overlap
        # by a hair; keep each run's own time series non-decreasing.
        rx = np.maximum.accumulate(_array(xs))
        ry = _array(ys)
        if out_x:
            out_x.append(np.asarray([rx[0]], dtype=np.float64))
            out_y.append(np.asarray([np.nan], dtype=np.float64))
        out_x.append(rx)
        out_y.append(ry)
    if not out_x:
        return _array([]), _array([])
    return np.concatenate(out_x), np.concatenate(out_y)


def _heap(event: GCEvent) -> SizePair:
    return (event.heap_before_kb, event.heap_after_kb) if event.has_heap_data else (None, None)


def _heap_after(event: GCEvent) -> SizePair:
    collected = event.has_heap_data and event.gc_kind in ("Young", "Mixed", "Full")
    return None, event.heap_after_kb if collected else None


def _survivor(event: GCEvent) -> SizePair:
    if event.survivor_after_kb is not None:
        return event.survivor_before_kb, event.survivor_after_kb
    if event.survivor_capacity_kb is not None and event.survivor_used_percentage is not None:
        # Java 8 -XX:+PrintHeapAtGC: capacity and whole percent used, after the pause only
        used = event.survivor_capacity_kb * event.survivor_used_percentage / 100
        return None, round(used)
    return None, None


def _committed_line(events: list[GCEvent]) -> tuple[FloatArray, FloatArray]:
    """Committed heap as steps: it changes in a pause and holds until the next one."""
    committed: dict[int, tuple[int, int]] = {}
    previous_by_run: dict[int, GCEvent] = {}
    for event in events:
        if not event.has_heap_data:
            continue
        previous = previous_by_run.get(event.segment)
        before = previous.heap_total_kb if previous is not None else event.heap_total_kb
        committed[id(event)] = (before, event.heap_total_kb)
        previous_by_run[event.segment] = event
    return _before_after_line(events, lambda event: committed.get(id(event), (None, None)))


def _max_heap_line(
    events: list[GCEvent], max_heap_by_run: dict[int, int | None]
) -> tuple[FloatArray, FloatArray]:
    """One level per JVM run, over the time that run was observed."""
    xs: list[float] = []
    ys: list[float] = []
    for run, (start, end) in sorted(_run_spans(events).items(), key=lambda item: item[1][0]):
        capacity = max_heap_by_run.get(run)
        if capacity is None:
            continue
        if xs:
            xs.append(start)
            ys.append(float("nan"))
        xs += [start, end]
        ys += [capacity / KB_PER_GB] * 2
    return _array(xs), _array(ys)


def _run_spans(events: list[GCEvent]) -> dict[int, tuple[float, float]]:
    spans: dict[int, tuple[float, float]] = {}
    for event in events:
        start, end = event.pause_start.timestamp(), event.pause_end.timestamp()
        low, high = spans.get(event.segment, (start, end))
        spans[event.segment] = min(low, start), max(high, end)
    return spans


def bucket_rate_samples(
    samples: list[RateSample],
    span_seconds: float,
    *,
    window: tuple[float, float] | None = None,
    run_end_by_segment: dict[int, float] | None = None,
) -> tuple[FloatArray, FloatArray]:
    """Aggregate ``(segment, moment, kb, mutator_seconds)`` into time-weighted MiB/s buckets."""
    if not samples:
        return _array([]), _array([])
    if window is not None:
        low, high = window
        effective_span = max(high - low, 1.0)
        pad = effective_span * 0.1
        active = [s for s in samples if low - pad <= s[1] <= high + pad]
    else:
        effective_span = max(span_seconds, 1.0)
        active = samples
    if not active:
        return _array([]), _array([])
    by_run: dict[int, list[tuple[float, float, float]]] = {}
    for segment, moment, kb, seconds in active:
        by_run.setdefault(segment, []).append((moment, kb, seconds))
    slice_len = max(1.0, share_slice_length(effective_span))
    # Choose a slice giving up to RATE_MAX_SLICES buckets for readable rate curves
    if effective_span / slice_len > RATE_MAX_SLICES:
        slice_len = effective_span / RATE_MAX_SLICES
    out_x: list[FloatArray] = []
    out_y: list[FloatArray] = []
    ends = run_end_by_segment or {}
    for segment, run_samples in sorted(by_run.items(), key=lambda item: item[1][0][0]):
        origin = run_samples[0][0]
        run_end = ends.get(segment, run_samples[-1][0])
        buckets: dict[int, list[float]] = {}
        for moment, kb, seconds in run_samples:
            idx = int((moment - origin) // slice_len)
            acc = buckets.get(idx)
            if acc is None:
                buckets[idx] = [kb, seconds]
            else:
                acc[0] += kb
                acc[1] += seconds
        xs: list[float] = []
        ys: list[float] = []
        for idx in sorted(buckets):
            kb, seconds = buckets[idx]
            if seconds > 0:
                xs.append(min(run_end, origin + (idx + 0.5) * slice_len))
                ys.append(kb / KB_PER_MB / seconds)
        if not xs:
            continue
        if out_x:
            out_x.append(np.asarray([xs[0]], dtype=np.float64))
            out_y.append(np.asarray([np.nan], dtype=np.float64))
        out_x.append(_array(xs))
        out_y.append(_array(ys))
    if not out_x:
        return _array([]), _array([])
    return np.concatenate(out_x), np.concatenate(out_y)


def _allocation_rate_samples(events: list[GCEvent], *, whole_heap: bool) -> list[RateSample]:
    """Per-interval allocation samples matching ``analysis._ordered_allocation_rate``."""
    by_run: dict[int, list[GCEvent]] = {}
    for event in events:
        by_run.setdefault(event.segment, []).append(event)
    samples: list[RateSample] = []
    for segment, run_events in by_run.items():
        use_young = (
            not whole_heap
            and sum(
                1
                for e in run_events
                if e.young_before_kb is not None and e.young_after_kb is not None
            )
            >= 2
        )
        last_end: float | None = None
        previous_after: int | None = None
        cycle_seconds = 0.0
        for event in run_events:
            start = event.pause_start.timestamp()
            end = event.pause_end.timestamp()
            if use_young:
                has_sizes = event.young_before_kb is not None and event.young_after_kb is not None
                before_kb = event.young_before_kb or 0
                after_kb = event.young_after_kb or 0
            else:
                has_sizes = event.has_heap_data
                before_kb = event.heap_before_kb
                after_kb = event.heap_after_kb
            if last_end is None:
                last_end = end
                previous_after = after_kb if has_sizes else None
                cycle_seconds = 0.0
                continue
            if start > last_end:
                cycle_seconds += start - last_end
            last_end = max(last_end, end)
            if has_sizes:
                if previous_after is not None and cycle_seconds > 0:
                    samples.append(
                        (segment, start, float(max(0, before_kb - previous_after)), cycle_seconds)
                    )
                previous_after = after_kb
                cycle_seconds = 0.0
            elif event.gc_kind in ("Young", "Mixed", "Full"):
                previous_after = None
                cycle_seconds = 0.0
    return samples


def _promotion_rate_samples(events: list[GCEvent]) -> list[RateSample]:
    """Per-interval promotion samples matching ``analysis._ordered_promotion_rate``."""
    by_run: dict[int, list[GCEvent]] = {}
    for event in events:
        by_run.setdefault(event.segment, []).append(event)
    samples: list[RateSample] = []
    for segment, run_events in by_run.items():
        last_end: float | None = None
        has_collecting = False
        cycle_seconds = 0.0
        for event in run_events:
            start = event.pause_start.timestamp()
            end = event.pause_end.timestamp()
            if last_end is None:
                last_end = end
                has_collecting = event.gc_kind in ("Young", "Mixed", "Full")
                cycle_seconds = 0.0
                continue
            if start > last_end:
                cycle_seconds += start - last_end
            last_end = max(last_end, end)
            if event.gc_kind not in ("Young", "Mixed", "Full"):
                continue
            if (
                has_collecting
                and cycle_seconds > 0
                and event.gc_kind == "Young"
                and event.old_before_kb is not None
                and event.old_after_kb is not None
                and OLD_AFTER_ABOVE_CAPACITY not in event.data_inconsistencies
            ):
                promoted = (
                    event.promoted_kb
                    if event.promoted_kb is not None
                    else max(0, event.old_after_kb - event.old_before_kb)
                )
                samples.append((segment, start, float(promoted), cycle_seconds))
            has_collecting = True
            cycle_seconds = 0.0
    return samples


def _trend_line(
    trend: FloorTrend, floor_time: Callable[[FloorPoint], float]
) -> tuple[FloatArray, FloatArray]:
    """The reported Theil-Sen slope, through the median floor at the median time."""
    floors = trend.active_trend_floors
    if trend.slope_mb_per_hour is None or len(floors) < 2:
        return _array([]), _array([])
    times = [floor_time(floor) for floor in floors]
    gb_per_second = trend.slope_mb_per_hour / 1024 / 3600
    center_time = median(times)
    center = median(floor.value_kb for floor in floors) / KB_PER_GB
    ends = [min(times), max(times)]
    return _array(ends), _array([center + gb_per_second * (end - center_time) for end in ends])


def _overlap_up_to(spans: list[tuple[float, float]], edges: FloatArray) -> FloatArray:
    """Seconds of ``spans`` (sorted, non-overlapping) that lie before each edge."""
    starts = _array([start for start, _ in spans])
    lengths = _array([end - start for start, end in spans])
    before = np.concatenate(([0.0], np.cumsum(lengths)))
    index = np.searchsorted(starts, edges, side="right")
    inside = np.zeros_like(edges)
    entered = index > 0
    last = index[entered] - 1
    inside[entered] = np.minimum(edges[entered] - starts[last], lengths[last])
    return before[np.maximum(index - 1, 0)] + inside


def share_slice_length(span_seconds: float) -> float:
    """Slice length for the share-of-time-paused bars over a window this long."""
    for length in SHARE_SLICE_SECONDS:
        if span_seconds <= length * SHARE_MAX_SLICES:
            return length
    days = -(-span_seconds // (SHARE_MAX_SLICES * 86400.0))
    return days * 86400.0


def paused_share(
    pauses: list[tuple[float, float]],
    observed: list[tuple[float, float]],
    window: tuple[float, float] | None = None,
) -> tuple[FloatArray, FloatArray, FloatArray, float]:
    """(slice starts, % of time paused, seconds paused, slice length).

    ``pauses`` and ``observed`` (the time each JVM run covers) are merged intervals. With a
    ``window`` the slices are as fine as that much time allows; they stay on a fixed grid
    from the start of the log, so they do not shift while the view is dragged.

    The percentage is of the time a JVM was observed in the slice, so a short last slice and
    the downtime between runs do not dilute it. A slice with no observed time is NaN.
    """
    if not observed:
        return _array([]), _array([]), _array([]), 0.0
    origin, end = observed[0][0], observed[-1][1]
    low, high = window or (origin, end)
    low, high = max(low, origin), min(high, end)
    if high < low:
        return _array([]), _array([]), _array([]), 0.0
    length = share_slice_length(high - low)
    first = int((low - origin) // length)
    count = max(1, int(np.ceil((high - origin) / length)) - first)
    edges = origin + np.arange(first, first + count + 1, dtype=np.float64) * length
    paused = np.diff(_overlap_up_to(pauses, edges))
    seen = np.diff(_overlap_up_to(observed, edges))
    # Avoid small-denominator spikes when a final pause barely crosses a slice boundary:
    # slices with less than a quarter of a slice observed divide by the full slice length.
    denominator = np.where(seen >= 0.25 * length, seen, length)
    share = np.full(count, np.nan)
    np.divide(paused * 100, denominator, out=share, where=seen > 0)
    return edges[:-1], share, paused, length


def cycle_spans(records: list[SideRecord], *, wall_clock: bool) -> list[tuple[float, float]]:
    """(start, end) of each concurrent cycle or phase; the log stamps the line at its end."""
    spans: list[tuple[float, float]] = []
    for record in records:
        if record.kind != "concurrent":
            continue
        if wall_clock and record.timestamp is not None:
            end = record.timestamp.timestamp()
        elif not wall_clock and record.uptime_seconds is not None:
            end = record.uptime_seconds
        else:
            continue
        spans.append((end - record.seconds, end))
    return merge_intervals(spans)


def _non_gc_safepoint_points(
    records: list[SideRecord], events: list[GCEvent], *, wall_clock: bool
) -> tuple[list[SideRecord], FloatArray, FloatArray]:
    """Non-GC safepoints placed on the timeline axis, sorted by time."""
    _, non_gc, _ = classify_safepoints(records, events)
    placed: list[tuple[float, SideRecord]] = []
    for record in non_gc:
        if wall_clock and record.timestamp is not None:
            moment = record.timestamp.timestamp() - record.seconds
        elif not wall_clock and record.uptime_seconds is not None:
            moment = max(0.0, record.uptime_seconds - record.seconds)
        else:
            continue
        placed.append((moment, record))
    placed.sort(key=lambda item: item[0])
    return (
        [record for _, record in placed],
        _array([moment for moment, _ in placed]),
        _array([record.seconds for _, record in placed]),
    )


def _restarts_shown(
    result: AnalysisResult, shown_runs: set[int]
) -> tuple[list[tuple[JVMRestart, float, float]], str | None]:
    """(restart, gap start, new start) for restarts between shown runs, or why there are none."""
    if not result.restarts:
        return [], "No JVM restart in this log"
    placed = [
        (restart, restart.last_seen_at.timestamp(), restart.started_at.timestamp())
        for restart in result.restarts
        if restart.last_seen_at is not None
        and restart.started_at is not None
        and {restart.previous_run, restart.run} <= shown_runs
    ]
    if placed:
        return placed, None
    if not all(restart.wall_clock for restart in result.restarts):
        return [], "This log has no dates, so its JVM runs cannot share one time line"
    return [], 'Set "JVM run" to "All runs" to see the restarts'


def _ihop_reference(result: AnalysisResult) -> tuple[float | None, str, Panel]:
    """G1 IHOP (on Heap panel) or CMS initiating threshold (on Spaces panel against Old Gen)."""
    summary = result.summary
    heap = summary.heap
    if len(summary.max_heap_by_segment) > 1 or heap.exceeds_max_heap:
        return None, "", "heap"
    config = summary.jvm_heap_config
    if summary.is_g1:
        if not heap.max_heap_known or not heap.max_heap_kb:
            return None, "", "heap"
        max_gb = heap.max_heap_kb / KB_PER_GB
        if config and config.initiating_heap_occupancy_percent is not None:
            pct = config.initiating_heap_occupancy_percent
            return max_gb * pct / 100.0, f"IHOP {pct}%", "heap"
        if summary.g1_metrics and summary.g1_metrics.median_marking_start_pct is not None:
            pct_f = summary.g1_metrics.median_marking_start_pct
            return max_gb * pct_f / 100.0, f"Mark start ~{pct_f:.0f}%", "heap"
    elif config and config.cms_initiating_occupancy_fraction is not None:
        # CMSInitiatingOccupancyFraction is a percentage of the OLD generation, not max heap.
        old_totals = [e.old_total_kb for e in result.events if e.old_total_kb]
        if old_totals:
            old_gb = max(old_totals) / KB_PER_GB
            pct = config.cms_initiating_occupancy_fraction
            return old_gb * pct / 100.0, f"CMS threshold {pct}% of Old", "spaces"
    return None, "", "heap"


def _detected_changes(
    result: AnalysisResult,
    floor_time: Callable[[FloorPoint], float],
    *,
    wall_clock: bool,
) -> tuple[FloatArray, list[str]]:
    """Timestamps and labels of Pettitt pause changes and floor step jumps."""
    changes: list[tuple[float, str]] = []
    for change in result.summary.pause_changes:
        moment = (
            change.began.timestamp()
            if wall_clock
            else (change.uptime_seconds if change.uptime_seconds is not None else None)
        )
        if moment is None:
            continue
        direction = "longer" if change.is_worse else "shorter"
        changes.append((moment, f"Pause regime change: {change.kind} pauses became {direction}"))
    if step := result.summary.floor_trend.step_change:
        changes.append(
            (
                floor_time(step.after),
                f"Floor step jump: {format_size_kb(step.before.value_kb)} → "
                f"{format_size_kb(step.after.value_kb)}",
            )
        )
    changes.sort(key=lambda item: item[0])
    return _array([moment for moment, _ in changes]), [desc for _, desc in changes]


def build_timeline_data(result: AnalysisResult) -> TimelineData:
    """Every series for the analyzed pauses of ``result``."""
    events = sorted(result.events, key=lambda event: event.pause_start)
    trend = result.summary.floor_trend
    wall_clock = all(event.wall_clock for event in events)
    series: dict[str, PlotSeries] = {}

    def add(
        key: str,
        label: str,
        panel: Panel,
        data: tuple[FloatArray, FloatArray],
        *,
        style: SeriesStyle = "line",
        missing: str = NOT_RECORDED,
    ) -> None:
        reason = None if data[0].size else missing
        is_monotonic = bool(data[0].size <= 1 or np.all(np.diff(data[0]) >= 0))
        series[key] = PlotSeries(
            key, label, panel, style, data[0], data[1], reason, is_monotonic=is_monotonic
        )

    floor_name = "Old-gen floor" if trend.metric == "old" else "Heap floor"
    # Plot only comparable, complete floors (never uncleaned G1 Remark pauses or mixed metrics).
    floors = [
        floor
        for floor in trend.floors
        if floor.complete and (not trend.measurement or floor.measurement == trend.measurement)
    ]
    # Full/Mixed floors are left when the pause ends; CMS sweep floors are old-gen occupancy
    # *before* the next young pause starts.
    pause_ends = {event.timestamp: event.pause_end.timestamp() for event in events}
    pause_starts_by_ts = {event.timestamp: event.pause_start.timestamp() for event in events}

    def floor_time(floor: FloorPoint) -> float:
        if floor.measurement.startswith("old-generation"):
            return pause_starts_by_ts.get(floor.timestamp, floor.timestamp.timestamp())
        return pause_ends.get(floor.timestamp, floor.timestamp.timestamp())

    floor_points = (
        _array([floor_time(floor) for floor in floors]),
        _array([floor.value_kb / KB_PER_GB for floor in floors]),
    )
    add("heap_used", "Used (before and after GC)", "heap", _before_after_line(events, _heap))
    add("heap_after", "Used after GC only", "heap", _before_after_line(events, _heap_after))
    add("heap_committed", "Committed", "heap", _committed_line(events))
    add(
        "heap_max",
        "Max heap",
        "heap",
        _max_heap_line(events, result.summary.max_heap_by_segment),
        missing="This log does not state the maximum heap",
    )
    add(
        "floor",
        floor_name,
        "heap",
        floor_points,
        style="points",
        missing=trend.reason or "No collection in this log cleared the old generation",
    )
    add(
        "floor_trend",
        f"{floor_name} trend",
        "heap",
        _trend_line(trend, floor_time),
        missing=trend.reason or "Not enough data for a trend",
    )

    def _old_sizes(e: GCEvent) -> SizePair:
        if OLD_AFTER_ABOVE_CAPACITY in e.data_inconsistencies:
            return e.old_before_kb, None
        return e.old_before_kb, e.old_after_kb

    spaces: tuple[tuple[str, str, Callable[[GCEvent], SizePair]], ...] = (
        ("young", "Young", lambda e: (e.young_before_kb, e.young_after_kb)),
        ("eden", "Eden", lambda e: (e.eden_before_kb, e.eden_after_kb)),
        ("survivor", "Survivor", _survivor),
        (
            "old",
            "Old (with humongous)" if result.summary.is_g1 else "Old",
            _old_sizes,
        ),
        ("humongous", "Humongous", lambda e: (e.humongous_before_kb, e.humongous_after_kb)),
    )
    for key, label, sizes in spaces:
        missing = NOT_RECORDED
        if key == "humongous" and not result.summary.is_g1:
            missing = "Only the G1 collector has humongous regions"
        add(key, label, "spaces", _before_after_line(events, sizes), missing=missing)

    # Metaspace gets its own auto-scaled panel so ~100 MiB leaks aren't flattened against GiB Old
    peak_meta_kb = max(
        (
            max(e.metaspace_before_kb or 0, e.metaspace_after_kb or 0)
            for e in events
            if e.metaspace_before_kb is not None or e.metaspace_after_kb is not None
        ),
        default=0,
    )
    metaspace_unit: Literal["MiB", "GiB"] = "GiB" if peak_meta_kb >= KB_PER_GB else "MiB"
    meta_divisor = KB_PER_GB if metaspace_unit == "GiB" else KB_PER_MB
    add(
        "metaspace",
        "Metaspace",
        "metaspace",
        _before_after_line(
            events, lambda e: (e.metaspace_before_kb, e.metaspace_after_kb), unit_kb=meta_divisor
        ),
    )

    for kind in GC_KINDS:
        chosen = [event for event in events if event.gc_kind == kind]
        points = (
            _array([event.pause_start.timestamp() for event in chosen]),
            _array([event.pause_time_seconds for event in chosen]),
        )
        label = f"{kind} ({len(chosen):,})" if chosen else kind
        missing = "No pauses of this kind in this log"
        add(f"pause_{kind}", label, "pauses", points, style="points", missing=missing)

    safepoint_events, sp_times, sp_seconds = _non_gc_safepoint_points(
        result.side_records, events, wall_clock=wall_clock
    )
    sp_label = (
        f"Non-GC safepoints ({len(safepoint_events):,})"
        if safepoint_events
        else "Non-GC safepoints"
    )
    add(
        SAFEPOINT_KEY,
        sp_label,
        "pauses",
        (sp_times, sp_seconds),
        style="points",
        missing="No non-GC safepoints logged",
    )

    runs = _run_spans(events)
    run_spans = merge_intervals(list(runs.values()))
    run_end_by_segment = {seg: span[1] for seg, span in runs.items()}
    span_seconds = (run_spans[-1][1] - run_spans[0][0]) if run_spans else 0.0
    alloc_samples = _allocation_rate_samples(events, whole_heap=result.summary.is_g1)
    promo_samples = _promotion_rate_samples(events)
    add(
        "alloc_rate",
        "Allocation rate",
        "rates",
        bucket_rate_samples(alloc_samples, span_seconds, run_end_by_segment=run_end_by_segment),
        missing="Need at least two pauses with heap sizes for allocation rate",
    )
    add(
        "promo_rate",
        "Promotion rate",
        "rates",
        bucket_rate_samples(promo_samples, span_seconds, run_end_by_segment=run_end_by_segment),
        missing="Need Young GCs with old-gen sizes for promotion rate",
    )

    pause_spans = merge_intervals(
        [(event.pause_start.timestamp(), event.pause_end.timestamp()) for event in events]
    )
    slice_starts, share, _, _ = paused_share(pause_spans, run_spans)
    add("paused_share", "% of time paused", "share", (slice_starts, share), style="bars")

    failure_times = _array(
        [
            event.pause_start.timestamp()
            for event in events
            if event.evacuation_failed
            or event.to_space_exhausted
            or event.promotion_failed
            or event.concurrent_mode_failure
        ]
    )
    change_times, change_descriptions = _detected_changes(result, floor_time, wall_clock=wall_clock)
    cycles = cycle_spans(result.side_records, wall_clock=wall_clock)
    restarts, restarts_missing = _restarts_shown(result, {event.segment for event in events})
    offset = events[0].timestamp.utcoffset() if events else None
    offset_times_list: list[float] = []
    offset_values_list: list[float] = []
    if wall_clock:
        for event in events:
            event_offset = (event.timestamp.utcoffset() or timedelta()).total_seconds()
            if not offset_values_list or event_offset != offset_values_list[-1]:
                offset_times_list.append(event.pause_start.timestamp())
                offset_values_list.append(event_offset)
    config = result.summary.jvm_heap_config
    max_gc_pause_seconds = (
        config.max_gc_pause_millis / 1000.0
        if config and config.max_gc_pause_millis is not None and config.max_gc_pause_millis > 0
        else None
    )
    ihop_gb, ihop_label, ihop_panel = _ihop_reference(result)
    pause_starts_arr = _array([event.pause_start.timestamp() for event in events])
    pause_ends_arr = _array([event.pause_end.timestamp() for event in events])
    pause_seconds_arr = _array([event.pause_time_seconds for event in events])
    return TimelineData(
        series=series,
        events=events,
        pause_starts=pause_starts_arr,
        pause_seconds=pause_seconds_arr,
        full_gc_times=series["pause_Full"].x,
        failure_times=failure_times,
        failures_unavailable_reason=(
            None if failure_times.size else "No evacuation, promotion or concurrent-mode failures"
        ),
        change_times=change_times,
        change_descriptions=change_descriptions,
        changes_unavailable_reason=(
            None if change_times.size else "No pause regime change or floor step jump detected"
        ),
        safepoint_events=safepoint_events,
        safepoint_times=sp_times,
        safepoint_seconds=sp_seconds,
        cycle_starts=_array([start for start, _ in cycles]),
        cycle_ends=_array([end for _, end in cycles]),
        cycles_unavailable_reason=None if cycles else "This log records no concurrent cycles",
        restarts=[restart for restart, _, _ in restarts],
        restart_gap_starts=_array([gap_start for _, gap_start, _ in restarts]),
        restart_times=_array([started for _, _, started in restarts]),
        restarts_unavailable_reason=restarts_missing,
        pause_spans=pause_spans,
        run_spans=run_spans,
        wall_clock=wall_clock,
        utc_offset_seconds=offset.total_seconds() if offset is not None else 0.0,
        start=run_spans[0][0] if run_spans else 0.0,
        end=run_spans[-1][1] if run_spans else 0.0,
        metaspace_unit=metaspace_unit,
        pause_warning_seconds=result.summary.thresholds.longest_pause_warning_seconds,
        max_gc_pause_seconds=max_gc_pause_seconds,
        ihop_gb=ihop_gb,
        ihop_label=ihop_label,
        ihop_panel=ihop_panel,
        offset_times=_array(offset_times_list),
        offset_values=_array(offset_values_list),
        pause_ends=pause_ends_arr,
        max_pause_seconds=float(pause_seconds_arr.max()) if pause_seconds_arr.size else 0.0,
        alloc_samples=alloc_samples,
        promo_samples=promo_samples,
        run_end_by_segment=run_end_by_segment,
    )
