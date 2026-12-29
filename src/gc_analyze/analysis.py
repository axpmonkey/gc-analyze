"""Diagnostics: summary statistics, leak scoring and collector metrics."""

from __future__ import annotations

import heapq
import math
from bisect import bisect_right
from collections import Counter
from datetime import datetime, timedelta
from itertools import pairwise
from statistics import mean, median
from typing import Literal

from .changes import find_pause_changes
from .events import OLD_AFTER_ABOVE_CAPACITY
from .models import (
    GC_KINDS,
    CMSMetrics,
    ConcurrentStats,
    CpuStats,
    DiagnosticThresholds,
    FloorPoint,
    FloorStep,
    FloorTrend,
    FullGCCategory,
    FullGCCause,
    G1Metrics,
    GCEvent,
    GCSummary,
    HealthWarning,
    HeapStats,
    JVMEnvironment,
    JVMHeapConfig,
    LeakVerdict,
    LiveSetBound,
    MetaspaceAnalysis,
    PauseBand,
    PauseClustering,
    PauseMoment,
    PauseShareWindow,
    PauseStats,
    PeriodStatistics,
    RunHeapPeak,
    SafepointStats,
    SideRecord,
    SurvivorOverflow,
    TimelineBucket,
    TopPause,
)

# ============================================================
# FULL GC CAUSES
# ============================================================

# Full GCs requested by code, tooling or a timer, not by Java-heap pressure (e.g. Tomcat's
# RMI DGC calls System.gc() hourly; a JVMTI agent forces collections; the code cache or G1's
# periodic collection asks for one). Still reported, but excluded from Full GC rates,
# streaks, acceleration and the leak verdict.
# Names are GCCause::to_string in hotspot gcCause.cpp (jdk8u, jdk17u and mainline, read
# 2026-11-16); tests/test_plan_v6.py pins them.
EXPLICIT_FULL_GC_CAUSES: frozenset[str] = frozenset(
    {
        "System.gc()",
        "Heap Inspection Initiated GC",
        "Heap Dump Initiated GC",
        "Diagnostic Command",
        "JvmtiEnv ForceGarbageCollection",
        "WhiteBox Initiated Full GC",
        "WhiteBox Initiated Young GC",
        "WhiteBox Initiated Concurrent Mark",
        "WhiteBox Initiated Run to Breakpoint",
        "FullGCAlot",
        "ScavengeAlot",
        "Allocation Profiler",
        "Full GC for -Xshare:dump",
    }
)
# Full GCs triggered by metaspace, not the Java heap: routed to the metaspace section.
METADATA_FULL_GC_CAUSES: frozenset[str] = frozenset(
    {"Metadata GC Threshold", "Metadata GC Clear Soft References", "Last ditch collection"}
)


HEAP_FULL_GC_CAUSES = frozenset(
    {
        "Allocation Failure",
        "Ergonomics",  # Parallel full collection following scavenge policy
        "Tenured Generation Full",
        "CMS Generation Full",
        "Old Generation Too Full To Scavenge",
        "G1 Compaction Pause",
        "G1 Humongous Allocation",
        "G1 Evacuation Pause",
        "G1 Preventive Collection",
        "Promotion Failed",
    }
)
OTHER_FULL_GC_CAUSES = frozenset(
    {
        "G1 Periodic Collection",
        "CodeCache GC Threshold",
        "CodeCache GC Aggressive",
        "GCLocker Initiated GC",
        "Old Generation Expanded On Last Scavenge",
        "Update Allocation Context Stats",
    }
)


def classify_full_gc_cause(cause: str | None) -> FullGCCategory:
    """Category of a Full GC cause: explicit request, metaspace, or heap pressure."""
    if cause in EXPLICIT_FULL_GC_CAUSES:
        return "explicit"
    if cause in METADATA_FULL_GC_CAUSES:
        return "metadata"
    if cause in HEAP_FULL_GC_CAUSES:
        return "heap"
    if cause in OTHER_FULL_GC_CAUSES:
        return "other"
    return "unknown"


def is_heap_pressure_full_gc(event: GCEvent) -> bool:
    """Full GC caused by the Java heap (not System.gc() and not metaspace)."""
    if event.gc_kind != "Full":
        return False
    if classify_full_gc_cause(event.cause) == "heap":
        return True
    return (
        event.concurrent_mode_failure
        or event.promotion_failed
        or event.evacuation_failed
        or event.to_space_exhausted
    )


# ============================================================
# SMALL HELPERS
# ============================================================


def percentile_sorted(sorted_data: list[float], pct: float) -> float:
    """Linear-interpolated percentile of a pre-sorted list."""
    if not sorted_data:
        return 0.0
    k = (len(sorted_data) - 1) * (pct / 100)
    f = int(k)
    c = k - f
    if f + 1 < len(sorted_data):
        return sorted_data[f] + c * (sorted_data[f + 1] - sorted_data[f])
    return sorted_data[f]


def _pause_bands(durations: list[float]) -> list[PauseBand]:
    boundaries = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0)
    counts = [0] * (len(boundaries) + 1)
    totals = [0.0] * len(counts)
    for duration in durations:
        index = bisect_right(boundaries, duration)
        counts[index] += 1
        totals[index] += duration
    return [
        PauseBand(
            lower_seconds=lower,
            upper_seconds=upper,
            count=counts[index],
            percentage=100 * counts[index] / len(durations) if durations else 0,
            total_seconds=totals[index],
        )
        for index, (lower, upper) in enumerate(
            zip((0.0, *boundaries), (*boundaries, None), strict=True)
        )
    ]


def pause_stats(values: list[float]) -> PauseStats:
    """Distribution of pause times."""
    if not values:
        return PauseStats()
    ordered = sorted(values)
    return PauseStats(
        count=len(ordered),
        total=sum(ordered),
        average=mean(ordered),
        median=percentile_sorted(ordered, 50),
        p95=percentile_sorted(ordered, 95),
        p99=percentile_sorted(ordered, 99),
        p999=percentile_sorted(ordered, 99.9),
        maximum=ordered[-1],
    )


# Trend statistics run on at most this many points (pairwise work grows with the square)
TREND_MAX_POINTS = 600
# z for a two-sided 90% interval
SEN_INTERVAL_Z = 1.645


def even_sample[T](items: list[T], limit: int = TREND_MAX_POINTS) -> list[T]:
    """``items`` itself, or ``limit`` of them evenly spaced (first and last kept)."""
    if len(items) <= limit:
        return items
    step = (len(items) - 1) / (limit - 1)
    return [items[round(index * step)] for index in range(limit)]


def pairwise_slopes(xs: list[float], ys: list[float]) -> list[float]:
    """Sorted slopes between every pair of points with different x."""
    return sorted(
        (ys[j] - ys[i]) / (xs[j] - xs[i])
        for i in range(len(xs))
        for j in range(i + 1, len(xs))
        if xs[j] != xs[i]
    )


def theil_sen(xs: list[float], ys: list[float]) -> float | None:
    """Theil-Sen slope: the median of all pairwise slopes. None when x has no spread."""
    slopes = pairwise_slopes(xs, ys)
    return median(slopes) if slopes else None


def mann_kendall_variance(ys: list[float]) -> float:
    """Variance of the Mann-Kendall S statistic, corrected for tied values."""
    n = len(ys)
    ties = sum(count * (count - 1) * (2 * count + 5) for count in Counter(ys).values())
    return (n * (n - 1) * (2 * n + 5) - ties) / 18


def mann_kendall(ys: list[float]) -> tuple[int, float]:
    """Mann-Kendall trend test on values in time order: (S, two-sided p-value).

    S counts later-minus-earlier pairs that rise minus pairs that fall, computed in
    O(n log n) via a Fenwick tree over rank-compressed values (exact, including ties).
    The p-value uses the normal approximation with continuity correction; with fewer than
    about 10 points it is approximate, which is why callers also require a material effect size.
    """
    if len(ys) < 2:
        return 0, 1.0
    ranks = {value: index for index, value in enumerate(sorted(set(ys)), start=1)}
    size = len(ranks)
    tree = [0] * (size + 1)
    seen_at_rank = [0] * (size + 1)
    s_statistic = 0
    for count_before, value in enumerate(ys):
        rank = ranks[value]
        less = 0
        probe = rank - 1
        while probe > 0:
            less += tree[probe]
            probe &= probe - 1
        equal = seen_at_rank[rank]
        greater = count_before - less - equal
        s_statistic += less - greater
        seen_at_rank[rank] = equal + 1
        update = rank
        while update <= size:
            tree[update] += 1
            update += update & -update
    variance = mann_kendall_variance(ys)
    if variance <= 0 or s_statistic == 0:
        return s_statistic, 1.0
    z = (abs(s_statistic) - 1) / math.sqrt(variance)
    return s_statistic, math.erfc(z / math.sqrt(2))


def sen_slope_interval(slopes: list[float], variance: float) -> tuple[float, float]:
    """Sen's 90% confidence interval of the Theil-Sen slope, from the sorted pairwise slopes."""
    count = len(slopes)
    half_width = SEN_INTERVAL_Z * math.sqrt(max(0.0, variance))
    low = max(0, min(count - 1, math.floor((count - half_width) / 2) - 1))
    high = max(0, min(count - 1, math.ceil((count + half_width) / 2)))
    return slopes[low], slopes[high]


def format_time(timestamp: datetime, wall_clock: bool, uptime: float | None) -> str:
    """Wall-clock ISO time, or JVM uptime when the log has no wall clock."""
    if wall_clock:
        return timestamp.isoformat(timespec="milliseconds")
    return f"uptime {uptime:.3f}s" if uptime is not None else "n/a"


def format_short_pause(seconds: float) -> str:
    """Avoid rounding a measured pause down to zero."""
    if seconds < 0.001:
        return f"{seconds * 1e6:.4g} µs"
    return f"{seconds * 1000:.6g} ms"


def format_duration(seconds: float) -> str:
    """'120 ms', '6.05 s', '45.3 s', '12.5 min', '3.2 h': three significant digits."""
    if seconds < 1:
        return format_short_pause(seconds)
    if seconds < 10:
        return f"{seconds:.2f} s"
    if seconds < 120:
        return f"{seconds:.1f} s"
    if seconds < 2 * 3600:
        return f"{seconds / 60:.1f} min"
    return f"{seconds / 3600:.1f} h"


def window_name(seconds: float) -> str:
    """A fixed window's or slice's name: '30 s', '5 min', '1 h', '6 h', '2 d'."""
    if seconds >= 86400 and seconds % 86400 == 0:
        return f"{seconds / 86400:.0f} d"
    if seconds >= 3600 and seconds % 3600 == 0:
        return f"{seconds / 3600:.0f} h"
    if seconds >= 60:
        return f"{seconds / 60:.0f} min"
    return f"{seconds:.0f} s"


# ============================================================
# HEAP
# ============================================================


def resolve_max_heap(
    config: JVMHeapConfig | None,
    cli_max_heap_bytes: int | None,
    log_max_heap_bytes: int | None,
) -> tuple[int | None, str]:
    """Max heap in KB and where it came from (--max-heap > -Xmx > JVM startup log)."""
    if cli_max_heap_bytes:
        return cli_max_heap_bytes // 1024, "--max-heap"
    if config and config.max_heap_size_bytes:
        return config.max_heap_size_bytes // 1024, "-Xmx/MaxHeapSize (CommandLine flags)"
    if log_max_heap_bytes:
        return log_max_heap_bytes // 1024, "JVM startup log (unified gc,init/gc,heap)"
    return None, "committed heap (max heap unknown)"


# Pauses that reclaim memory. Remark, Cleanup and CMS Initial Mark log the occupancy at that
# moment, not the result of a collection, so they say nothing about what survives a GC.
COLLECTING_KINDS: frozenset[str] = frozenset({"Young", "Mixed", "Full"})


def compute_heap_stats(events: list[GCEvent], max_heap_kb: int | None, source: str) -> HeapStats:
    """Peak before/after GC as % of max heap; events without heap data are excluded.

    "After GC" figures come from collecting pauses only (see ``COLLECTING_KINDS``).
    """
    with_heap = [e for e in events if e.has_heap_data]
    if not with_heap:
        return HeapStats(max_heap_kb=max_heap_kb, max_heap_source=source)
    known = max_heap_kb is not None
    collecting = [e for e in with_heap if e.gc_kind in COLLECTING_KINDS]
    after_events = collecting or with_heap
    peak_before = max(e.heap_before_kb for e in with_heap)
    peak_after = max(e.heap_after_kb for e in after_events)
    avg_after = mean(e.heap_after_kb for e in after_events)
    if known:
        assert max_heap_kb is not None
        denominator = float(max_heap_kb)
    else:
        denominator = float(max(e.heap_total_kb for e in with_heap))

    def pct(value: float) -> float:
        return min(100.0, value / denominator * 100) if denominator else 0.0

    return HeapStats(
        events_with_heap_data=len(with_heap),
        max_heap_kb=max_heap_kb if known else int(denominator),
        max_heap_source=source,
        max_heap_known=known,
        peak_before_gc_kb=peak_before,
        peak_after_gc_kb=peak_after,
        avg_after_gc_kb=avg_after,
        peak_before_gc_pct=pct(peak_before),
        peak_after_gc_pct=pct(peak_after),
        avg_after_gc_pct=pct(avg_after),
        headroom_pct=100.0 - pct(peak_after),
        collecting_events_with_heap_data=len(collecting),
        exceeds_max_heap=known and max(peak_before, peak_after) > denominator,
        first_committed_kb=with_heap[0].heap_total_kb,
        last_committed_kb=with_heap[-1].heap_total_kb,
        min_committed_kb=min(e.heap_total_kb for e in with_heap),
        max_committed_kb=max(e.heap_total_kb for e in with_heap),
    )


# ============================================================
# OLD-GEN FLOOR TREND
# ============================================================


def _mixed_cycle_ends(events: list[GCEvent]) -> list[tuple[GCEvent, bool]]:
    """A normal Young pause establishes that a preceding Mixed sequence ended."""
    ends: list[tuple[GCEvent, bool]] = []
    last_mixed: GCEvent | None = None
    for event in events:
        if event.gc_kind == "Mixed":
            last_mixed = event
        elif event.gc_kind in ("Young", "Full") and last_mixed is not None:
            ends.append((last_mixed, event.gc_kind == "Young"))
            last_mixed = None
    if last_mixed is not None:
        ends.append((last_mixed, False))
    return ends


def _in_warmup(event: GCEvent, thresholds: DiagnosticThresholds) -> bool:
    """True for a pause during JVM start-up (only knowable when the log has uptime)."""
    return event.uptime_seconds is not None and event.uptime_seconds < thresholds.warmup_seconds


def format_mb_per_hour(mb_per_hour: float) -> str:
    """'+12.5 MiB/h' / '+187.7 GiB/h'."""
    if abs(mb_per_hour) >= 1024:
        return f"{mb_per_hour / 1024:+.1f} GiB/h"
    return f"{mb_per_hour:+.1f} MiB/h"


def find_floor_step(
    floors: list[FloorPoint], capacity_kb: int | None, thresholds: DiagnosticThresholds
) -> FloorStep | None:
    """Largest jump to a floor well above everything before it, if there is one.

    A live set that multiplies between two collections is a retention event (a huge request,
    a batch load, a cache filling at once), which a slope over the whole window misdescribes.
    Uses a two-heap running median for O(n log n) time on large logs.
    """
    if len(floors) < 2:
        return None
    best: FloorStep | None = None
    best_rise = 0
    low_heap: list[int] = [-floors[0].value_kb]  # max-heap (negated values)
    high_heap: list[int] = []  # min-heap
    for index in range(1, len(floors)):
        before, after = floors[index - 1], floors[index]
        baseline = (
            float(-low_heap[0])
            if len(low_heap) > len(high_heap)
            else (-low_heap[0] + high_heap[0]) / 2.0
        )
        value = after.value_kb
        if value <= -low_heap[0]:
            heapq.heappush(low_heap, -value)
        else:
            heapq.heappush(high_heap, value)
        if len(low_heap) > len(high_heap) + 1:
            heapq.heappush(high_heap, -heapq.heappop(low_heap))
        elif len(high_heap) > len(low_heap):
            heapq.heappush(low_heap, -heapq.heappop(high_heap))
        rise = value - before.value_kb
        if value < thresholds.floor_step_factor * baseline or rise <= best_rise:
            continue
        if capacity_kb and rise / capacity_kb * 100 < thresholds.floor_step_min_capacity_percentage:
            continue
        # A single spike followed immediately by recovery is not a retained step.
        if index + 1 < len(floors) and floors[index + 1].value_kb < before.value_kb + rise / 2:
            continue
        best, best_rise = FloorStep(before=before, after=after), rise
    return best


def _has_middle_third(floor_events: list[GCEvent]) -> bool:
    if len(floor_events) < 2:
        return False
    first = floor_events[0].timestamp
    span = (floor_events[-1].timestamp - first).total_seconds()
    if span <= 0:
        return False
    return any(
        span / 3 <= (e.timestamp - first).total_seconds() <= span * 2 / 3 for e in floor_events
    )


def _assessable(
    floor_events: list[GCEvent], thresholds: DiagnosticThresholds, *, min_count: int | None = None
) -> bool:
    floor_events = [e for e in floor_events if not _in_warmup(e, thresholds)]
    required = (
        thresholds.min_floor_count
        if min_count is None
        else max(min_count, thresholds.min_floor_count)
    )
    if len(floor_events) < required:
        return False
    span = (floor_events[-1].timestamp - floor_events[0].timestamp).total_seconds() / 3600
    return span >= thresholds.min_floor_span_hours and _has_middle_third(floor_events)


CMS_CYCLE_FLOOR = "after a CMS cycle"


def cms_cycle_floors(events: list[GCEvent], side_records: list[SideRecord]) -> list[GCEvent]:
    """The first young collection after each completed CMS concurrent sweep.

    CMS cleans the old generation concurrently, so a healthy CMS heap never has a Full GC to
    measure the live set with. The sweep is what frees the memory: the old-generation
    occupancy the next young collection starts from ("old before") is what the cycle left.
    """
    sweeps: dict[str | None, list[int]] = {}
    for record in side_records:
        if record.kind == "concurrent" and record.phase == "sweep":
            sweeps.setdefault(record.source_file, []).append(record.line_number)
    if not sweeps:
        return []
    by_file: dict[str | None, list[GCEvent]] = {}
    for event in events:
        if event.gc_kind == "Young" and event.old_before_kb is not None and event.line_number:
            by_file.setdefault(event.source_file, []).append(event)
    floors: dict[int, GCEvent] = {}
    for source_file, sweep_lines in sweeps.items():
        young = sorted(by_file.get(source_file, []), key=lambda e: e.line_number or 0)
        lines = [e.line_number or 0 for e in young]
        for sweep_line in sweep_lines:
            index = bisect_right(lines, sweep_line)
            if index < len(young):
                floors[id(young[index])] = young[index]
    return list(floors.values())


def _retention_pattern(
    trend: FloorTrend,
    xs: list[float],
    ys: list[float],
    material: bool,
    significant: bool,
    minimum: float,
    *,
    capacity_mb: float | None = None,
    heap_warning_pct: float = 80.0,
) -> None:
    """Check a linear interpretation against the latest samples before extrapolating."""
    slope = trend.slope_mb_per_hour or 0.0
    trend.pattern = "stable"
    if material:
        if not significant:
            trend.pattern = "unclear"
        elif slope > 0:
            trend.pattern = "growing"
        else:
            trend.pattern = "declining"
    if trend.step_change:
        trend.pattern = "step"
        trend.forecast_limit = "abrupt change in retained memory"
    elif len(ys) >= 8:
        total_span = xs[-1] - xs[0]
        time_split = bisect_right(xs, (xs[0] + xs[-1]) / 2.0)
        split = time_split if 3 <= time_split <= len(ys) - 3 else len(ys) // 2
        early = theil_sen(xs[:split], ys[:split])
        recent = theil_sen(xs[split:], ys[split:])
        if early is not None and recent is not None:
            rise = median(ys[split:]) - median(ys[:split])
            recent_span = xs[-1] - xs[split]
            saturated = (
                capacity_mb is not None
                and capacity_mb > 0
                and median(ys[split:]) / capacity_mb * 100 >= heap_warning_pct
            )
            if (
                early > 0
                and rise >= minimum
                and max(ys[split:]) - min(ys[split:]) <= 0.1 * rise
                and recent <= 0.25 * early
                and total_span > 0
                and recent_span >= 0.25 * total_span
                and not saturated
            ):
                trend.pattern = "plateau"
                trend.forecast_limit = "recent floors have leveled off"
            elif trend.pattern == "growing" and recent > 0 and recent >= 2 * max(early, slope / 2):
                trend.pattern = "accelerating"
                trend.forecast_limit = "recent growth is faster than early growth"
            elif trend.pattern == "growing" and recent < slope / 2:
                trend.forecast_limit = "recent growth has slowed"
    # Adjacent detrended samples are not independent when residuals persist.
    # Conservatively withhold inference instead of presenting an adjusted p-value
    # from a model that assumes equally spaced observations.
    if len(ys) >= 10:
        residuals = [y - slope * x for x, y in zip(xs, ys, strict=True)]
        center = mean(residuals)
        centered = [value - center for value in residuals]
        variance = sum(value**2 for value in centered)
        if variance > 1e-12:
            correlation = sum(a * b for a, b in pairwise(centered)) / variance
            trend.residual_correlation = correlation
            if abs(correlation) > 1.96 / math.sqrt(len(ys)):
                if not trend.forecast_limit:
                    trend.forecast_limit = "correlated trend residuals"
                trend.p_value = None
                trend.slope_low_mb_per_hour = trend.slope_high_mb_per_hour = None
                # Keep a descriptive direction when block medians move materially in the
                # slope's direction without major reversal (allows diurnal flat stretches).
                blocks = [median(ys[i * len(ys) // 5 : (i + 1) * len(ys) // 5]) for i in range(5)]
                sign = 1.0 if slope > 0 else -1.0
                net = (blocks[-1] - blocks[0]) * sign
                steps = [(after - before) * sign for before, after in pairwise(blocks)]
                max_reversal = max((-step for step in steps), default=0.0)
                consistent_blocks = (
                    net >= minimum
                    and sum(step > 0 for step in steps) >= 2
                    and max_reversal <= 0.15 * net
                )
                if (
                    trend.pattern in ("growing", "accelerating", "declining")
                    and not consistent_blocks
                ):
                    trend.pattern = "unclear"
    if trend.pattern in ("growing", "accelerating"):
        trend.direction = "growing"
    elif trend.pattern in ("unclear", "step"):
        trend.direction = "unclear"
    else:
        trend.direction = "stable"


def _post_step_growth(
    floors: list[FloorPoint],
    step: FloorStep,
    capacity: int | None,
    minimum_step_basis: int | None,
    thresholds: DiagnosticThresholds,
) -> tuple[int, list[float], list[float], FloorTrend, float, float, float] | None:
    """Assess whether floors continue growing linearly after a detected step jump."""
    step_index = next((index for index, floor in enumerate(floors) if floor is step.after), None)
    if step_index is None:
        return None
    post_floors = floors[step_index:]
    if len(post_floors) < max(5, thresholds.min_floor_count):
        return None
    post_span_hours = (post_floors[-1].timestamp - post_floors[0].timestamp).total_seconds() / 3600
    if post_span_hours < thresholds.min_floor_span_hours:
        return None
    post_sample = even_sample(post_floors)
    post_xs = [(f.timestamp - post_floors[0].timestamp).total_seconds() / 3600 for f in post_sample]
    if not any(post_span_hours / 3 <= x <= post_span_hours * 2 / 3 for x in post_xs):
        return None
    post_ys = [f.value_kb / 1024 for f in post_sample]
    post_slopes = pairwise_slopes(post_xs, post_ys)
    if not post_slopes:  # pragma: no cover - span check above guarantees spread
        return None
    post_slope = median(post_slopes)
    if post_slope <= 0:
        return None
    _, post_p_value = mann_kendall(post_ys)
    post_growth_mb = post_slope * post_span_hours
    post_raw_low, post_raw_high = sen_slope_interval(post_slopes, mann_kendall_variance(post_ys))
    post_minimum = (
        capacity / 1024 * thresholds.trend_min_growth_capacity_percentage / 100
        if capacity
        else 0.2 * median(post_ys)
    )
    post_trend = FloorTrend(
        assessed=True,
        span_hours=post_span_hours,
        trend_sample_size=len(post_sample),
        slope_mb_per_hour=post_slope,
        slope_low_mb_per_hour=post_raw_low,
        slope_high_mb_per_hour=post_raw_high,
        p_value=post_p_value,
        growth_mb=post_growth_mb,
        step_change=find_floor_step(post_floors, minimum_step_basis, thresholds),
    )
    _retention_pattern(
        post_trend,
        post_xs,
        post_ys,
        post_growth_mb >= post_minimum,
        len(post_sample) >= 5 and post_p_value < thresholds.trend_p_value,
        post_minimum,
        capacity_mb=capacity / 1024 if capacity else None,
        heap_warning_pct=thresholds.heap_warning_percentage,
    )
    if post_trend.direction != "growing":
        return None
    return step_index, post_xs, post_ys, post_trend, post_slope, post_raw_low, post_raw_high


def compute_floor_trend(
    events: list[GCEvent],
    *,
    is_g1: bool,
    heap: HeapStats,
    thresholds: DiagnosticThresholds,
    side_records: list[SideRecord] | None = None,
    initial_heap_kb: int | None = None,
    is_parallel: bool = False,
    jvm_heap_config: JVMHeapConfig | None = None,
) -> FloorTrend:
    """Evaluate comparable post-collection occupancy samples from the latest run."""
    latest_segment = max((event.segment for event in events), default=1)
    earlier_runs_left_out = any(event.segment != latest_segment for event in events)
    events = [event for event in events if event.segment == latest_segment]
    candidates: list[tuple[GCEvent, str, str, int, bool]] = [
        (
            event,
            "post-Full-GC heap occupancy",
            f"Full GC ({event.cause or 'cause not logged'})",
            event.heap_after_kb,
            True,
        )
        for event in events
        if event.gc_kind == "Full" and event.has_heap_data
    ]
    if is_g1:
        candidates += [
            (
                event,
                "post-Mixed heap occupancy",
                "end of mixed sequence" if complete else "mixed sequence end unconfirmed",
                event.heap_after_kb,
                complete,
            )
            for event, complete in _mixed_cycle_ends(events)
            if event.has_heap_data
        ]
        candidates += [
            (
                event,
                "post-Remark heap occupancy",
                "after Remark (approximate)",
                event.heap_after_kb,
                False,
            )
            for event in events
            if event.gc_kind == "Remark" and event.has_heap_data
        ]
    else:
        candidates += [
            (
                event,
                "old-generation occupancy after CMS sweep",
                CMS_CYCLE_FLOOR,
                event.old_before_kb,
                True,
            )
            for event in cms_cycle_floors(
                events, [r for r in side_records or [] if r.segment in (None, latest_segment)]
            )
            if event.old_before_kb is not None
        ]
    candidates.sort(key=lambda item: item[0].timestamp)
    groups: dict[str, list[GCEvent]] = {}
    for event, measurement, _, _, complete in candidates:
        if complete:
            groups.setdefault(measurement, []).append(event)
    preferred = (
        "post-Full-GC heap occupancy",
        "old-generation occupancy after CMS sweep",
        "post-Mixed heap occupancy",
    )
    available = [measurement for measurement in preferred if measurement in groups]
    # Prefer a measurement with enough samples to confirm a trend (>= 5, spanning >= 1 h with
    # middle-third coverage) before falling back to one with only 3-4 samples.
    measurement = next(
        (kind for kind in available if _assessable(groups[kind], thresholds, min_count=5)),
        next(
            (kind for kind in available if _assessable(groups[kind], thresholds)),
            available[0] if available else "",
        ),
    )
    metric: Literal["old", "heap"] = "old" if measurement.startswith("old-generation") else "heap"
    old_totals = [event.old_total_kb for event in groups.get(measurement, []) if event.old_total_kb]
    old_capacity = max(old_totals, default=None)
    max_heap = heap.max_heap_kb if heap.max_heap_known and not heap.exceeds_max_heap else None
    capacity = old_capacity if metric == "old" else max_heap
    capacity_source = (
        "observed old generation capacity"
        if metric == "old" and old_capacity
        else heap.max_heap_source
        if capacity
        else "unknown"
    )
    floors = [
        FloorPoint(
            timestamp=event.timestamp,
            uptime_seconds=event.uptime_seconds,
            wall_clock=event.wall_clock,
            value_kb=value,
            pct_of_capacity=(
                value / denominator * 100
                if (
                    denominator := (
                        old_capacity or event.old_total_kb
                        if kind.startswith("old-generation")
                        else max_heap
                    )
                )
                else None
            ),
            source=source,
            warmup=_in_warmup(event, thresholds),
            measurement=kind,
            complete=complete,
        )
        for event, kind, source, value, complete in candidates
    ]
    trend = FloorTrend(
        assessed=False,
        metric=metric,
        measurement=measurement,
        capacity_kb=capacity,
        capacity_source=capacity_source,
        floors=floors,
        latest_run_only=earlier_runs_left_out,
    )
    if not floors:
        trend.reason = (
            "no Full GCs or completed mixed cycles in the window"
            if is_g1
            else "no Full GCs or completed concurrent cycles in the window"
        )
        return trend
    all_floors = [f for f in floors if f.complete and f.measurement == measurement]
    floors = trend.trend_floors
    if not all_floors:
        trend.reason = (
            "no comparable samples from a Full GC or a completed old-generation collection sequence"
        )
        return trend
    warmup_minutes = thresholds.warmup_seconds / 60
    if not floors:
        trend.reason = (
            f"all {len(all_floors)} floor{'s are' if len(all_floors) != 1 else ' is'} from JVM "
            f"start-up (first {warmup_minutes:.0f} min of uptime)"
        )
        return trend
    minimum_step_basis = capacity or max(
        (event.heap_total_kb for event in groups.get(measurement, [])), default=None
    )
    trend.step_change = find_floor_step(floors, minimum_step_basis, thresholds)
    if trend.step_change:
        trend.pattern = "step"
    span_seconds = (floors[-1].timestamp - floors[0].timestamp).total_seconds()
    trend.span_hours = span_seconds / 3600
    trend.first_mb = floors[0].value_kb / 1024
    trend.last_mb = floors[-1].value_kb / 1024
    skipped = len(all_floors) - len(floors)
    left_out = (
        f" ({skipped} start-up floor{'s' if skipped != 1 else ''} left out)" if skipped else ""
    )
    if (
        len(floors) < thresholds.min_floor_count
        or trend.span_hours < thresholds.min_floor_span_hours
    ):
        trend.reason = (
            f"{len(floors)} floor{'s' if len(floors) != 1 else ''} in "
            f"{format_duration(span_seconds)}{left_out}; needs ≥ {thresholds.min_floor_count} "
            f"spanning ≥ {thresholds.min_floor_span_hours:g} h"
        )
        return trend
    sample = even_sample(floors)
    xs = [(f.timestamp - floors[0].timestamp).total_seconds() / 3600 for f in sample]
    if not any(trend.span_hours / 3 <= x <= trend.span_hours * 2 / 3 for x in xs):
        trend.reason = (
            f"the {len(floors)} floors{left_out} sit in two clusters with none in the middle "
            "third of their span; a line through two clusters is not a trend"
        )
        return trend
    ys = [f.value_kb / 1024 for f in sample]
    slopes = pairwise_slopes(xs, ys)
    if not slopes:  # pragma: no cover - span check above guarantees spread
        trend.reason = "floors have no time spread"
        return trend
    slope = median(slopes)
    _, p_value = mann_kendall(ys)
    trend.assessed = True
    trend.trend_sample_size = len(sample)
    trend.slope_mb_per_hour = slope
    trend.p_value = p_value
    trend.growth_mb = slope * trend.span_hours
    raw_slope_low, raw_slope_high = sen_slope_interval(slopes, mann_kendall_variance(ys))
    trend.slope_low_mb_per_hour, trend.slope_high_mb_per_hour = raw_slope_low, raw_slope_high
    if capacity:
        trend.slope_pct_per_hour = slope * 1024 / capacity * 100
        trend.growth_pct_of_capacity = trend.growth_mb * 1024 / capacity * 100
    minimum = (
        capacity / 1024 * thresholds.trend_min_growth_capacity_percentage / 100
        if capacity
        else 0.2 * median(ys)
    )
    material = abs(trend.growth_mb) >= minimum
    significant = len(sample) >= 5 and p_value < thresholds.trend_p_value
    _retention_pattern(
        trend,
        xs,
        ys,
        material,
        significant,
        minimum,
        capacity_mb=capacity / 1024 if capacity else None,
        heap_warning_pct=thresholds.heap_warning_percentage,
    )
    forecast_xs, forecast_ys = xs, ys
    forecast_slope, forecast_low, forecast_high = slope, raw_slope_low, raw_slope_high
    post_step_index: int | None = None
    if trend.step_change is not None:
        post_growth = _post_step_growth(
            floors, trend.step_change, capacity, minimum_step_basis, thresholds
        )
        if post_growth is not None:
            (
                post_step_index,
                forecast_xs,
                forecast_ys,
                post_trend,
                forecast_slope,
                forecast_low,
                forecast_high,
            ) = post_growth
            trend.first_mb = floors[post_step_index].value_kb / 1024
            trend.span_hours = post_trend.span_hours
            trend.trend_sample_size = post_trend.trend_sample_size
            trend.slope_mb_per_hour = post_trend.slope_mb_per_hour
            trend.slope_low_mb_per_hour = post_trend.slope_low_mb_per_hour
            trend.slope_high_mb_per_hour = post_trend.slope_high_mb_per_hour
            trend.p_value = post_trend.p_value
            trend.growth_mb = post_trend.growth_mb
            trend.residual_correlation = post_trend.residual_correlation
            trend.pattern = post_trend.pattern
            trend.direction = post_trend.direction
            trend.forecast_limit = post_trend.forecast_limit
            if capacity and post_trend.growth_mb is not None:
                trend.slope_pct_per_hour = forecast_slope * 1024 / capacity * 100
                trend.growth_pct_of_capacity = post_trend.growth_mb * 1024 / capacity * 100
    if trend.direction == "growing" and capacity and measurement in preferred:
        primary_limit = "old generation" if metric == "old" else "max heap"
        forecasts: dict[str, tuple[float, float | None] | None] = {
            primary_limit: _hours_until_full_from_slope(
                forecast_ys, capacity / 1024, forecast_slope, forecast_low, forecast_high
            )
        }
        if measurement == "post-Full-GC heap occupancy" and not is_g1:
            full_gcs = [e for e in groups[measurement] if not _in_warmup(e, thresholds)]
            if post_step_index is not None:
                full_gcs = full_gcs[post_step_index:]
            sampled_full_gcs = even_sample(full_gcs)
            old_kb = [
                e.old_after_kb
                for e in sampled_full_gcs
                if e.old_after_kb is not None
                and (not e.has_heap_data or e.old_after_kb <= e.heap_after_kb)
            ]
            old_limit = _old_generation_limit_kb(
                groups[measurement],
                capacity,
                initial_heap_kb,
                is_parallel=is_parallel,
                jvm_heap_config=jvm_heap_config,
            )
            if old_limit and len(old_kb) == len(forecast_xs):
                forecasts["old generation"] = _hours_until_full(
                    forecast_xs, [value / 1024 for value in old_kb], old_limit / 1024
                )
        # Observed saturation remains actionable even when extrapolation is unsafe.
        known = {
            limit: hours
            for limit, hours in forecasts.items()
            if hours is not None and (not trend.forecast_limit or hours[0] == 0)
        }
        if known:
            first = min(known, key=lambda limit: known[limit][0])
            trend.capacity_reached_first = (
                "old generation" if first == "old generation" else "max heap"
            )
            trend.hours_to_capacity_soonest, trend.hours_to_capacity_latest = known[first]
            if trend.hours_to_capacity_soonest == 0:
                trend.forecast_limit = ""
    return trend


def _old_generation_limit_kb(
    full_gcs: list[GCEvent],
    max_heap_kb: int,
    initial_heap_kb: int | None,
    *,
    is_parallel: bool = False,
    jvm_heap_config: JVMHeapConfig | None = None,
) -> int | None:
    """The most the old generation can hold (not G1, whose generations have no fixed size).

    A heap that starts at its maximum size has its final old generation from the start unless
    Parallel GC adaptive sizing can still rebalance young and old generations. When the heap
    can expand or Parallel adaptive sizing is active with an unpinned young generation, old can
    grow up to max heap less the young generation; that ignores one survivor space, so it is
    never too low.
    """
    old_total = full_gcs[-1].old_total_kb
    if old_total is None:
        return None
    young_fixed = (
        jvm_heap_config is not None
        and jvm_heap_config.new_size_bytes is not None
        and jvm_heap_config.new_size_bytes == jvm_heap_config.max_new_size_bytes
    )
    adaptive_parallel = (
        is_parallel
        and not young_fixed
        and (jvm_heap_config is None or jvm_heap_config.use_adaptive_size_policy is not False)
    )
    heap_fixed = initial_heap_kb is not None and initial_heap_kb >= max_heap_kb
    if heap_fixed and not adaptive_parallel:
        return old_total
    young_totals = [event.young_total_kb for event in full_gcs if event.young_total_kb]
    if not young_totals:
        return None
    if heap_fixed and adaptive_parallel:
        min_young = min(young_totals)
        if jvm_heap_config is not None and jvm_heap_config.new_size_bytes is not None:
            min_young = min(min_young, jvm_heap_config.new_size_bytes // 1024)
        return max(old_total, max_heap_kb - min_young)
    return max(old_total, max_heap_kb - max(young_totals))


def _hours_until_full_from_slope(
    used_mb: list[float], limit_mb: float, slope: float, low: float, high: float
) -> tuple[float, float | None] | None:
    """Soonest and latest hours until use reaches the limit, given an existing slope + CI."""
    if slope <= 0:
        return None
    remaining_mb = max(0.0, limit_mb - median(used_mb[-3:]))
    return remaining_mb / max(slope, high), remaining_mb / low if low > 0 else None


def _hours_until_full(
    hours: list[float], used_mb: list[float], limit_mb: float
) -> tuple[float, float | None] | None:
    """Soonest and latest hours until use reaches the limit; None if it is not growing."""
    slopes = pairwise_slopes(hours, used_mb)
    slope = median(slopes)
    if slope <= 0:
        return None
    low, high = sen_slope_interval(slopes, mann_kendall_variance(used_mb))
    return _hours_until_full_from_slope(used_mb, limit_mb, slope, low, high)


# The window is cut into this many slices for the upper bound on the live set
LIVE_SET_BOUND_SLICES = 12
LIVE_SET_BOUND_MIN_SLICES = 6


def compute_live_set_bound(
    events: list[GCEvent], heap: HeapStats, thresholds: DiagnosticThresholds
) -> LiveSetBound:
    """Lowest heap after GC per slice of the window, and whether it moves.

    For windows without enough floors. What is left after a young collection includes old
    garbage, so these samples only bound live data from above.
    """
    usable = [
        e
        for e in events
        if e.has_heap_data and e.gc_kind in COLLECTING_KINDS and not _in_warmup(e, thresholds)
    ]
    if usable:  # the latest JVM run only
        last_run = max(e.segment for e in usable)
        usable = [e for e in usable if e.segment == last_run]
    if len(usable) < LIVE_SET_BOUND_MIN_SLICES:
        return LiveSetBound()
    start = usable[0].timestamp
    span_seconds = (usable[-1].timestamp - start).total_seconds()
    if span_seconds / 3600 < thresholds.min_floor_span_hours:
        return LiveSetBound()
    lowest: dict[int, int] = {}
    for event in usable:
        offset = (event.timestamp - start).total_seconds()
        index = min(LIVE_SET_BOUND_SLICES - 1, int(offset / span_seconds * LIVE_SET_BOUND_SLICES))
        lowest[index] = min(lowest.get(index, event.heap_after_kb), event.heap_after_kb)
    if len(lowest) < LIVE_SET_BOUND_MIN_SLICES:
        return LiveSetBound()
    indexes = sorted(lowest)
    slice_hours = span_seconds / 3600 / LIVE_SET_BOUND_SLICES
    xs = [(index + 0.5) * slice_hours for index in indexes]
    ys = [lowest[index] / 1024 for index in indexes]
    slope = theil_sen(xs, ys) or 0.0
    _, p_value = mann_kendall(ys)
    capacity = heap.max_heap_kb if not heap.exceeds_max_heap else None
    growth_pct = slope * (xs[-1] - xs[0]) * 1024 / capacity * 100 if capacity else None
    spread_pct = (max(ys) - min(ys)) * 1024 / capacity * 100 if capacity else None
    limit = thresholds.trend_min_growth_capacity_percentage
    direction: Literal["flat", "rising", "unclear"]
    if growth_pct is None or spread_pct is None:
        direction = "unclear"
    elif growth_pct >= limit and p_value < thresholds.trend_p_value:
        direction = "rising"
    elif growth_pct < limit and spread_pct < 2 * limit:
        direction = "flat"
    else:
        direction = "unclear"
    return LiveSetBound(
        assessed=True,
        slices=len(indexes),
        span_hours=span_seconds / 3600,
        first_kb=lowest[indexes[0]],
        last_kb=lowest[indexes[-1]],
        lowest_kb=min(lowest.values()),
        highest_kb=max(lowest.values()),
        growth_pct_of_capacity=growth_pct,
        p_value=p_value,
        direction=direction,
    )


# ============================================================
# LEAK VERDICT
# ============================================================


def cleaned_floors(trend: FloorTrend) -> list[FloorPoint]:
    """Post-Full-GC floors with a known capacity (start-up left out when later ones exist)."""
    usable = [
        f
        for f in trend.floors
        if f.pct_of_capacity is not None and f.measurement == "post-Full-GC heap occupancy"
    ]
    return [f for f in usable if not f.warmup] or usable


def comparable_floors(trend: FloorTrend) -> list[FloorPoint]:
    """Comparable post-collection floors with known capacity (post-warmup preferred).

    Combines post-Full-GC floors with completed Mixed/CMS floors of ``trend.measurement`` so
    a single startup or early Full GC never hides high post-Mixed or post-CMS occupancy.
    """
    post_warmup = [
        f
        for f in trend.floors
        if not f.warmup
        and f.pct_of_capacity is not None
        and (
            f.measurement == "post-Full-GC heap occupancy"
            or (f.complete and f.measurement == trend.measurement)
        )
    ]
    if post_warmup:
        return post_warmup
    if full_floors := cleaned_floors(trend):
        return full_floors
    return [
        f
        for f in trend.floors
        if f.complete and f.measurement == trend.measurement and f.pct_of_capacity is not None
    ]


def format_size_kb(kb: float) -> str:
    """'512 MiB' / '6.64 GiB'."""
    if 0 < abs(kb) < 1024:
        return f"{kb:.3g} KiB"
    return f"{kb / 1048576:.2f} GiB" if kb >= 1048576 else f"{kb / 1024:.0f} MiB"


def describe_floor_step(trend: FloorTrend) -> str:
    """'Live set jumped from 6.64 GiB (at T1) to 245.29 GiB (at T2)'; '' without a step."""
    step = trend.step_change
    if step is None:
        return ""

    def when(point: FloorPoint) -> str:
        return format_time(point.timestamp, point.wall_clock, point.uptime_seconds)

    return (
        f"Post-GC occupancy jumped from {format_size_kb(step.before.value_kb)} "
        f"(at {when(step.before)}) to {format_size_kb(step.after.value_kb)} "
        f"(at {when(step.after)})"
    )


def describe_hours(hours: float) -> str:
    """'30 min' / '36 h' / '9.5 days'; minutes to the nearest 5, as a forecast is no closer."""
    if round(hours * 60) < 120:
        return f"{max(5, round(hours * 12) * 5)} min"
    return f"{hours:.0f} h" if hours < 72 else f"{hours / 24:.1f} days"


def describe_time_to_capacity(trend: FloorTrend) -> str:
    """'at this rate the old generation is full in 60 h to 110 h, if growth stays linear'."""
    soonest = trend.hours_to_capacity_soonest
    if soonest is None:
        return ""
    limit = trend.capacity_reached_first or "max heap"
    subject = "the old generation" if limit == "old generation" else "the whole heap"
    if soonest == 0:
        when = (
            "after a Full GC"
            if trend.measurement == "post-Full-GC heap occupancy"
            else "after a CMS cycle"
            if trend.measurement.startswith("old-generation")
            else "after comparable collections"
        )
        return f"{subject} is already full {when}"
    latest = trend.hours_to_capacity_latest
    if latest is None:
        span = f"{describe_hours(soonest)} or more"
    elif describe_hours(latest) == describe_hours(soonest):
        span = f"about {describe_hours(soonest)}"
    else:
        span = f"{describe_hours(soonest)} to {describe_hours(latest)}"
    return f"at this rate {subject} is full in {span}, if growth stays linear"


def describe_trend_numbers(trend: FloorTrend) -> str:
    """'+2.0 MiB/h (+19.1% of capacity over 71.0 h, trend test p<0.001)'."""
    if trend.slope_mb_per_hour is None:
        return ""
    if trend.p_value is None:
        rate = format_mb_per_hour(trend.slope_mb_per_hour)
        reason = trend.forecast_limit or "correlated trend residuals"
        return f"{rate}, inference withheld due to {reason}"
    growth = (
        f"{trend.growth_pct_of_capacity:+.1f}% of capacity"
        if trend.growth_pct_of_capacity is not None
        else f"{trend.growth_mb or 0.0:+.0f} MiB"
    )
    p_text = "p<0.001" if trend.p_value < 0.001 else f"p={trend.p_value:.3f}"
    return (
        f"{format_mb_per_hour(trend.slope_mb_per_hour)} ({growth} over {trend.span_hours:.1f} h, "
        f"trend test {p_text})"
    )


def assess_leak(summary: GCSummary, thresholds: DiagnosticThresholds) -> LeakVerdict:
    """What the floors say about the live set: a verdict with its evidence, not a score."""
    trend = summary.floor_trend
    bound = summary.live_set_bound
    floors = trend.active_trend_floors
    evidence: list[str] = []
    what = (
        trend.measurement[0].upper() + trend.measurement[1:]
        if trend.measurement
        else "Post-GC occupancy"
    )

    def bound_line() -> str:
        capacity = (
            summary.heap.max_heap_kb
            if summary.heap.max_heap_known and not summary.heap.exceeds_max_heap
            else None
        )
        pct = (
            f" ({bound.lowest_kb / capacity * 100:.1f}% to "
            f"{bound.highest_kb / capacity * 100:.1f}% of max heap)"
            if capacity
            else ""
        )
        return (
            f"Lowest heap after GC stayed between {format_size_kb(bound.lowest_kb)} and "
            f"{format_size_kb(bound.highest_kb)}{pct} across {bound.slices} slices of "
            f"{bound.span_hours:.1f} h"
        )

    if not floors:
        evidence.append(f"Retention trend not assessed: {trend.reason or 'no comparable samples'}")
        if bound.assessed:
            evidence.append(bound_line())
            evidence.append("These heap samples are upper bounds that include unreclaimed objects")
        return LeakVerdict(
            verdict="not_assessed",
            basis="upper bound" if bound.assessed else "",
            evidence=evidence,
        )

    first_last = (
        f"{what} went from {format_size_kb(floors[0].value_kb)} to "
        f"{format_size_kb(floors[-1].value_kb)} across {len(floors)} sample(s)"
    )
    latest = floors[-1].pct_of_capacity
    peak_old = summary.peak_post_full_old
    old_saturated = (
        peak_old is not None
        and peak_old.pct_of_capacity is not None
        and peak_old.pct_of_capacity > thresholds.heap_warning_percentage
    )
    step = describe_floor_step(trend)
    if trend.pattern == "plateau":
        evidence.append(f"{first_last}. Recent samples leveled off. Check cache and load changes.")
    elif trend.pattern == "declining":
        evidence.append(f"{first_last}. Retained occupancy declined.")
    if trend.assessed and trend.direction == "growing":
        evidence.append(f"{first_last}: {describe_trend_numbers(trend)}")
        if trend.forecast_limit:
            evidence.append(f"Projection withheld due to {trend.forecast_limit}")
        if to_capacity := describe_time_to_capacity(trend):
            evidence.append(to_capacity[0].upper() + to_capacity[1:])
        if step:
            evidence.append(step)
        if summary.reclamation_declining:
            evidence.append("Each heap-pressure Full GC frees a smaller share of the heap")
        if summary.full_gc_accelerating:
            evidence.append("Heap-pressure Full GCs are coming faster")
        return LeakVerdict(verdict="growing", basis="floors", evidence=evidence)
    if step:
        evidence.append(f"{step} - sudden retention rather than gradual growth")
        if latest is not None:
            evidence.append(f"Latest floor at {latest:.1f}% of capacity")
        return LeakVerdict(verdict="step_change", basis="floors", evidence=evidence)
    if (latest is not None and latest > thresholds.heap_warning_percentage) or old_saturated:
        if latest is not None and latest > thresholds.heap_warning_percentage:
            evidence.append(f"Latest floor at {latest:.1f}% of capacity")
        elif peak_old is not None and peak_old.pct_of_capacity is not None:
            evidence.append(
                f"Post-Full-GC old generation reached {peak_old.pct_of_capacity:.1f}% of its "
                "capacity"
            )
        evidence.append(
            f"{first_last}: {describe_trend_numbers(trend)}"
            if trend.assessed
            else f"{first_last}; trend not assessed: {trend.reason}"
        )
        return LeakVerdict(verdict="full", basis="floors", evidence=evidence)
    if trend.assessed:
        if trend.pattern == "plateau":
            evidence.append(f"Overall slope before leveling off: {describe_trend_numbers(trend)}")
            return LeakVerdict(verdict="none", basis="floors", evidence=evidence)
        if trend.direction == "unclear":
            label = (
                "too few samples to confirm a trend" if len(floors) < 5 else "no consistent trend"
            )
            evidence.append(f"{first_last}; {label}: {describe_trend_numbers(trend)}")
            return LeakVerdict(verdict="not_assessed", basis="floors", evidence=evidence)
        evidence.append(f"{first_last}; no material growth: {describe_trend_numbers(trend)}")
        return LeakVerdict(verdict="none", basis="floors", evidence=evidence)
    if bound.assessed and bound.direction == "flat":
        return LeakVerdict(
            verdict="not_assessed",
            basis="upper bound",
            evidence=[bound_line(), f"{first_last}; floor trend not assessed: {trend.reason}"],
        )
    evidence.append(f"{first_last}; trend not assessed: {trend.reason}")
    return LeakVerdict(verdict="not_assessed", basis="floors", evidence=evidence)


# ============================================================
# COLLECTOR METRICS
# ============================================================


def analyze_metaspace(
    events: list[GCEvent],
    metadata_full_gcs: int,
    *,
    max_metaspace_bytes: int | None = None,
    warmup_seconds: float = 600.0,
) -> MetaspaceAnalysis | None:
    """Metaspace used sizes, growth after warm-up, and Full GCs that metaspace triggered.

    The bracketed figure on a metaspace log line is reserved (Java 8, JDK 11) or committed
    (JDK 17+) space, not a limit, so a percentage is only computed against
    -XX:MaxMetaspaceSize when that flag is known. Class loading during start-up is left out
    of the growth figure.
    """
    metaspace_events = [
        e for e in events if e.metaspace_before_kb is not None and e.metaspace_after_kb is not None
    ]
    if not metaspace_events and not metadata_full_gcs:
        return None
    # Measure growth within the latest JVM run so restarts do not compare two different JVMs.
    latest_run = max((e.segment for e in metaspace_events), default=1)
    latest_meta = in_run_order([e for e in metaspace_events if e.segment == latest_run])
    latest_used = [e.metaspace_after_kb or 0 for e in latest_meta]
    used = [e.metaspace_after_kb or 0 for e in metaspace_events]
    limit_kb = max_metaspace_bytes // 1024 if max_metaspace_bytes else None
    used_percentages = [value / limit_kb * 100 for value in used] if limit_kb else []

    def past_warmup(event: GCEvent) -> bool:
        if event.uptime_seconds is not None:
            return event.uptime_seconds >= warmup_seconds
        elapsed = (event.timestamp - latest_meta[0].timestamp).total_seconds()
        return elapsed >= warmup_seconds

    steady = [e.metaspace_after_kb or 0 for e in latest_meta if past_warmup(e)]
    growth_measured = len(steady) >= 2
    growth_kb = steady[-1] - steady[0] if growth_measured else 0

    warnings: list[str] = []
    if used_percentages and max(used_percentages) > 90:
        warnings.append(f"Metaspace peaked at {max(used_percentages):.1f}% of -XX:MaxMetaspaceSize")
    if growth_kb > 50 * 1024:
        warnings.append(
            f"Metaspace grew by {growth_kb // 1024} MiB after warm-up "
            f"({steady[0] // 1024} MiB to {steady[-1] // 1024} MiB)"
        )

    return MetaspaceAnalysis(
        metaspace_events_count=len(metaspace_events),
        average_metaspace_used_percentage=mean(used_percentages) if used_percentages else 0.0,
        peak_metaspace_used_percentage=max(used_percentages) if used_percentages else 0.0,
        metaspace_growth_kb=growth_kb,
        metaspace_growing=growth_kb > 10 * 1024,
        metadata_full_gc_count=metadata_full_gcs,
        metaspace_warnings=warnings,
        first_used_kb=latest_used[0] if latest_used else 0,
        peak_used_kb=max(used) if used else 0,
        last_used_kb=latest_used[-1] if latest_used else 0,
        max_metaspace_kb=limit_kb,
        limit_known=limit_kb is not None,
        growth_measured=growth_measured,
    )


def in_run_order(events: list[GCEvent]) -> list[GCEvent]:
    """Events by JVM run, then time: for comparing each pause with the one before it.

    Runs logged with uptime only all start at uptime 0, so a plain time order would
    interleave their pauses.
    """
    return sorted(events, key=lambda e: (e.segment, e.timestamp))


def _humongous_allocation_and_seconds(events: list[GCEvent]) -> tuple[int, float]:
    """(estimated humongous KB grown, mutator seconds over those exact measured intervals)."""
    ordered = in_run_order(events)
    allocated_kb = 0
    running_seconds = 0.0
    segment: int | None = None
    last_pause_end: datetime | None = None
    prev_hum_after: int | None = None
    cycle_seconds = 0.0
    for event in ordered:
        if event.segment != segment:
            segment = event.segment
            last_pause_end = event.pause_end
            prev_hum_after = (
                event.humongous_after_kb if event.humongous_before_kb is not None else None
            )
            cycle_seconds = 0.0
            continue
        assert last_pause_end is not None
        gap = (event.pause_start - last_pause_end).total_seconds()
        if gap > 0:
            cycle_seconds += gap
        last_pause_end = max(last_pause_end, event.pause_end)
        if event.humongous_before_kb is not None:
            if prev_hum_after is not None and cycle_seconds > 0:
                allocated_kb += max(0, event.humongous_before_kb - prev_hum_after)
                running_seconds += cycle_seconds
            prev_hum_after = event.humongous_after_kb
            cycle_seconds = 0.0
    return allocated_kb, running_seconds


def humongous_allocation_kb(events: list[GCEvent]) -> int:
    """Estimate humongous region growth between pauses, including unused region tails.

    Humongous regions are freed only inside pauses (eager reclaim in a young collection,
    Cleanup, Full GC), so growth from one pause's "after" to the next pause's "before" is
    a footprint estimate. Missing pauses can hide reclamation.
    """
    series = in_run_order([e for e in events if e.humongous_before_kb is not None])
    return sum(
        max(0, (later.humongous_before_kb or 0) - (earlier.humongous_after_kb or 0))
        for earlier, later in pairwise(series)
        if earlier.segment == later.segment and earlier.humongous_after_kb is not None
    )


def calculate_g1_metrics(
    events: list[GCEvent],
    runtime_hours: float | None,
    *,
    heap: HeapStats,
    running_seconds: float,
    allocation_rate_mb_sec: float | None,
    mmu_violations: int,
    thresholds: DiagnosticThresholds,
    max_heap_by_segment: dict[int, int | None] | None = None,
) -> G1Metrics:
    """G1 mixed collections, marking cycles, humongous objects and evacuation failures.

    A "G1 Humongous Allocation" cause on a pause that starts marking only says that the
    marking threshold was found exceeded when a humongous object was allocated (G1 checks
    it at every such allocation); it does not say humongous objects fill the heap. That is
    judged from the humongous region counts instead.
    """
    mixed = [e for e in events if e.gc_kind == "Mixed"]
    humongous = [e for e in events if e.humongous_detected]
    evacuation_failures = [e for e in events if e.evacuation_failed]
    to_space = [e for e in events if e.to_space_exhausted]
    remarks = sum(1 for e in events if e.gc_kind == "Remark")
    starts = [e for e in events if e.concurrent_start]
    capacities = max_heap_by_segment or {}

    exceeded_runs: set[int] = set()
    for event in events:
        if not event.has_heap_data:
            continue
        cap = capacities.get(event.segment) if len(capacities) > 1 else heap.max_heap_kb
        if cap and max(event.heap_before_kb, event.heap_after_kb) > cap:
            exceeded_runs.add(event.segment)

    def capacity_for(event: GCEvent) -> int | None:
        if event.segment in exceeded_runs or (len(capacities) <= 1 and heap.exceeds_max_heap):
            return None
        return capacities.get(event.segment) if len(capacities) > 1 else heap.max_heap_kb

    start_pcts = [
        e.old_after_kb / cap * 100
        for e in starts
        if e.old_after_kb is not None and (cap := capacity_for(e)) and not _in_warmup(e, thresholds)
    ]
    with_humongous = [e for e in events if e.humongous_before_kb is not None]
    peak_humongous = (
        max(max(e.humongous_before_kb or 0, e.humongous_after_kb or 0) for e in with_humongous)
        if with_humongous
        else None
    )
    hum_peak_pcts = [
        max(e.humongous_before_kb or 0, e.humongous_after_kb or 0) / cap * 100
        for e in with_humongous
        if (cap := capacity_for(e))
    ]
    peak_pct = max(hum_peak_pcts) if hum_peak_pcts else None
    typical_humongous = (
        int(median(e.humongous_before_kb or 0 for e in with_humongous)) if with_humongous else None
    )
    hum_before_pcts = [
        (e.humongous_before_kb or 0) / cap * 100 for e in with_humongous if (cap := capacity_for(e))
    ]
    typical_pct = median(hum_before_pcts) if hum_before_pcts else None
    humongous_rate: float | None = None
    humongous_share: float | None = None
    if len(with_humongous) >= 2:
        hum_kb, hum_running = _humongous_allocation_and_seconds(events)
        denom = hum_running if hum_running > 0 else running_seconds
        if denom > 0:
            humongous_rate = hum_kb / 1024 / denom
            if allocation_rate_mb_sec:
                humongous_share = min(100.0, humongous_rate / allocation_rate_mb_sec * 100)

    # Evacuation failures get their own health warning; this list holds the rest.
    warnings: list[str] = []
    fills_heap = (
        typical_pct is not None
        and typical_pct >= thresholds.humongous_heap_share_warning_percentage
    )
    dominates_allocation = (
        humongous_share is not None
        and humongous_share >= thresholds.humongous_allocation_share_warning_percentage
    )
    if peak_humongous is not None and (fills_heap or dominates_allocation):
        parts: list[str] = []
        if typical_pct is not None and typical_humongous is not None:
            parts.append(
                f"humongous regions typically occupied {format_size_kb(typical_humongous)} "
                f"({typical_pct:.1f}% of the heap)"
                + (
                    f", up to {format_size_kb(peak_humongous)} ({peak_pct:.1f}%)"
                    if peak_pct is not None
                    else ""
                )
            )
        if humongous_rate is not None and humongous_share is not None:
            parts.append(
                f"estimated humongous region growth ran at {humongous_rate:.2f} MiB/s "
                f"({humongous_share:.0f}% of estimated allocation including region slack)"
            )
        warnings.append(
            (
                "Humongous regions take a large share of the heap. "
                if fills_heap
                else "Humongous region growth is large relative to estimated allocation. "
            )
            + "; ".join(parts)
        )
    return G1Metrics(
        mixed_gc_count=len(mixed),
        mixed_gc_frequency_per_hour=len(mixed) / runtime_hours if runtime_hours else None,
        average_mixed_gc_pause_seconds=mean(e.pause_time_seconds for e in mixed) if mixed else 0.0,
        humongous_allocation_count=len(humongous),
        evacuation_failure_count=len(evacuation_failures),
        to_space_exhausted_count=len(to_space),
        # every completed G1 marking cycle has exactly one Remark pause
        concurrent_marking_cycles=remarks,
        concurrent_start_count=len(starts),
        humongous_concurrent_start_count=sum(1 for e in starts if e.humongous_detected),
        median_marking_start_pct=median(start_pcts) if start_pcts else None,
        marking_cycles_per_hour=remarks / runtime_hours if runtime_hours else None,
        mixed_per_marking_cycle=len(mixed) / remarks if remarks else None,
        peak_humongous_kb=peak_humongous,
        peak_humongous_pct=peak_pct,
        typical_humongous_kb=typical_humongous,
        typical_humongous_pct=typical_pct,
        humongous_allocation_mb_sec=humongous_rate,
        humongous_allocation_share_pct=humongous_share,
        mmu_violation_count=mmu_violations,
        g1_warnings=warnings,
    )


def calculate_cms_metrics(events: list[GCEvent], runtime_hours: float | None) -> CMSMetrics:
    """CMS cycles (= Initial Mark pauses) and the two CMS failure modes."""
    initial_marks = [e for e in events if e.gc_kind == "Initial Mark"]
    remarks = [e for e in events if e.gc_kind == "Remark"]
    return CMSMetrics(
        concurrent_cycles=len(initial_marks),
        cms_cycle_frequency_per_hour=len(initial_marks) / runtime_hours if runtime_hours else None,
        concurrent_mode_failures=sum(1 for e in events if e.concurrent_mode_failure),
        promotion_failures=sum(1 for e in events if e.promotion_failed),
        average_initial_mark_pause_seconds=(
            mean(e.pause_time_seconds for e in initial_marks) if initial_marks else 0.0
        ),
        average_remark_pause_seconds=mean(e.pause_time_seconds for e in remarks)
        if remarks
        else 0.0,
    )


def max_events_in_window(times: list[float], window_seconds: float) -> int:
    """Largest number of timestamps (sorted seconds) inside any window of that length."""
    best = 0
    start = 0
    for end, t in enumerate(times):
        while t - times[start] > window_seconds:
            start += 1
        best = max(best, end - start + 1)
    return best


def max_back_to_back(starts: list[float], ends: list[float], window_seconds: float) -> int:
    """Most pauses in a row where the last starts within the window of the first one ending.

    Measuring from the end of the first pause keeps long pauses countable: three 150 s Full
    GCs 30 s apart are back-to-back even though their starts are 180 s apart.
    """
    best = 0
    first = 0
    for last, start in enumerate(starts):
        while start - ends[first] > window_seconds:
            first += 1
        best = max(best, last - first + 1)
    return best


def merge_intervals(intervals: list[tuple[float, float]]) -> list[tuple[float, float]]:
    """Sorted, non-overlapping copy of (start, end) intervals."""
    merged: list[tuple[float, float]] = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def worst_pause_share(
    intervals: list[tuple[float, float]],
    window_seconds: float,
    *,
    bounds: tuple[float, float] | None = None,
) -> tuple[float, float] | None:
    """(paused seconds, window start) of the window holding the most pause time.

    ``intervals`` are merged (start, end) pause times in seconds. Returns None when the
    pauses span less than one window. The maximum is always reached with the window starting
    at a pause start or ending at a pause end, so only those positions are tried.
    """
    if not intervals:
        return None
    span_start, span_end = bounds or (intervals[0][0], intervals[-1][1])
    if span_end - span_start < window_seconds:
        return None
    starts = [start for start, _ in intervals]
    cumulative = [0.0]
    for start, end in intervals:
        cumulative.append(cumulative[-1] + (end - start))

    def paused_before(moment: float) -> float:
        count = bisect_right(starts, moment)
        if count == 0:
            return 0.0
        start, end = intervals[count - 1]
        return cumulative[count - 1] + min(end, moment) - start

    best_paused, best_start = -1.0, span_start
    latest_start = span_end - window_seconds
    for start, end in intervals:
        for candidate in (start, end - window_seconds):
            window_start = min(max(candidate, span_start), latest_start)
            paused = paused_before(window_start + window_seconds) - paused_before(window_start)
            if paused > best_paused:
                best_paused, best_start = paused, window_start
    return best_paused, best_start


PAUSE_SHARE_WINDOWS_SECONDS: tuple[float, ...] = (60.0, 300.0, 900.0)
# Below this many pauses a P99 is the maximum under another name
MIN_PAUSES_FOR_P99 = 100
MIN_PAUSES_FOR_P999 = 1000
# Timeline slice lengths; the shortest one that keeps the table within TIMELINE_MAX_ROWS is used
TIMELINE_BUCKET_SECONDS: tuple[float, ...] = (60.0, 300.0, 900.0, 3600.0, 10800.0, 21600.0, 86400.0)
TIMELINE_MAX_ROWS = 48


def timeline_bucket_length(span_seconds: float) -> float:
    """Slice length for a window of this many seconds."""
    for length in TIMELINE_BUCKET_SECONDS:
        if span_seconds / length <= TIMELINE_MAX_ROWS:
            return length
    days_per_bucket = -(-span_seconds // (TIMELINE_MAX_ROWS * 86400.0))  # ceiling
    return days_per_bucket * 86400.0


def build_timeline(
    events: list[GCEvent],
    event_starts: list[float],
    pause_spans: list[tuple[float, float]],
    origin: datetime,
    heap_capacity_kb: int | None,
    *,
    heap_by_segment: dict[int, int | None] | None = None,
    bounds: tuple[float, float] | None = None,
    observed_spans: list[tuple[float, float]] | None = None,
) -> tuple[list[TimelineBucket], float]:
    """Cut the window into equal slices: pauses, time paused, longest pause, Full GCs, heap.

    ``event_starts`` are each event's pause start and ``pause_spans`` the merged, clipped
    pause intervals, both in seconds from ``origin``. A pause counts in the slice it starts
    in; its paused time is split across the slices it covers.
    """
    if not pause_spans or pause_spans[-1][1] <= pause_spans[0][0]:
        return [], 0.0
    span_start, span_end = bounds or (pause_spans[0][0], pause_spans[-1][1])
    length = timeline_bucket_length(span_end - span_start)
    count = max(1, int(-(-(span_end - span_start) // length)))
    first_uptime = events[0].uptime_seconds
    wall_clock = all(e.wall_clock for e in events)
    multi_run_wall_clock = wall_clock and len({e.segment for e in events}) > 1
    buckets: list[TimelineBucket] = []
    for index in range(count):
        offset = span_start + index * length
        buckets.append(
            TimelineBucket(
                start=origin + timedelta(seconds=offset),
                wall_clock=wall_clock,
                uptime_seconds=(
                    None if multi_run_wall_clock or first_uptime is None else first_uptime + offset
                ),
                length_seconds=(
                    sum(
                        max(0.0, min(high, offset + length) - max(low, offset))
                        for low, high in observed_spans
                    )
                    if observed_spans is not None
                    else min(length, span_end - offset)
                ),
            )
        )

    def bucket_of(moment: float) -> TimelineBucket:
        return buckets[min(count - 1, max(0, int((moment - span_start) // length)))]

    for start, end in pause_spans:
        index = min(count - 1, max(0, int((start - span_start) // length)))
        while index < count and span_start + index * length < end:
            slice_start = span_start + index * length
            overlap = min(end, slice_start + length) - max(start, slice_start)
            buckets[index].paused_seconds += max(0.0, overlap)
            index += 1
    for event, start in zip(events, event_starts, strict=True):
        bucket = bucket_of(start)
        bucket.pause_count += 1
        bucket.longest_pause_seconds = max(bucket.longest_pause_seconds, event.pause_time_seconds)
        bucket.full_gc_count += event.gc_kind == "Full"
        if event.has_heap_data and event.gc_kind in COLLECTING_KINDS:
            bucket.heap_after_kb = event.heap_after_kb
            capacity = heap_by_segment.get(event.segment) if heap_by_segment else heap_capacity_kb
            bucket.heap_after_percentage = (
                event.heap_after_kb / capacity * 100 if capacity else None
            )
    for bucket in buckets:
        if bucket.length_seconds > 0:
            bucket.paused_percentage = min(
                100.0, bucket.paused_seconds / bucket.length_seconds * 100
            )
    return buckets, length


# Pauses shorter than this are not judged on CPU split: the log resolves 10 ms
MIN_JUDGED_REAL_SECONDS = 0.1
HIGH_SYS_SHARE_OF_USER = 0.2
OFF_CPU_REAL_FACTOR = 1.5
SLOW_SAFEPOINT_STOPPING_SECONDS = 1.0


def cpu_parallelism(user: float | None, sys: float | None, real: float | None) -> float | None:
    """Effective CPU parallelism ``(user + sys) / real`` when all three times are logged."""
    if user is None or sys is None or real is None or real <= 0:
        return None
    return (user + sys) / real


def classify_cpu_stall(user: float | None, sys: float | None, real: float | None) -> list[str]:
    """Identify kernel-heavy or off-CPU pause anomalies using the same rules as CpuStats."""
    if user is None or sys is None or real is None or real < MIN_JUDGED_REAL_SECONDS:
        return []
    flags: list[str] = []
    if sys > HIGH_SYS_SHARE_OF_USER * user:
        flags.append("high sys")
    if real > OFF_CPU_REAL_FACTOR * (user + sys):
        flags.append("off-CPU")
    return flags


def compute_cpu_stats(events: list[GCEvent]) -> CpuStats | None:
    """Where pause time went: collecting (user), the kernel (sys), or waiting (real >> CPU)."""
    timed = [
        e
        for e in events
        if e.cpu_user_seconds is not None
        and e.cpu_sys_seconds is not None
        and e.cpu_real_seconds is not None
    ]
    if not timed:
        return None

    def describe(event: GCEvent) -> str:
        return (
            f"user={event.cpu_user_seconds:.2f} sys={event.cpu_sys_seconds:.2f} "
            f"real={event.cpu_real_seconds:.2f} at "
            f"{format_time(event.timestamp, event.wall_clock, event.uptime_seconds)}"
        )

    judged = [e for e in timed if (e.cpu_real_seconds or 0.0) >= MIN_JUDGED_REAL_SECONDS]
    high_sys = [
        e
        for e in judged
        if (e.cpu_sys_seconds or 0.0) > HIGH_SYS_SHARE_OF_USER * (e.cpu_user_seconds or 0.0)
    ]
    off_cpu = [
        e
        for e in judged
        if (e.cpu_real_seconds or 0.0)
        > OFF_CPU_REAL_FACTOR * ((e.cpu_user_seconds or 0.0) + (e.cpu_sys_seconds or 0.0))
    ]
    ratios: dict[str, list[float]] = {}
    for event in judged:
        ratios.setdefault(event.gc_kind, []).append(
            ((event.cpu_user_seconds or 0.0) + (event.cpu_sys_seconds or 0.0))
            / (event.cpu_real_seconds or 1.0)
        )
    return CpuStats(
        pauses_with_cpu_times=len(timed),
        judged_pauses=len(judged),
        parallelism_by_kind={kind: median(values) for kind, values in ratios.items()},
        high_sys_count=len(high_sys),
        worst_high_sys=describe(max(high_sys, key=lambda e: e.cpu_sys_seconds or 0.0))
        if high_sys
        else "",
        off_cpu_count=len(off_cpu),
        worst_off_cpu=describe(
            max(
                off_cpu,
                key=lambda e: (
                    (e.cpu_real_seconds or 0.0)
                    - (e.cpu_user_seconds or 0.0)
                    - (e.cpu_sys_seconds or 0.0)
                ),
            )
        )
        if off_cpu
        else "",
    )


def find_survivor_overflow(
    events: list[GCEvent], thresholds: DiagnosticThresholds
) -> tuple[SurvivorOverflow | None, bool]:
    """Near-full survivor space alongside old growth can also reflect normal aging."""
    young = [e for e in events if e.gc_kind == "Young" and e.survivor_used_percentage is not None]
    overflowing = [
        e
        for e in young
        if (e.survivor_used_percentage or 0.0) >= thresholds.survivor_full_percentage
        and e.old_before_kb is not None
        and e.old_after_kb is not None
        and OLD_AFTER_ABOVE_CAPACITY not in e.data_inconsistencies
        and e.old_after_kb > e.old_before_kb
    ]
    if len(overflowing) < thresholds.survivor_overflow_min_count:
        return None, bool(young)
    first, last = overflowing[0], overflowing[-1]
    survivor_caps = [
        e.survivor_capacity_kb for e in overflowing if e.survivor_capacity_kb is not None
    ]
    return (
        SurvivorOverflow(
            count=len(overflowing),
            young_gc_count=len(young),
            first_when=format_time(first.timestamp, first.wall_clock, first.uptime_seconds),
            last_when=format_time(last.timestamp, last.wall_clock, last.uptime_seconds),
            smallest_survivor_capacity_kb=min(survivor_caps, default=0),
            survivor_capacity_kb=max(survivor_caps, default=0),
            promoted_kb=sum((e.old_after_kb or 0) - (e.old_before_kb or 0) for e in overflowing),
        ),
        True,
    )


def _record_moment(record: SideRecord, use_wall_clock: bool) -> float | None:
    """When a side record was written, as seconds on the chosen time axis."""
    if use_wall_clock:
        return record.timestamp.timestamp() if record.timestamp is not None else None
    return record.uptime_seconds


def compute_concurrent_stats(
    records: list[SideRecord], runtime_seconds: float, seconds_in_span: float
) -> ConcurrentStats | None:
    """Time the collector worked alongside the application (not counted in pause overhead).

    ``seconds_in_span`` is the part of that work inside the observed span; the share is of it.
    """
    concurrent = [r for r in records if r.kind == "concurrent"]
    if not concurrent:
        return None
    total = sum(r.seconds for r in concurrent)
    label = Counter(r.label for r in concurrent).most_common(1)[0][0]
    # CMS logs Mark and Sweep as two separate phase records per cycle; pair them so cycles
    # are counted once instead of twice.
    if any(r.phase in ("mark", "sweep") for r in concurrent):
        cycle_durations: list[float] = []
        open_mark = False
        for record in concurrent:
            if record.phase == "sweep" and open_mark and cycle_durations:
                cycle_durations[-1] += record.seconds
                open_mark = False
            else:
                cycle_durations.append(record.seconds)
                open_mark = record.phase == "mark"
        cycle_count = len(cycle_durations)
        longest = max(cycle_durations)
    else:
        cycle_count = len(concurrent)
        longest = max(r.seconds for r in concurrent)
    first, last = concurrent[0], concurrent[-1]
    span: float | None = None
    for wall_clock in (True, False):
        start, end = _record_moment(first, wall_clock), _record_moment(last, wall_clock)
        if start is not None and end is not None and end >= start:
            span = end - start
            break
    return ConcurrentStats(
        label=label,
        cycles=cycle_count,
        total_seconds=total,
        share_percentage=min(100.0, seconds_in_span / runtime_seconds * 100)
        if runtime_seconds
        else None,
        average_seconds=total / cycle_count,
        longest_seconds=longest,
        first_when=first.when,
        last_when=last.when,
        span_seconds=span,
    )


# A safepoint line is written a moment after the pause it reports; allow this much slack
# when matching the two
SAFEPOINT_MATCH_TOLERANCE_SECONDS = 0.05


GC_SAFEPOINT_OPERATIONS = frozenset(
    {
        "G1CollectForAllocation",
        "G1CollectFull",
        "G1PauseRemark",
        "G1PauseCleanup",
        "G1TryInitiateConcMark",
        "G1Concurrent",
        "CGC_Operation",
        "CollectForMetadataAllocation",
        "ParallelGCFailedAllocation",
        "ParallelGCSystemGC",
        "GenCollectForAllocation",
        "GenCollectFull",
        "CMS_Initial_Mark",
        "CMS_Final_Remark",
        "ZMarkStart",
        "ZMarkEnd",
        "ZRelocateStart",
        "ShenandoahInitMark",
        "ShenandoahFinalMarkStartEvac",
        "ShenandoahInitUpdateRefs",
        "ShenandoahFinalUpdateRefs",
    }
)
NON_GC_SAFEPOINT_OPERATIONS = frozenset(
    {
        "ThreadDump",
        "FindDeadlocks",
        "GetAllStackTraces",
        "GetThreadListStackTraces",
        "GetStackTrace",
        "GetMultipleStackTraces",
        "PrintThreads",
        "PrintJNI",
        "Deoptimize",
        "DeoptimizeFrame",
        "RevokeBias",
        "BulkRevokeBias",
        "EnableBiasedLocking",
        "Cleanup",
        "RedefineClasses",
        "RetransformClasses",
        "ICBufferFull",
        "ChangeBreakpoints",
        "HandshakeFallback",
        "JFRCheckpoint",
        "JFROldObject",
        "ForceSafepoint",
        "Verify",
        "Exit",
        "Halt",
    }
)
# VM operations that may trigger an explicit Full GC (e.g. live heap dump / inspection);
# match against overlapping GC pauses first, and classify as non-GC only when no GC ran.
MAYBE_GC_SAFEPOINT_OPERATIONS = frozenset({"HeapDumper", "GC_HeapInspection"})


def classify_safepoints(
    records: list[SideRecord],
    events: list[GCEvent] | None = None,
    *,
    empty_window_covered: bool = False,
) -> tuple[int, list[SideRecord], int]:
    """Split safepoint records into ``(gc_count, non_gc_records, unmatched_count)``."""
    stops = [record for record in records if record.kind == "safepoint"]
    if not stops:
        return 0, [], 0
    events = events or []
    segments = {event.segment for event in events}
    default_segment = next(iter(segments)) if len(segments) == 1 else None
    spans: dict[tuple[int, bool], list[tuple[float, float]]] = {}
    for event in events:
        if event.wall_clock:
            spans.setdefault((event.segment, True), []).append(
                (event.pause_start.timestamp(), event.pause_end.timestamp())
            )
        if event.uptime_seconds is not None:
            uptime = event.uptime_seconds
            seconds = event.pause_time_seconds
            start, end = (
                (uptime - seconds, uptime)
                if event.stamp_at_pause_end
                else (uptime, uptime + seconds)
            )
            spans.setdefault((event.segment, False), []).append((start, end))
    lookups: dict[tuple[int, bool], tuple[list[float], list[float]]] = {}
    for key, intervals in spans.items():
        merged = merge_intervals(sorted(intervals))
        lookups[key] = ([start for start, _ in merged], [end for _, end in merged])

    gc_count = 0
    unmatched_count = 0
    non_gc: list[SideRecord] = []
    for record in stops:
        if record.operation in NON_GC_SAFEPOINT_OPERATIONS:
            non_gc.append(record)
            continue
        if record.operation in GC_SAFEPOINT_OPERATIONS:
            gc_count += 1
            continue
        segment = record.segment if record.segment is not None else default_segment
        placed = False
        matched = False
        if segment is not None:
            for wall_clock in (True, False):
                moment = _record_moment(record, wall_clock)
                lookup = lookups.get((segment, wall_clock))
                if moment is None or lookup is None:
                    continue
                placed = True
                starts, ends = lookup
                index = bisect_right(starts, moment + SAFEPOINT_MATCH_TOLERANCE_SECONDS) - 1
                matched = (
                    index >= 0
                    and ends[index] >= moment - record.seconds - SAFEPOINT_MATCH_TOLERANCE_SECONDS
                )
                break
        if matched:
            gc_count += 1
        elif (
            placed
            or record.operation in MAYBE_GC_SAFEPOINT_OPERATIONS
            or (
                empty_window_covered
                and (record.timestamp is not None or record.uptime_seconds is not None)
            )
        ):
            # Placed in time against the run's GC pauses with no overlap: a non-GC stop
            # (covers Java 8, JDK 9-12 without operation names, and uncatalogued VM ops).
            non_gc.append(record)
        else:
            unmatched_count += 1
    return gc_count, non_gc, unmatched_count


def compute_safepoint_stats(
    records: list[SideRecord],
    events: list[GCEvent] | None = None,
    thresholds: DiagnosticThresholds | None = None,
    *,
    empty_window_covered: bool = False,
) -> SafepointStats | None:
    """Keep the logged elapsed and phase times, and classify independently of thresholds."""
    stops = [record for record in records if record.kind == "safepoint"]
    if not stops:
        return None
    longest = max(stops, key=lambda record: record.seconds)
    reaching = [record.stopping_seconds for record in stops if record.stopping_seconds is not None]
    at = [
        record.at_safepoint_seconds for record in stops if record.at_safepoint_seconds is not None
    ]
    slowest = max(stops, key=lambda record: record.stopping_seconds or 0.0)
    gc_count, non_gc, unmatched_count = classify_safepoints(
        stops, events, empty_window_covered=empty_window_covered
    )
    stats = SafepointStats(
        count=len(stops),
        total_stopped_seconds=sum(record.seconds for record in stops),
        longest_stopped_seconds=longest.seconds,
        longest_stopped_when=longest.when,
        total_reaching_seconds=sum(reaching) if reaching else None,
        total_at_safepoint_seconds=sum(at) if at else None,
        slow_to_stop_count=sum(seconds >= SLOW_SAFEPOINT_STOPPING_SECONDS for seconds in reaching),
        longest_stopping_seconds=slowest.stopping_seconds or 0.0,
        longest_stopping_when=slowest.when if slowest.stopping_seconds else "",
        gc_count=gc_count,
        unmatched_count=unmatched_count,
    )
    stats.non_gc_count = None if stats.unmatched_count == len(stops) else len(non_gc)
    stats.non_gc_total_seconds = sum(record.seconds for record in non_gc)
    if non_gc:
        worst = max(non_gc, key=lambda record: record.seconds)
        stats.longest_non_gc_seconds = worst.seconds
        stats.longest_non_gc_when = worst.when
        stats.longest_non_gc_operation = worst.operation
        stats.longest_non_gc_stopping_seconds = worst.stopping_seconds
        limit = (thresholds or DiagnosticThresholds()).longest_pause_warning_seconds
        stats.non_gc_over_warning_count = sum(record.seconds >= limit for record in non_gc)
    return stats


def allocation_rate(
    events: list[GCEvent], *, whole_heap: bool = False
) -> tuple[float | None, str | None, float]:
    """Allocation between consecutive GCs: (MiB/s, basis, seconds it was measured over).

    Allocated between GC n-1 and GC n = occupancy before GC n - occupancy after GC n-1.
    The rate is per second the application was running: time inside pauses and downtime
    between JVM runs are left out. Young-generation sizes are preferred for generational
    collectors (old gen can shrink concurrently under CMS). G1 uses the whole heap
    (``whole_heap``): it only frees memory inside pauses, and its young sizes leave out
    humongous objects, which are allocated straight into old regions.
    """
    return _ordered_allocation_rate(in_run_order(events), whole_heap)


def _ordered_allocation_rate(
    events: list[GCEvent], whole_heap: bool
) -> tuple[float | None, str | None, float]:
    """Measure an already ordered run or slice without sorting the same events again.

    Tracks mutator time between every pause so intermediate pauses without sizes (e.g.
    Remark/Cleanup/Initial Mark) are subtracted from mutator time rather than diluting the
    rate, and never bridges across any collecting pause missing the measured size fields.
    """
    use_young = (
        not whole_heap
        and sum(1 for e in events if e.young_before_kb is not None and e.young_after_kb is not None)
        >= 2
    )
    basis = "young generation" if use_young else "whole heap"
    allocated_kb = 0
    running_seconds = 0.0
    segment: int | None = None
    last_pause_end: datetime | None = None
    prev_after: int | None = None
    cycle_seconds = 0.0
    for event in events:
        if use_young:
            has_sizes = event.young_before_kb is not None and event.young_after_kb is not None
            before_kb = event.young_before_kb or 0
            after_kb = event.young_after_kb or 0
        else:
            has_sizes = event.has_heap_data
            before_kb = event.heap_before_kb
            after_kb = event.heap_after_kb

        if event.segment != segment:
            segment = event.segment
            last_pause_end = event.pause_end
            prev_after = after_kb if has_sizes else None
            cycle_seconds = 0.0
            continue

        assert last_pause_end is not None
        gap = (event.pause_start - last_pause_end).total_seconds()
        if gap > 0:
            cycle_seconds += gap
        last_pause_end = max(last_pause_end, event.pause_end)

        if has_sizes:
            if prev_after is not None and cycle_seconds > 0:
                allocated_kb += max(0, before_kb - prev_after)
                running_seconds += cycle_seconds
            prev_after = after_kb
            cycle_seconds = 0.0
        elif event.gc_kind in COLLECTING_KINDS:
            # A collecting pause missing sizes reclaimed/moved objects: break the interval.
            prev_after = None
            cycle_seconds = 0.0
    if running_seconds <= 0:
        return None, None, 0.0
    return allocated_kb / 1024 / running_seconds, basis, running_seconds


def _ordered_promotion_rate(events: list[GCEvent]) -> float | None:
    """Promotion rate (MiB/s of mutator time) over intervals ending in a measured Young GC.

    Mixed and Full GCs reclaim old-generation memory while promoting, so intervals ending in
    those pauses are excluded from both numerator and denominator rather than diluting the
    rate with unmeasured mutator time. Non-collecting pauses (Remark, Cleanup, Initial Mark)
    do not evacuate young, so mutator time around them accumulates into the next collecting
    pause.
    """
    promoted_kb = 0
    running_seconds = 0.0
    segment: int | None = None
    last_pause_end: datetime | None = None
    has_collecting_start = False
    cycle_running_seconds = 0.0
    for event in events:
        if event.segment != segment:
            segment = event.segment
            last_pause_end = event.pause_end
            has_collecting_start = event.gc_kind in ("Young", "Mixed", "Full")
            cycle_running_seconds = 0.0
            continue
        assert last_pause_end is not None
        gap = (event.pause_start - last_pause_end).total_seconds()
        if gap > 0:
            cycle_running_seconds += gap
        last_pause_end = max(last_pause_end, event.pause_end)
        if event.gc_kind not in ("Young", "Mixed", "Full"):
            continue
        if (
            has_collecting_start
            and cycle_running_seconds > 0
            and event.gc_kind == "Young"
            and event.old_before_kb is not None
            and event.old_after_kb is not None
            and OLD_AFTER_ABOVE_CAPACITY not in event.data_inconsistencies
        ):
            promoted_kb += (
                event.promoted_kb
                if event.promoted_kb is not None
                else max(0, event.old_after_kb - event.old_before_kb)
            )
            running_seconds += cycle_running_seconds
        has_collecting_start = True
        cycle_running_seconds = 0.0
    if running_seconds <= 0:
        return None
    return promoted_kb / 1024 / running_seconds


# ============================================================
# SUMMARY
# ============================================================


# ============================================================
# INDIVIDUAL PAUSES SHOWN IN THE REPORT
# ============================================================

TOP_PAUSES = 10
CLUSTER_TOP_PAUSES = 5
CLUSTER_WINDOW_SECONDS = 900.0
# The longest pauses must stand out from the typical pause before their timing is discussed
CLUSTERING_MIN_RATIO_TO_MEDIAN = 2.0


def longest_full_gc_streak(heap_full: list[GCEvent], thresholds: DiagnosticThresholds) -> int:
    """Most heap-pressure Full GCs back to back within the streak window, in any one run."""
    by_run: dict[int, list[GCEvent]] = {}
    for event in heap_full:
        by_run.setdefault(event.segment, []).append(event)
    return max(
        (
            max_back_to_back(
                [(event.pause_start - group[0].timestamp).total_seconds() for event in group],
                [(event.pause_end - group[0].timestamp).total_seconds() for event in group],
                thresholds.full_gc_streak_window_seconds,
            )
            for group in by_run.values()
        ),
        default=0,
    )


def describe_pause(event: GCEvent) -> str:
    """'Full (Allocation Failure)' / 'Young (G1 Evacuation Pause)'."""
    flags: list[str] = []
    if event.concurrent_mode_failure:
        flags.append("concurrent mode failure")
    if event.promotion_failed:
        flags.append("promotion failed")
    if event.to_space_exhausted or event.evacuation_failed:
        reason = event.evacuation_failure_reason or (
            "Allocation" if event.to_space_exhausted else None
        )
        flags.append(f"evacuation failure ({reason})" if reason else "evacuation failure")
    cause = event.cause or "cause not logged"
    suffix = f"; {', '.join(flags)}" if flags else ""
    return f"{event.gc_kind} ({cause}{suffix})"


def pause_moment(event: GCEvent) -> PauseMoment:
    """When ``event`` was logged."""
    return PauseMoment(
        timestamp=event.timestamp, wall_clock=event.wall_clock, uptime_seconds=event.uptime_seconds
    )


def find_top_pauses(
    events: list[GCEvent],
    *,
    old_pct_capacity_kb: int | None,
    max_heap_by_segment: dict[int, int | None],
    g1: bool,
    top_n: int = TOP_PAUSES,
    exceeded_segments: set[int] | None = None,
) -> list[TopPause]:
    """The ``top_n`` longest pauses (``events`` in time order; ties keep that order).

    Old-generation percentage: against each run's max heap for G1 across several runs,
    against ``old_pct_capacity_kb`` when the summary fixes one, else the event's own
    old-generation capacity.
    """
    exceeded = exceeded_segments or set()
    top: list[TopPause] = []
    for event in heapq.nlargest(top_n, events, key=lambda e: e.pause_time_seconds):
        old_pct: float | None
        if g1 and event.segment in exceeded:
            old_pct = None
        elif g1 and len(max_heap_by_segment) > 1:
            capacity = max_heap_by_segment.get(event.segment)
            old_pct = (
                event.old_after_kb / capacity * 100
                if capacity and event.old_after_kb is not None
                else None
            )
        elif old_pct_capacity_kb and event.old_after_kb is not None:
            old_pct = event.old_after_kb / old_pct_capacity_kb * 100
        else:
            old_pct = event.old_used_percentage
        top.append(
            TopPause(
                at=pause_moment(event),
                stamp_at_pause_end=event.stamp_at_pause_end,
                pause_seconds=event.pause_time_seconds,
                description=describe_pause(event),
                has_heap_data=event.has_heap_data,
                heap_before_kb=event.heap_before_kb,
                heap_after_kb=event.heap_after_kb,
                heap_total_kb=event.heap_total_kb,
                old_after_kb=event.old_after_kb,
                old_pct=old_pct,
                cpu_user_seconds=event.cpu_user_seconds,
                cpu_sys_seconds=event.cpu_sys_seconds,
                cpu_real_seconds=event.cpu_real_seconds,
                segment=event.segment,
                source_file=event.source_file,
                line_number=event.line_number,
            )
        )
    return top


def find_pause_clustering(
    events: list[GCEvent],
    top_n: int = CLUSTER_TOP_PAUSES,
    window_s: float = CLUSTER_WINDOW_SECONDS,
) -> PauseClustering | None:
    """Whether the longest pauses happen together (``events`` in time order).

    Only judged when the log is much longer than the window and the longest pauses stand out
    from the typical one; None otherwise.
    """
    if len(events) < 2:
        return None
    if len({event.segment for event in events}) > 1 and not all(e.wall_clock for e in events):
        return None
    total_span = (events[-1].timestamp - events[0].timestamp).total_seconds()
    if total_span < window_s * 2:
        return None
    top = sorted(
        heapq.nlargest(top_n, events, key=lambda e: e.pause_time_seconds), key=lambda e: e.timestamp
    )
    if len(top) < 3:
        return None
    typical = sorted(e.pause_time_seconds for e in events)[len(events) // 2]
    if min(e.pause_time_seconds for e in top) < CLUSTERING_MIN_RATIO_TO_MEDIAN * typical:
        return None  # the "longest" pauses are ordinary ones: where they fall means nothing
    base = top[0].timestamp
    best = max_events_in_window([(e.timestamp - base).total_seconds() for e in top], window_s)
    result = PauseClustering(longest_count=len(top), window_seconds=window_s, clustered_count=best)
    if best < 3:
        return result
    for start in range(len(top)):
        origin = top[start].timestamp
        inside = [e for e in top[start:] if (e.timestamp - origin).total_seconds() <= window_s]
        if len(inside) == best:
            result.span_seconds = (inside[-1].timestamp - inside[0].timestamp).total_seconds()
            result.first, result.last = pause_moment(inside[0]), pause_moment(inside[-1])
            return result
    return None  # pragma: no cover - the best window starts at one of the pauses


def find_run_heap_peaks(
    events: list[GCEvent], max_heap_by_segment: dict[int, int | None]
) -> list[RunHeapPeak]:
    """Peak heap after a collecting pause in each run, as a fraction of that run's max heap."""
    peak_by_run: dict[int, int] = {}
    exceeds: set[int] = set()
    for event in events:
        if not event.has_heap_data:
            continue
        capacity = max_heap_by_segment.get(event.segment)
        if capacity and max(event.heap_before_kb, event.heap_after_kb) > capacity:
            exceeds.add(event.segment)
        if event.gc_kind in COLLECTING_KINDS:
            peak_by_run[event.segment] = max(peak_by_run.get(event.segment, 0), event.heap_after_kb)
    peaks: list[RunHeapPeak] = []
    for run, peak in sorted(peak_by_run.items()):
        capacity = max_heap_by_segment.get(run)
        peaks.append(
            RunHeapPeak(
                run=run,
                peak_after_gc_kb=peak,
                max_heap_kb=capacity,
                fraction_of_max=peak / capacity if capacity and run not in exceeds else None,
            )
        )
    return peaks


def attach_pause_details(summary: GCSummary, events: list[GCEvent]) -> None:
    """Fill the summary's per-pause figures from the analysed pauses."""
    ordered = sorted(events, key=lambda e: e.timestamp)
    exceeded_segments = {
        event.segment
        for event in ordered
        if event.has_heap_data
        and (
            cap := (
                summary.max_heap_by_segment.get(event.segment)
                if len(summary.max_heap_by_segment) > 1
                else (summary.heap.max_heap_kb if summary.heap.max_heap_known else None)
            )
        )
        and max(event.heap_before_kb, event.heap_after_kb) > cap
    }
    summary.top_pauses = find_top_pauses(
        ordered,
        old_pct_capacity_kb=summary.old_pct_capacity_kb,
        max_heap_by_segment=summary.max_heap_by_segment,
        g1=summary.is_g1,
        exceeded_segments=exceeded_segments,
    )
    summary.pause_clustering = find_pause_clustering(ordered)
    summary.run_heap_peaks = find_run_heap_peaks(ordered, summary.max_heap_by_segment)
    summary.events_with_inconsistent_data = sum(1 for e in events if e.data_inconsistencies)
    stamps = {e.stamp_at_pause_end for e in events}
    summary.pause_stamps = (
        None if not stamps else "mixed" if len(stamps) > 1 else "end" if True in stamps else "start"
    )
    summary.cpu_times_logged = any(e.cpu_real_seconds is not None for e in events)


def build_comprehensive_summary(
    events: list[GCEvent],
    thresholds: DiagnosticThresholds,
    *,
    gc_type: str = "",
    jvm_heap_config: JVMHeapConfig | None = None,
    latest_run_heap_config: JVMHeapConfig | None = None,
    max_heap_bytes: int | None = None,
    max_heap_from_log_bytes: int | None = None,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    side_records: list[SideRecord] | None = None,
    environment: JVMEnvironment | None = None,
    incomplete_input: bool = False,
    observed_bounds: dict[int, tuple[datetime, datetime]] | None = None,
    max_heap_by_segment: dict[int, int | None] | None = None,
) -> GCSummary:
    """Build the analysis summary for one window of events (sorted by time).

    ``window_start``/``window_end`` are the --start/--end bounds: pauses that straddle them
    only count for the part inside the window.
    """
    events = sorted(events, key=lambda e: e.timestamp)
    by_kind: dict[str, list[GCEvent]] = {kind: [] for kind in GC_KINDS}
    for event in events:
        by_kind[event.gc_kind].append(event)
    full_events = by_kind["Full"]
    heap_full = [e for e in full_events if is_heap_pressure_full_gc(e)]

    origin = events[0].timestamp if events else window_start or window_end
    lower = (window_start - origin).total_seconds() if window_start and origin else None
    upper = (window_end - origin).total_seconds() if window_end and origin else None
    event_starts: list[float] = []
    pauses_by_run: dict[int, list[tuple[float, float]]] = {}
    run_spans: dict[int, tuple[float, float]] = {}
    for event in events:
        assert origin is not None
        stamp = (event.timestamp - origin).total_seconds()
        pause = event.pause_time_seconds
        start, end = (stamp - pause, stamp) if event.stamp_at_pause_end else (stamp, stamp + pause)
        event_starts.append(start)
        clipped_start = start if lower is None else max(start, lower)
        clipped_end = end if upper is None else min(end, upper)
        if clipped_end >= clipped_start:
            pauses_by_run.setdefault(event.segment, []).append((clipped_start, clipped_end))
            low, high = run_spans.get(event.segment, (clipped_start, clipped_end))
            run_spans[event.segment] = (min(low, clipped_start), max(high, clipped_end))
    pause_run_spans = dict(run_spans)
    for segment, (first, last) in (observed_bounds or {}).items():
        if origin is None:
            continue
        first_offset = (first - origin).total_seconds()
        last_offset = (last - origin).total_seconds()
        covered_start = first_offset if lower is None else max(lower, first_offset)
        covered_end = last_offset if upper is None else min(upper, last_offset)
        if covered_end >= covered_start:
            if lower is None and upper is None and segment in run_spans:
                low, high = run_spans[segment]
                run_spans[segment] = (min(low, covered_start), max(high, covered_end))
            else:
                run_spans[segment] = (covered_start, covered_end)
    observed_extended = any(
        segment not in pause_run_spans
        or low < pause_run_spans[segment][0] - 1e-6
        or high > pause_run_spans[segment][1] + 1e-6
        for segment, (low, high) in run_spans.items()
    )
    wall_clock = all(e.wall_clock for e in events)
    jvm_run_count = max(1, len(run_spans))
    merged_run_spans = merge_intervals(sorted(run_spans.values()))
    requested_covered: bool | None = None
    window_basis = "observed log span" if observed_extended else "observed pause span"
    if lower is not None or upper is not None:
        requested_covered = (
            bool(observed_bounds)
            and len(run_spans) == 1
            and len(merged_run_spans) == 1
            and (lower is None or merged_run_spans[0][0] == lower)
            and (upper is None or merged_run_spans[0][1] == upper)
        )
        window_basis = "requested window" if requested_covered else "observed log span"
    if jvm_run_count > 1:
        window_basis = "combined observed JVM time" if not requested_covered else window_basis
    placeable = jvm_run_count == 1 or wall_clock
    pause_spans = (
        merge_intervals(sorted(span for spans in pauses_by_run.values() for span in spans))
        if placeable
        else []
    )
    time_in_gc = sum(
        end - start
        for spans in pauses_by_run.values()
        for start, end in merge_intervals(sorted(spans))
    )
    runtime_seconds = (
        sum(high - low for low, high in run_spans.values())
        if len(events) >= 2
        or (observed_bounds and (requested_covered is not None or observed_extended))
        else 0.0
    )
    runtime_hours = runtime_seconds / 3600
    rates_reliable = runtime_hours >= thresholds.min_rate_window_hours and runtime_hours > 0
    rate_hours = runtime_hours if rates_reliable else None

    # Full GC causes
    cause_rows: dict[str, list[GCEvent]] = {}
    for event in full_events:
        cause_rows.setdefault(event.cause or "(cause not logged)", []).append(event)
    full_gc_causes = sorted(
        (
            FullGCCause(
                cause=cause,
                category=classify_full_gc_cause(None if cause.startswith("(") else cause),
                count=len(rows),
                total_pause_seconds=sum(e.pause_time_seconds for e in rows),
                max_pause_seconds=max(e.pause_time_seconds for e in rows),
            )
            for cause, rows in cause_rows.items()
        ),
        key=lambda c: (-c.count, c.cause),
    )
    explicit_count = sum(c.count for c in full_gc_causes if c.category == "explicit")
    metadata_count = sum(c.count for c in full_gc_causes if c.category == "metadata")
    causes_by_kind: dict[str, dict[str, int]] = {}
    for kind, kind_events in by_kind.items():
        if kind_events:
            counts = Counter(e.cause or "(cause not logged)" for e in kind_events)
            causes_by_kind[kind] = dict(counts.most_common())

    # Heap-pressure Full GC timing
    intervals = [
        (later.timestamp - earlier.timestamp).total_seconds() / 60
        for earlier, later in pairwise(in_run_order(heap_full))
        if earlier.segment == later.segment
    ]
    # Half-versus-half comparisons mislead on a handful of collections: both need enough
    # Full GCs and a monotonic trend (Mann-Kendall) as well as the drop between the halves.
    enough_full_gcs = (
        jvm_run_count == 1
        and len(heap_full) >= thresholds.min_full_gcs_for_trend
        and len(intervals) >= 2
    )
    full_gc_accelerating = False
    if enough_full_gcs:
        first_half = mean(intervals[: len(intervals) // 2])
        second_half = mean(intervals[len(intervals) // 2 :])
        s_statistic, p_value = mann_kendall(intervals)
        full_gc_accelerating = (
            second_half < first_half * thresholds.full_gc_acceleration_threshold
            and s_statistic < 0
            and p_value < thresholds.trend_p_value
        )
    max_streak = longest_full_gc_streak(heap_full, thresholds)
    max_streak_after_warmup = longest_full_gc_streak(
        [event for event in heap_full if not _in_warmup(event, thresholds)], thresholds
    )

    # Pauses
    all_pauses = [e.pause_time_seconds for e in events]
    overall = pause_stats(all_pauses)
    pauses_by_kind = {
        kind: pause_stats([e.pause_time_seconds for e in kind_events])
        for kind, kind_events in by_kind.items()
        if kind_events
    }
    # P99 that the headline and the warning use: the worst kind with enough pauses for a
    # P99 to mean something; otherwise all pauses together.
    worst_p99_kind: str | None = None
    worst_p99_seconds, worst_p99_count = overall.p99, overall.count
    eligible = {
        kind: stats for kind, stats in pauses_by_kind.items() if stats.count >= MIN_PAUSES_FOR_P99
    }
    if eligible:
        slowest = max(eligible, key=lambda kind: eligible[kind].p99)
        # a rare kind (e.g. a few long Full GCs) can push the all-pauses P99 above every
        # kind that has enough pauses of its own: then the all-pauses figure is the worse one
        if eligible[slowest].p99 > overall.p99:
            worst_p99_kind = slowest
            worst_p99_seconds = eligible[slowest].p99
            worst_p99_count = eligible[slowest].count
    longest_event = max(events, key=lambda e: e.pause_time_seconds) if events else None
    time_to_first_full_gc_hours: float | None = None
    first_full_gc_from_jvm_start = False
    if heap_full:
        first_full = heap_full[0]
        if first_full.uptime_seconds is not None:
            started = first_full.uptime_seconds - (
                first_full.pause_time_seconds if first_full.stamp_at_pause_end else 0.0
            )
            time_to_first_full_gc_hours = max(0.0, started) / 3600
            first_full_gc_from_jvm_start = True
        else:
            same_run_first = next((e for e in events if e.segment == first_full.segment), events[0])
            elapsed = (first_full.pause_start - same_run_first.pause_start).total_seconds()
            time_to_first_full_gc_hours = max(0.0, elapsed) / 3600
    total_gc_time = time_in_gc
    gc_overhead_pct = min(100.0, total_gc_time / runtime_seconds * 100) if runtime_seconds else 0.0

    # Worst stretches: a whole-window average hides an incident at the end of a long log
    worst_pause_shares: list[PauseShareWindow] = []
    if origin is not None and placeable:
        merged_by_run = {
            segment: merge_intervals(sorted(spans)) for segment, spans in pauses_by_run.items()
        }
        for window_seconds in PAUSE_SHARE_WINDOWS_SECONDS:
            worst = max(
                (
                    (result[0], result[1], segment)
                    for segment, spans in merged_by_run.items()
                    if (
                        result := worst_pause_share(
                            spans, window_seconds, bounds=run_spans[segment]
                        )
                    )
                    is not None
                ),
                default=None,
            )
            if worst is None:
                continue
            paused, offset, worst_segment = worst
            first_uptime = events[0].uptime_seconds if not wall_clock else None
            worst_pause_shares.append(
                PauseShareWindow(
                    window_seconds=window_seconds,
                    paused_seconds=paused,
                    share_percentage=paused / window_seconds * 100,
                    window_start=origin + timedelta(seconds=offset),
                    wall_clock=wall_clock,
                    uptime_seconds=first_uptime + offset if first_uptime is not None else None,
                    segment=worst_segment,
                )
            )

    # Heap vs max
    max_heap_kb, max_heap_source = resolve_max_heap(
        jvm_heap_config, max_heap_bytes, max_heap_from_log_bytes
    )
    capacities = max_heap_by_segment or {}
    per_run = len(capacities) > 1
    heap = compute_heap_stats(events, max_heap_kb, max_heap_source)
    exceeded_runs: set[int] = set()
    if per_run:
        heap.max_heap_kb = None
        heap.max_heap_known = False
        heap.max_heap_source = "see JVM runs"
        heap.peak_before_gc_pct = 0.0
        heap.peak_after_gc_pct = 0.0
        heap.avg_after_gc_pct = 0.0
        heap.headroom_pct = 100.0
        for event in events:
            if not event.has_heap_data:
                continue
            capacity = capacities.get(event.segment)
            if capacity is not None and max(event.heap_before_kb, event.heap_after_kb) > capacity:
                exceeded_runs.add(event.segment)
        heap.exceeds_max_heap = bool(exceeded_runs)
    elif heap.exceeds_max_heap:
        exceeded_runs = {event.segment for event in events}
    timeline_capacities = {
        run: (None if run in exceeded_runs else cap) for run, cap in capacities.items()
    }
    timeline: list[TimelineBucket] = []
    timeline_bucket_seconds = 0.0
    if origin is not None and runtime_seconds > 0 and pause_spans:
        timeline, timeline_bucket_seconds = build_timeline(
            events,
            event_starts,
            pause_spans,
            origin,
            None if heap.exceeds_max_heap else heap.max_heap_kb,
            heap_by_segment=timeline_capacities if per_run else None,
            bounds=(merged_run_spans[0][0], merged_run_spans[-1][1]),
            observed_spans=merged_run_spans,
        )

    # Old gen (sawtooth) and floors. One denominator for every old-gen percentage:
    # the sized old generation for generational collectors; for G1, which has no fixed old
    # generation, the max heap (or the committed heap when the max is unknown).
    is_g1 = "G1" in gc_type
    old_capacity_kb = (
        heap.max_heap_kb if is_g1 and heap.max_heap_known and not heap.exceeds_max_heap else None
    )
    if old_capacity_kb:
        old_pct_basis = "max heap"
    else:
        old_pct_basis = (
            ("run max heap" if per_run else "committed heap")
            if is_g1
            else "old generation capacity"
        )

    def old_pct(event: GCEvent) -> float | None:
        if OLD_AFTER_ABOVE_CAPACITY in event.data_inconsistencies:
            return None
        if is_g1 and event.segment in exceeded_runs:
            return None
        if is_g1 and per_run:
            capacity = capacities.get(event.segment)
            return (
                event.old_after_kb / capacity * 100
                if capacity and event.old_after_kb is not None
                else None
            )
        if old_capacity_kb and event.old_after_kb is not None:
            return event.old_after_kb / old_capacity_kb * 100
        return event.old_used_percentage

    old = [pct for pct in (old_pct(e) for e in events) if pct is not None]
    event_segments = {event.segment for event in events}
    latest_run = max(event_segments) if event_segments else max(capacities, default=1)
    latest_events = [event for event in events if event.segment == latest_run]
    floor_heap = (
        compute_heap_stats(latest_events, capacities.get(latest_run), "latest JVM run max heap")
        if per_run
        else heap
    )
    trend_config = latest_run_heap_config or jvm_heap_config
    floor_trend = compute_floor_trend(
        latest_events,
        is_g1=is_g1,
        heap=floor_heap,
        thresholds=thresholds,
        side_records=side_records,
        initial_heap_kb=(
            trend_config.initial_heap_size_bytes // 1024
            if trend_config and trend_config.initial_heap_size_bytes
            else None
        ),
        is_parallel=gc_type == "Parallel GC",
        jvm_heap_config=trend_config,
    )
    floor_trend.latest_run_only = jvm_run_count > 1

    old_full_pool = [e for e in latest_events if e.gc_kind == "Full"] if per_run else full_events
    old_full = [
        event
        for event in old_full_pool
        if not is_g1 and event.old_used_percentage is not None and event.old_after_kb is not None
    ]
    after_warmup = [event for event in old_full if not _in_warmup(event, thresholds)]
    peak_old_full = max(
        after_warmup or old_full, key=lambda event: event.old_used_percentage or 0.0, default=None
    )
    peak_post_full_old = (
        FloorPoint(
            timestamp=peak_old_full.timestamp,
            uptime_seconds=peak_old_full.uptime_seconds,
            wall_clock=peak_old_full.wall_clock,
            value_kb=peak_old_full.old_after_kb or 0,
            pct_of_capacity=peak_old_full.old_used_percentage,
            source=f"Full GC ({peak_old_full.cause or 'cause not logged'})",
        )
        if peak_old_full
        else None
    )
    # Full GC effectiveness on the whole heap. Old-gen deltas mislead: a Full GC moves the
    # surviving young objects into the old generation, so old gen can grow while the
    # collection frees memory.
    reducing = growing = 0
    reclaimed: list[float] = []
    reclaimed_pcts: list[float] = []
    heap_reclaimed_pcts: list[float] = []
    post_full_pcts: list[float] = []
    ineffective_full_gcs = 0
    for event in full_events:
        post_pct = old_pct(event)
        if post_pct is not None:
            post_full_pcts.append(post_pct)
        if not event.has_heap_data:
            continue
        freed = event.heap_before_kb - event.heap_after_kb
        reducing += freed > 0
        growing += freed < 0
        freed_kb = float(max(0, freed))
        freed_pct = freed_kb / event.heap_before_kb * 100 if event.heap_before_kb else 0.0
        reclaimed.append(freed_kb)
        reclaimed_pcts.append(freed_pct)
        if is_heap_pressure_full_gc(event):
            heap_reclaimed_pcts.append(freed_pct)
            # Freeing little is only a problem when what is left nearly fills the space
            capacity_kb = (
                capacities.get(event.segment)
                if per_run
                else (heap.max_heap_kb if heap.max_heap_known else None)
            )
            heap_pct = (
                event.heap_after_kb / capacity_kb * 100
                if capacity_kb and event.segment not in exceeded_runs
                else None
            )
            old_pct_after = event.old_used_percentage if not is_g1 else None
            still_used_pct = max(
                (p for p in (heap_pct, old_pct_after) if p is not None), default=None
            )
            if (
                freed_pct < thresholds.ineffective_full_gc_reclaim_percentage
                and still_used_pct is not None
                and still_used_pct > thresholds.heap_warning_percentage
            ):
                ineffective_full_gcs += 1
    # Compared as the share of the heap freed: the amount in KB depends on how much garbage
    # happened to be there when the collection ran.
    reclamation_declining = False
    if jvm_run_count == 1 and len(heap_reclaimed_pcts) >= max(2, thresholds.min_full_gcs_for_trend):
        half = len(heap_reclaimed_pcts) // 2
        first_half_r = mean(heap_reclaimed_pcts[:half])
        second_half_r = mean(heap_reclaimed_pcts[half:])
        s_statistic, p_value = mann_kendall(heap_reclaimed_pcts)
        reclamation_declining = (
            second_half_r < first_half_r * thresholds.reclamation_decline_threshold
            and s_statistic < 0
            and p_value < thresholds.trend_p_value
        )

    # Promotion and allocation. Every young GC with old-gen sizes counts, including
    # the ones that promoted nothing.
    # For G1 with region counts the growth of "Old regions" alone is used (promoted_kb).
    promotions = [
        e.promoted_kb if e.promoted_kb is not None else max(0, e.old_after_kb - e.old_before_kb)
        for e in by_kind["Young"]
        if e.old_before_kb is not None
        and e.old_after_kb is not None
        and OLD_AFTER_ABOVE_CAPACITY not in e.data_inconsistencies
    ]
    total_promoted_kb = sum(promotions)
    run_ordered_events = events if jvm_run_count == 1 else in_run_order(events)
    promotion_rate_mb_sec = _ordered_promotion_rate(run_ordered_events) if promotions else None
    alloc_rate, alloc_basis, running_seconds = _ordered_allocation_rate(
        run_ordered_events, whole_heap=is_g1
    )
    if is_g1 and alloc_basis == "whole heap":
        alloc_basis = "whole heap; estimates net growth including humongous allocations"
    promotion_to_allocation_pct: float | None = None
    if (
        promotion_rate_mb_sec is not None
        and alloc_rate is not None
        and alloc_rate > 0
        and promotion_rate_mb_sec <= alloc_rate
    ):
        promotion_to_allocation_pct = promotion_rate_mb_sec / alloc_rate * 100

    # Early / middle / late
    period_stats: dict[str, PeriodStatistics] = {}
    if len(events) >= 3 and runtime_seconds > 0 and jvm_run_count == 1:
        third = (events[-1].timestamp - events[0].timestamp) / 3
        early_end = events[0].timestamp + third
        middle_end = early_end + third
        buckets = {
            "early": [e for e in events if e.timestamp < early_end],
            "middle": [e for e in events if early_end <= e.timestamp < middle_end],
            "late": [e for e in events if e.timestamp >= middle_end],
        }
        for name, bucket in buckets.items():
            bucket_old = [pct for pct in (old_pct(e) for e in bucket) if pct is not None]
            bucket_rate, bucket_basis, _ = _ordered_allocation_rate(bucket, whole_heap=is_g1)
            reclaimed_kb = [
                e.heap_before_kb - e.heap_after_kb
                for e in bucket
                if e.has_heap_data and e.gc_kind in ("Young", "Mixed", "Full")
            ]
            period_stats[name] = PeriodStatistics(
                allocation_mb_sec=bucket_rate,
                allocation_basis=bucket_basis,
                mean_reclaimed_mb=mean(reclaimed_kb) / 1024 if reclaimed_kb else None,
                average_old_gen_percentage=mean(bucket_old) if bucket_old else None,
                full_gc_count=sum(1 for e in bucket if e.gc_kind == "Full"),
            )

    violations: dict[int, list[float]] = {}
    for event in events:
        if event.pause_time_seconds >= thresholds.longest_pause_warning_seconds:
            violations.setdefault(event.segment, []).append(
                (event.pause_start - events[0].timestamp).total_seconds()
            )
    limits: list[str] = []
    if runtime_seconds < thresholds.min_overhead_seconds:
        limits.append(f"less than {thresholds.min_overhead_seconds:g} s observed")
    elif any(end - start < thresholds.min_overhead_seconds for start, end in run_spans.values()):
        limits.append("short JVM runs")
    if requested_covered is False:
        limits.append("partial window")
    overhead_assessed = not limits
    if events and all(_in_warmup(event, thresholds) for event in events):
        limits.append("startup only")
    if jvm_run_count > 1:
        limits.append("multiple JVM runs")
    if incomplete_input:
        limits.append("incomplete input")
    if any(event.data_inconsistencies for event in events):
        limits.append("inconsistent measurements")
    shares: dict[int, float | None] = {}
    if jvm_run_count > 1:
        for run, (start, end) in run_spans.items():
            seconds = end - start
            paused = sum(b - a for a, b in merge_intervals(sorted(pauses_by_run.get(run, []))))
            shares[run] = (
                100 * paused / seconds
                if seconds >= thresholds.min_overhead_seconds and seconds > 0
                else None
            )
    uncaused_full_gcs = sum(
        1 for e in full_events if e.cause is None and not is_heap_pressure_full_gc(e)
    )
    all_full_uncaused = bool(full_events) and uncaused_full_gcs == len(full_events)
    summary = GCSummary(
        run_pause_shares=shares,
        promotion_basis=(
            "G1 region counts"
            if any(e.promoted_kb is not None for e in by_kind["Young"])
            else "old occupancy change"
        )
        if promotions
        else None,
        pause_bands=_pause_bands(all_pauses),
        pause_limit_count=sum(map(len, violations.values())),
        pause_limit_peak_per_minute=max(
            (max_events_in_window(sorted(starts), 60.0) for starts in violations.values()),
            default=0,
        ),
        overhead_assessed=overhead_assessed,
        observation_limits=limits,
        observation_confidence="low"
        if incomplete_input or not overhead_assessed or len(events) < 2
        else "medium"
        if limits
        else "high",
        runtime_seconds=runtime_seconds,
        runtime_hours=runtime_hours,
        first_timestamp=events[0].timestamp if events else None,
        last_timestamp=events[-1].timestamp if events else None,
        wall_clock=wall_clock,
        window_basis=window_basis,
        evidence_start=origin + timedelta(seconds=merged_run_spans[0][0])
        if origin and merged_run_spans
        else None,
        evidence_end=origin + timedelta(seconds=merged_run_spans[-1][1])
        if origin and merged_run_spans
        else None,
        requested_window_covered=requested_covered,
        max_heap_by_segment=capacities,
        rates_reliable=rates_reliable,
        total_event_count=len(events),
        counts_by_kind={k: len(v) for k, v in by_kind.items() if v},
        young_gc_count=len(by_kind["Young"]),
        mixed_gc_count=len(by_kind["Mixed"]),
        full_gc_count=len(full_events),
        initial_mark_count=len(by_kind["Initial Mark"]),
        remark_gc_count=len(by_kind["Remark"]),
        cleanup_gc_count=len(by_kind["Cleanup"]),
        heap_full_gc_count=len(heap_full),
        explicit_full_gc_count=explicit_count,
        metadata_full_gc_count=metadata_count,
        full_gc_causes=full_gc_causes,
        causes_by_kind=causes_by_kind,
        young_gc_per_hour=len(by_kind["Young"]) / rate_hours if rate_hours else None,
        full_gc_per_hour=(
            len(heap_full) / rate_hours if rate_hours and not all_full_uncaused else None
        ),
        avg_full_gc_interval_min=mean(intervals) if intervals else None,
        min_full_gc_interval_min=min(intervals) if intervals else None,
        time_to_first_full_gc_hours=time_to_first_full_gc_hours,
        time_to_first_full_gc_from_jvm_start=first_full_gc_from_jvm_start,
        promotion_failure_count=sum(1 for e in events if e.promotion_failed),
        worst_p99_kind=worst_p99_kind,
        worst_p99_seconds=worst_p99_seconds,
        worst_p99_count=worst_p99_count,
        longest_pause_kind=longest_event.gc_kind if longest_event else "",
        longest_pause_cause=(longest_event.cause or "cause not logged") if longest_event else "",
        longest_pause_when=(
            format_time(
                longest_event.timestamp, longest_event.wall_clock, longest_event.uptime_seconds
            )
            if longest_event
            else ""
        ),
        evacuation_failures_after_warmup=sum(
            1 for e in events if e.evacuation_failed and not _in_warmup(e, thresholds)
        ),
        full_gc_accelerating=full_gc_accelerating,
        max_full_gc_streak=max_streak,
        max_full_gc_streak_after_warmup=max_streak_after_warmup,
        total_gc_time_sec=total_gc_time,
        gc_overhead_pct=gc_overhead_pct,
        throughput_pct=max(0.0, 100 - gc_overhead_pct),
        overhead_measured=runtime_seconds > 0,
        worst_pause_shares=worst_pause_shares,
        timeline=timeline,
        timeline_bucket_seconds=timeline_bucket_seconds,
        overall_pauses=overall,
        pauses_by_kind=pauses_by_kind,
        pauses_over_1s=sum(1 for p in all_pauses if p > 1.0),
        pauses_over_5s=sum(1 for p in all_pauses if p > 5.0),
        pauses_over_30s=sum(1 for p in all_pauses if p > 30.0),
        pauses_over_60s=sum(1 for p in all_pauses if p > 60.0),
        heap=heap,
        peak_old_pct=max(old) if old else None,
        avg_old_pct=mean(old) if old else None,
        old_pct_basis=old_pct_basis,
        old_pct_capacity_kb=old_capacity_kb,
        peak_post_full_old=peak_post_full_old,
        floor_trend=floor_trend,
        full_gc_reducing=reducing,
        full_gc_growing=growing,
        avg_post_full_gc_pct=mean(post_full_pcts) if post_full_pcts else None,
        avg_reclaimed_kb=mean(reclaimed) if reclaimed else 0.0,
        reclamation_declining=reclamation_declining,
        avg_full_gc_reclaimed_pct=mean(reclaimed_pcts) if reclaimed_pcts else None,
        heap_full_gc_reclaimed_pcts=heap_reclaimed_pcts,
        ineffective_full_gc_count=ineffective_full_gcs,
        avg_promotion_kb=mean(promotions) if promotions else 0.0,
        total_promoted_kb=total_promoted_kb,
        promotion_rate_mb_sec=promotion_rate_mb_sec,
        allocation_rate_mb_sec=alloc_rate,
        allocation_basis=alloc_basis,
        promotion_to_allocation_pct=promotion_to_allocation_pct,
        period_stats=period_stats,
        jvm_heap_config=jvm_heap_config,
        thresholds=thresholds,
    )
    summary.pause_changes = find_pause_changes(
        latest_events, warmup_seconds=thresholds.warmup_seconds
    )
    summary.live_set_bound = compute_live_set_bound(latest_events, floor_heap, thresholds)
    if (
        incomplete_input or requested_covered is False
    ) and floor_trend.hours_to_capacity_soonest is not None:
        floor_trend.forecast_limit = "incomplete input or partial window"
        floor_trend.hours_to_capacity_soonest = None
        floor_trend.hours_to_capacity_latest = None
        floor_trend.capacity_reached_first = None
    summary.leak = assess_leak(summary, thresholds)
    summary.metaspace_analysis = analyze_metaspace(
        events,
        metadata_count,
        max_metaspace_bytes=jvm_heap_config.max_metaspace_size_bytes if jvm_heap_config else None,
        warmup_seconds=thresholds.warmup_seconds,
    )
    if is_g1:
        summary.g1_metrics = calculate_g1_metrics(
            events,
            rate_hours,
            heap=heap,
            running_seconds=running_seconds,
            allocation_rate_mb_sec=alloc_rate,
            mmu_violations=sum(1 for r in side_records or [] if r.kind == "mmu"),
            thresholds=thresholds,
            max_heap_by_segment=capacities,
        )
    if "CMS" in gc_type or summary.initial_mark_count:
        summary.cms_metrics = calculate_cms_metrics(events, rate_hours)
    summary.cpu_stats = compute_cpu_stats(events)
    summary.survivor_overflow, summary.survivor_occupancy_logged = find_survivor_overflow(
        events, thresholds
    )
    summary.unified_log = any(e.stamp_at_pause_end for e in events)
    summary.jvm_run_count = jvm_run_count
    summary.has_uptime = any(e.uptime_seconds is not None for e in events)
    summary.is_g1 = is_g1
    # A cycle counts when any of it ran inside the observed span (the last one often ends just
    # after the last pause); only the part inside counts towards the share of the window.
    run_wall_clock: dict[int, bool] = {}
    run_first_uptime: dict[int, float] = {}
    for event in events:
        run_wall_clock[event.segment] = run_wall_clock.get(event.segment, True) and event.wall_clock
        if event.segment not in run_first_uptime and event.uptime_seconds is not None:
            run_first_uptime[event.segment] = event.uptime_seconds
    concurrent_records: list[SideRecord] = []
    concurrent_seconds_in_span = 0.0
    for record in side_records or []:
        if record.kind != "concurrent":
            continue
        run_id = record.segment or latest_run
        span = run_spans.get(run_id)
        use_wall = run_wall_clock.get(run_id, wall_clock)
        ended: float | None = None
        if use_wall and record.timestamp is not None and origin is not None:
            ended = (record.timestamp - origin).total_seconds()
        elif (
            not use_wall
            and record.uptime_seconds is not None
            and origin is not None
            and (base_uptime := run_first_uptime.get(run_id)) is not None
        ):
            run_origin_offset = span[0] if span is not None else 0.0
            ended = run_origin_offset + (record.uptime_seconds - base_uptime)
        if origin is not None and span is not None and ended is not None:
            started = ended - record.seconds
            if ended < span[0] or started > span[1]:
                continue
            concurrent_seconds_in_span += min(ended, span[1]) - max(started, span[0])
        elif ended is None and lower is None and upper is None:
            concurrent_seconds_in_span += record.seconds
        else:
            continue
        concurrent_records.append(record)
    summary.concurrent_stats = compute_concurrent_stats(
        concurrent_records, runtime_seconds, concurrent_seconds_in_span
    )
    summary.safepoint_stats = compute_safepoint_stats(
        side_records or [],
        events,
        thresholds,
        empty_window_covered=not events and bool(observed_bounds),
    )
    summary.environment = environment
    summary.health_warnings, summary.data_notes = build_health_warnings(summary, thresholds)
    summary.warnings = [warning.line for warning in summary.health_warnings]
    attach_pause_details(summary, events)
    return summary


def not_assessed_notes(summary: GCSummary) -> list[str]:
    """What this log could not show, and the logging option that would show it."""
    if not summary.total_event_count:
        return []
    notes: list[str] = []
    if summary.cpu_stats is None:
        option = (
            "the gc+cpu tag, which -Xlog:gc* includes"
            if summary.unified_log
            else "-XX:+PrintGCDetails, which adds [Times: user= sys= real=]"
        )
        notes.append(
            "Not assessed: kernel time and waiting during pauses (no CPU times in the log; "
            f"needs {option})"
        )
    if summary.safepoint_stats is None:
        option = "-Xlog:safepoint" if summary.unified_log else "-XX:+PrintGCApplicationStoppedTime"
        notes.append(
            "Not assessed: time to stop the application threads and stops that are not GC "
            f"pauses (no safepoint lines in the log; needs {option})"
        )
    if not summary.has_uptime:
        notes.append(
            "Not assessed: JVM start-up (the log has no uptime), so floors and metaspace growth "
            "may include start-up; needs -XX:+PrintGCTimeStamps or the uptime decorator"
        )
    if not summary.is_g1 and not summary.unified_log and not summary.survivor_occupancy_logged:
        notes.append(
            "Not assessed: survivor overflow / premature promotion (no survivor occupancy in "
            "the log; needs -XX:+PrintHeapAtGC)"
        )
    if (summary.is_g1 or summary.cms_metrics is not None) and summary.concurrent_stats is None:
        notes.append(
            "Not assessed: concurrent collector work (no concurrent cycle or phase durations "
            "in the log)"
        )
    return notes


def build_health_warnings(
    summary: GCSummary, thresholds: DiagnosticThresholds
) -> tuple[list[HealthWarning], list[str]]:
    """Health warnings, each with the code of its condition, and data-quality notes."""
    warnings: list[HealthWarning] = []
    notes: list[str] = []

    def warn(code: str, line: str) -> None:
        level, _, text = line.partition(": ")
        assert level in ("CRITICAL", "WARNING"), line
        warnings.append(
            HealthWarning(
                code=code, level="CRITICAL" if level == "CRITICAL" else "WARNING", text=text
            )
        )

    heap = summary.heap
    t = thresholds

    # ---- data notes
    if not summary.rates_reliable:
        notes.append(
            f"Log window is {format_duration(summary.runtime_seconds)}: per-hour rates and "
            f"rate-based warnings need at least {t.min_rate_window_hours * 60:.0f} min of log, "
            "so counts are shown instead"
        )
    if summary.total_event_count and not summary.overhead_measured:
        notes.append(
            "The window holds a single pause: there is no elapsed time to compute GC overhead "
            "or rates from"
        )
    if not summary.wall_clock:
        notes.append("Log has no wall-clock time: times are JVM uptime (pass --jvm-start)")
    if heap.exceeds_max_heap and summary.jvm_run_count > 1:
        notes.append("Observed heap occupancy exceeds the recorded or supplied limit for a JVM run")
    elif heap.exceeds_max_heap:
        peak = max(heap.peak_before_gc_kb, heap.peak_after_gc_kb)
        notes.append(
            f"Logged heap occupancy ({format_size_kb(peak)}) exceeds the max heap "
            f"({format_size_kb(heap.max_heap_kb or 0)} from "
            f"{heap.max_heap_source}). Check that the limit belongs to this JVM run"
        )
    if not heap.max_heap_known and heap.events_with_heap_data and summary.jvm_run_count == 1:
        notes.append(
            "Max heap (-Xmx) not found in the log: heap percentages are of the committed heap "
            "and can overstate pressure (pass --max-heap)"
        )
    without_heap = summary.total_event_count - heap.events_with_heap_data
    if without_heap:
        notes.append(
            f"{without_heap} pause(s) logged without heap sizes are counted in pause "
            "statistics but excluded from heap statistics"
        )
    if summary.peak_old_pct is None:
        notes.append("Old-generation sizes are not in this log; old-gen statistics are limited")
    if not summary.floor_trend.assessed:
        notes.append(f"Post-GC occupancy trend not assessed: {summary.floor_trend.reason}")
    if summary.explicit_full_gc_count:
        notes.append(
            f"{summary.explicit_full_gc_count} explicit Full GC(s) (System.gc() and similar) "
            "are excluded from heap-pressure rates and streaks. Their post-GC occupancy "
            "can inform retention"
        )
    uncaused_full = sum(c.count for c in summary.full_gc_causes if c.cause == "(cause not logged)")
    known_heap_causes = sum(c.count for c in summary.full_gc_causes if c.category == "heap")
    uncounted_uncaused = max(
        0, uncaused_full - max(0, summary.heap_full_gc_count - known_heap_causes)
    )
    if uncounted_uncaused:
        notes.append(
            f"{uncounted_uncaused} Full GC(s) logged without a cause (e.g. -XX:+PrintGC without "
            "-XX:+PrintGCCause) are excluded from heap-pressure Full GC rates and streaks"
        )
    if summary.jvm_run_count > 1:
        notes.append(
            f"{summary.jvm_run_count} JVM runs contribute pause counts and time. Time between "
            "observed runs is excluded from rates. The occupancy trend uses the latest run"
            + (
                ""
                if summary.wall_clock
                else "; without wall-clock time the runs overlap, so the timeline and worst "
                "stretches are not shown"
            )
        )
    if (
        summary.jvm_run_count == 1
        and heap.min_committed_kb
        and heap.max_committed_kb >= 1.1 * heap.min_committed_kb
    ):
        notes.append(
            f"The committed heap ranged from {format_size_kb(heap.min_committed_kb)} to "
            f"{format_size_kb(heap.max_committed_kb)} in this window"
        )
    notes.extend(not_assessed_notes(summary))

    # ---- health warnings
    # Comparable post-collection occupancy (Full GC, or completed Mixed / CMS sweep floors)
    # against that run's capacity is the live-set pressure signal.
    trend = summary.floor_trend
    basis = "max heap" if heap.max_heap_known else "committed heap"
    floors_for_pressure = comparable_floors(trend)
    pressures = [
        (
            floor,
            "Old generation" if floor.measurement.startswith("old-generation") else "Heap",
            "its capacity" if floor.measurement.startswith("old-generation") else "max heap",
        )
        for floor in floors_for_pressure
    ]
    if summary.peak_post_full_old is not None:
        pressures.append((summary.peak_post_full_old, "Old generation", "its capacity"))
    if pressures:
        fullest, subject, of = max(pressures, key=lambda sample: sample[0].pct_of_capacity or 0.0)
        peak = fullest.pct_of_capacity or 0.0
        where = (
            f"{subject} was {peak:.1f}% of {of} right after {fullest.source} at "
            f"{format_time(fullest.timestamp, fullest.wall_clock, fullest.uptime_seconds)}"
        )
        post_label = (
            "high post-Full-GC occupancy"
            if fullest.measurement == "post-Full-GC heap occupancy"
            or fullest is summary.peak_post_full_old
            else "high post-GC occupancy"
        )
        if peak > t.heap_critical_percentage:
            warn(
                "heap_occupancy",
                f"CRITICAL: {where} (threshold {t.heap_critical_percentage:.0f}%) - {post_label}",
            )
        elif peak > t.heap_warning_percentage:
            warn(
                "heap_occupancy",
                f"WARNING: {where} (threshold {t.heap_warning_percentage:.0f}%) - "
                "high memory pressure",
            )
    elif (
        not trend.trend_floors
        and heap.events_with_heap_data
        and not heap.exceeds_max_heap
        and len(summary.max_heap_by_segment) <= 1
        and heap.peak_after_gc_pct > t.heap_warning_percentage
    ):
        notes.append(
            f"Heap after GC peaked at {heap.peak_after_gc_pct:.1f}% of {basis}, but nothing in "
            "this window established comparable post-collection occupancy. The live set is unknown"
        )
    five_minutes = next((w for w in summary.worst_pause_shares if w.window_seconds == 300.0), None)
    if five_minutes is not None:
        began = format_time(
            five_minutes.window_start, five_minutes.wall_clock, five_minutes.uptime_seconds
        )
        share = (
            f"the application was paused for {five_minutes.share_percentage:.1f}% of the worst "
            f"5 minutes ({five_minutes.paused_seconds:.0f} s of 300 s, starting {began})"
        )
        if five_minutes.share_percentage > t.pause_share_critical_percentage:
            warn(
                "pause_share",
                f"CRITICAL: {share} (threshold {t.pause_share_critical_percentage:.0f}%)",
            )
        elif five_minutes.share_percentage > t.pause_share_warning_percentage:
            warn(
                "pause_share",
                f"WARNING: {share} (threshold {t.pause_share_warning_percentage:.0f}%)",
            )
    if summary.leak.verdict == "growing":
        active = trend.active_trend_floors
        latest = active[-1].pct_of_capacity if active else None
        peak_old_pct = (
            summary.peak_post_full_old.pct_of_capacity
            if summary.peak_post_full_old is not None
            else None
        )
        soonest = trend.hours_to_capacity_soonest
        urgent = (
            (latest is not None and latest > t.heap_warning_percentage)
            or (peak_old_pct is not None and peak_old_pct > t.heap_warning_percentage)
            or (soonest is not None and soonest < 24)
        )
        warn(
            "live_set_growing",
            f"{'CRITICAL' if urgent else 'WARNING'}: {summary.leak.evidence[0]}",
        )
    if trend.step_change is not None:
        warn("live_set_step", f"WARNING: {describe_floor_step(trend)}")
    if summary.ineffective_full_gc_count:
        level = "CRITICAL" if summary.ineffective_full_gc_count >= 2 else "WARNING"
        warn(
            "ineffective_full_gc",
            f"{level}: {summary.ineffective_full_gc_count} of {summary.heap_full_gc_count} "
            "heap-pressure Full GCs freed less than "
            f"{t.ineffective_full_gc_reclaim_percentage:.0f}% of pre-GC heap occupancy and left "
            "heap or old-generation occupancy above "
            f"{t.heap_warning_percentage:.0f}% of its capacity",
        )
    if summary.full_gc_per_hour is not None:
        if summary.full_gc_per_hour > t.full_gc_critical_per_hour:
            warn(
                "full_gc_rate",
                f"CRITICAL: {summary.full_gc_per_hour:.1f} heap-pressure Full GCs per hour "
                f"(threshold {t.full_gc_critical_per_hour:.0f})",
            )
        elif summary.full_gc_per_hour > t.full_gc_warning_per_hour:
            warn(
                "full_gc_rate",
                f"WARNING: {summary.full_gc_per_hour:.1f} heap-pressure Full GCs per hour "
                f"(threshold {t.full_gc_warning_per_hour:.0f})",
            )
    overhead = summary.gc_overhead_pct if summary.overhead_assessed else 0.0
    if overhead > t.gc_overhead_critical_percentage:
        warn(
            "gc_overhead",
            f"CRITICAL: GC overhead {summary.gc_overhead_pct:.1f}% "
            f"(threshold {t.gc_overhead_critical_percentage:.0f}%)",
        )
    elif overhead > t.gc_overhead_warning_percentage:
        warn(
            "gc_overhead",
            f"WARNING: GC overhead {summary.gc_overhead_pct:.1f}% "
            f"(threshold {t.gc_overhead_warning_percentage:.0f}%)",
        )
    # P99 only means something with enough pauses; below that the longest pause speaks.
    p99 = summary.worst_p99_seconds
    if summary.worst_p99_count >= MIN_PAUSES_FOR_P99:
        of_kind = (
            f"of the {summary.worst_p99_count} {summary.worst_p99_kind} pauses"
            if summary.worst_p99_kind
            else f"of all {summary.worst_p99_count} pauses"
        )
        measured = format_short_pause(p99) if p99 < 1 else f"{p99:.3f}s"
        if p99 > t.pause_critical_seconds:
            warn(
                "p99_pause",
                f"CRITICAL: P99 {of_kind} is {measured} (threshold {t.pause_critical_seconds:g}s)",
            )
        elif p99 > t.pause_warning_seconds:
            warn(
                "p99_pause",
                f"WARNING: P99 {of_kind} is {measured} (threshold {t.pause_warning_seconds:g}s)",
            )
    # A single long freeze is an outage for a request-serving JVM whatever the percentiles
    # say: it passes under P99, the worst-5-minute share and the Full GC rate.
    longest = summary.overall_pauses.maximum
    if longest >= t.longest_pause_warning_seconds:
        critical = longest >= t.longest_pause_critical_seconds
        limit = t.longest_pause_critical_seconds if critical else t.longest_pause_warning_seconds
        duration = format_duration(longest) if longest < 1 else f"{longest:.1f} s"
        warn(
            "long_pause",
            f"{'CRITICAL' if critical else 'WARNING'}: the longest pause stopped the "
            f"application for {duration} ({summary.longest_pause_kind}, "
            f"{summary.longest_pause_cause}) at {summary.longest_pause_when} "
            f"(threshold {limit:g} s)",
        )
    # Back-to-back Full GCs that each reclaim little are thrashing; ones that reclaim well
    # are frequent but working. Start-up streaks (the live data being loaded) are findings of
    # their own (info), not health warnings.
    streak = summary.max_full_gc_streak_after_warmup
    if streak >= t.full_gc_streak_count:
        window = f"{t.full_gc_streak_window_seconds / 60:.0f} minutes"
        if summary.ineffective_full_gc_count:
            warn(
                "full_gc_streak",
                f"CRITICAL: {streak} heap-pressure Full GCs within {window} - memory thrashing",
            )
        else:
            warn("full_gc_streak", f"WARNING: {streak} heap-pressure Full GCs within {window}")
    # full_gc_accelerating and reclamation_declining raise no warning of their own: on their
    # own they are a comparison of two halves. They are shown as evidence beside the
    # independent signals above (rate, streak, ineffective Full GCs, a full or growing floor).
    if summary.metadata_full_gc_count:
        warn(
            "metaspace_full_gc",
            f"WARNING: {summary.metadata_full_gc_count} Full GC(s) triggered by metaspace "
            "(Metadata GC Threshold) - review MetaspaceSize/MaxMetaspaceSize, not -Xmx",
        )
    # An evacuation failure while the heap is still growing to its working size during
    # start-up is reported as information (findings), not as a steady-state problem.
    if summary.g1_metrics and summary.evacuation_failures_after_warmup:
        warn(
            "g1_evacuation_failure",
            f"WARNING: {summary.evacuation_failures_after_warmup} G1 evacuation failure(s) "
            "reported after JVM start-up",
        )
    if summary.promotion_failure_count:
        warn(
            "promotion_failure",
            f"CRITICAL: {summary.promotion_failure_count} promotion failure(s) - the old "
            "generation was too full or too fragmented to take the objects a young collection "
            "had to move into it",
        )
    cpu = summary.cpu_stats
    # a handful of odd pauses is noise; a pattern is not
    if cpu and cpu.high_sys_count >= 3 and cpu.high_sys_count >= 0.05 * cpu.judged_pauses:
        warn(
            "cpu_kernel",
            f"WARNING: {cpu.high_sys_count} of {cpu.judged_pauses} pauses of 0.1 s or more spent "
            f"over 20% of their CPU time in the kernel (worst: {cpu.worst_high_sys}) - an "
            "operating-system memory cost, not collector work",
        )
    if cpu and cpu.off_cpu_count >= 3 and cpu.off_cpu_count >= 0.05 * cpu.judged_pauses:
        warn(
            "cpu_waiting",
            f"WARNING: {cpu.off_cpu_count} of {cpu.judged_pauses} pauses of 0.1 s or more took "
            f"far longer than the CPU time they used (worst: {cpu.worst_off_cpu}) - the collector "
            "was waiting (swapping, I/O or CPU contention), not working",
        )
    concurrent = summary.concurrent_stats
    if concurrent and (concurrent.share_percentage or 0.0) >= t.concurrent_share_warning_percentage:
        warn(
            "concurrent_share",
            f"WARNING: {concurrent.label} ran for {concurrent.share_percentage:.1f}% of the "
            f"window ({concurrent.cycles} cycles) - the collector is marking almost "
            "continuously, a CPU cost that pause overhead does not show",
        )
    stops = summary.safepoint_stats
    if stops and stops.slow_to_stop_count:
        warn(
            "safepoint_slow",
            f"WARNING: {stops.slow_to_stop_count} safepoint(s) needed 1 s or more just to stop "
            f"the application threads (longest {stops.longest_stopping_seconds:.1f} s at "
            f"{stops.longest_stopping_when})",
        )
    if stops and stops.longest_non_gc_seconds >= t.longest_pause_warning_seconds:
        critical = stops.longest_non_gc_seconds >= t.longest_pause_critical_seconds
        operation = (
            f" (VM operation {stops.longest_non_gc_operation})"
            if stops.longest_non_gc_operation
            else ""
        )
        waiting = (
            f"; {format_duration(stops.longest_non_gc_stopping_seconds)} of it was spent waiting "
            "for the threads to stop"
            if stops.longest_non_gc_stopping_seconds
            and stops.longest_non_gc_stopping_seconds >= 0.1 * stops.longest_non_gc_seconds
            else ""
        )
        warn(
            "safepoint_non_gc",
            f"{'CRITICAL' if critical else 'WARNING'}: a non-GC safepoint took "
            f"{format_duration(stops.longest_non_gc_seconds)} elapsed at "
            f"{stops.longest_non_gc_when}{operation}{waiting}, "
            f"{stops.non_gc_over_warning_count} such stop(s) of "
            f"{t.longest_pause_warning_seconds:g} s or more",
        )
    env = summary.environment
    if (
        env
        and env.physical_memory_kb
        and heap.max_heap_known
        and heap.max_heap_kb
        and heap.max_heap_kb > env.physical_memory_kb
    ):
        warn(
            "heap_exceeds_physical",
            f"WARNING: max heap ({heap.max_heap_kb // 1024} MiB) is larger than the host's "
            f"physical memory ({env.physical_memory_kb // 1024} MiB) - the heap can only "
            "fill by swapping",
        )
    if env and env.swap_total_kb and env.swap_free_kb is not None:
        swap_used_kb = env.swap_total_kb - env.swap_free_kb
        if swap_used_kb > 0:
            notes.append(
                f"The host was already using {swap_used_kb // 1024} MiB of swap when the JVM "
                "started: GC pauses on a swapping host are unpredictable"
            )
    overflow = summary.survivor_overflow
    if overflow is not None:
        warn(
            "survivor_overflow",
            f"WARNING: {overflow.count} of {overflow.young_gc_count} young collections left the "
            f"survivor space near capacity with {format_size_kb(overflow.promoted_kb)} of growth "
            f"in the old generation ({overflow.first_when} to {overflow.last_when})",
        )
    if summary.g1_metrics:
        for text in summary.g1_metrics.g1_warnings:
            warn("g1_humongous", f"WARNING: {text}")
    if summary.metaspace_analysis:
        for text in summary.metaspace_analysis.metaspace_warnings:
            warn("metaspace_usage", f"WARNING: {text}")
    if summary.cms_metrics and summary.cms_metrics.concurrent_mode_failures:
        warn(
            "cms_concurrent_mode_failure",
            f"CRITICAL: {summary.cms_metrics.concurrent_mode_failures} CMS concurrent mode "
            "failure(s) - old gen filled before the concurrent cycle finished",
        )
    return warnings, notes
