"""Everything the timeline can draw, computed from an ``AnalysisResult`` without any Qt.

Times are seconds since the Unix epoch, or JVM uptime in seconds for a log without a wall
clock. A series the log cannot supply is kept with the reason, so the window can say why it
is missing instead of drawing it as zero.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from statistics import median
from typing import Literal

import numpy as np
from numpy.typing import NDArray

from ..analysis import merge_intervals
from ..models import GC_KINDS, FloorPoint, FloorTrend, GCEvent, JVMRestart, SideRecord
from ..pipeline import AnalysisResult

type FloatArray = NDArray[np.float64]
type Panel = Literal["heap", "spaces", "pauses", "share"]
type SeriesStyle = Literal["line", "points", "bars"]
type SizePair = tuple[int | None, int | None]  # KB before and after a pause

KB_PER_GB = 1024.0 * 1024.0
NOT_RECORDED = "This log does not record it"
# Slice lengths for the share of time paused; the shortest giving at most SHARE_MAX_SLICES
SHARE_SLICE_SECONDS: tuple[float, ...] = (
    *(1.0, 5.0, 10.0, 30.0, 60.0, 300.0, 600.0, 900.0, 1800.0),
    *(3600.0, 7200.0, 10800.0, 21600.0, 43200.0, 86400.0),
)
SHARE_MAX_SLICES = 240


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


@dataclass(frozen=True, slots=True)
class TimelineData:
    """The analyzed pauses, ready to plot."""

    series: dict[str, PlotSeries]
    events: list[GCEvent]  # by pause start, in step with the two arrays below
    pause_starts: FloatArray
    pause_seconds: FloatArray
    full_gc_times: FloatArray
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

    def restart_near(self, moment: float, tolerance_seconds: float) -> JVMRestart | None:
        """The restart whose gap or start is within reach of ``moment``."""
        near = np.flatnonzero(
            (self.restart_gap_starts - tolerance_seconds <= moment)
            & (moment <= self.restart_times + tolerance_seconds)
        )
        return self.restarts[int(near[0])] if near.size else None

    def longest_pause_near(self, moment: float, tolerance_seconds: float) -> tuple[int, int] | None:
        """(event index, pauses in reach): the longest pause around ``moment``.

        Zoomed out, many pauses share a pixel; the longest is the one worth reading about.
        """
        low = int(np.searchsorted(self.pause_starts, moment - tolerance_seconds, side="left"))
        high = int(np.searchsorted(self.pause_starts, moment + tolerance_seconds, side="right"))
        if high <= low:
            return None
        return low + int(np.argmax(self.pause_seconds[low:high])), high - low


def _array(values: list[float]) -> FloatArray:
    return np.asarray(values, dtype=np.float64)


def _before_after_line(
    events: list[GCEvent], sizes: Callable[[GCEvent], SizePair]
) -> tuple[FloatArray, FloatArray]:
    """Occupancy in GB rising to each pause and dropping across it, broken between JVM runs."""
    xs: list[float] = []
    ys: list[float] = []
    previous_run: int | None = None
    for event in events:
        before, after = sizes(event)
        if before is None and after is None:
            continue
        start, end = event.pause_start.timestamp(), event.pause_end.timestamp()
        if previous_run is not None and event.segment != previous_run:
            xs.append(start)
            ys.append(float("nan"))
        previous_run = event.segment
        if before is not None:
            xs.append(start)
            ys.append(before / KB_PER_GB)
        if after is not None:
            xs.append(end)
            ys.append(after / KB_PER_GB)
    # Log clocks resolve milliseconds, so back-to-back pauses can overlap by a hair; the
    # plot needs times that never go backwards.
    return np.maximum.accumulate(_array(xs)) if xs else _array(xs), _array(ys)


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
    previous: GCEvent | None = None
    for event in events:
        if not event.has_heap_data:
            continue
        same_run = previous is not None and previous.segment == event.segment
        before = previous.heap_total_kb if previous and same_run else event.heap_total_kb
        committed[id(event)] = (before, event.heap_total_kb)
        previous = event
    return _before_after_line(events, lambda event: committed.get(id(event), (None, None)))


def _max_heap_line(
    events: list[GCEvent], max_heap_by_run: dict[int, int | None]
) -> tuple[FloatArray, FloatArray]:
    """One level per JVM run, over the time that run was observed."""
    xs: list[float] = []
    ys: list[float] = []
    for run, (start, end) in _run_spans(events).items():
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


def _trend_line(
    trend: FloorTrend, floor_time: Callable[[FloorPoint], float]
) -> tuple[FloatArray, FloatArray]:
    """The reported Theil-Sen slope, through the median floor at the median time."""
    floors = trend.trend_floors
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
    share = np.full(count, np.nan)
    np.divide(paused * 100, seen, out=share, where=seen > 0)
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
        series[key] = PlotSeries(key, label, panel, style, data[0], data[1], reason)

    floor_name = "Old-gen floor" if trend.metric == "old" else "Heap floor"
    floors = trend.floors
    # A floor is what is left when its pause ends; the log may stamp the pause's start
    pause_ends = {event.timestamp: event.pause_end.timestamp() for event in events}

    def floor_time(floor: FloorPoint) -> float:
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

    spaces: tuple[tuple[str, str, Callable[[GCEvent], SizePair]], ...] = (
        ("young", "Young", lambda e: (e.young_before_kb, e.young_after_kb)),
        ("eden", "Eden", lambda e: (e.eden_before_kb, e.eden_after_kb)),
        ("survivor", "Survivor", _survivor),
        (
            "old",
            "Old (with humongous)" if result.summary.is_g1 else "Old",
            lambda e: (e.old_before_kb, e.old_after_kb),
        ),
        ("humongous", "Humongous", lambda e: (e.humongous_before_kb, e.humongous_after_kb)),
        ("metaspace", "Metaspace", lambda e: (e.metaspace_before_kb, e.metaspace_after_kb)),
    )
    for key, label, sizes in spaces:
        missing = NOT_RECORDED
        if key == "humongous" and not result.summary.is_g1:
            missing = "Only the G1 collector has humongous regions"
        add(key, label, "spaces", _before_after_line(events, sizes), missing=missing)

    for kind in GC_KINDS:
        chosen = [event for event in events if event.gc_kind == kind]
        points = (
            _array([event.pause_start.timestamp() for event in chosen]),
            _array([event.pause_time_seconds for event in chosen]),
        )
        label = f"{kind} ({len(chosen):,})" if chosen else kind
        missing = "No pauses of this kind in this log"
        add(f"pause_{kind}", label, "pauses", points, style="points", missing=missing)

    runs = _run_spans(events)
    run_spans = merge_intervals(list(runs.values()))
    pause_spans = merge_intervals(
        [(event.pause_start.timestamp(), event.pause_end.timestamp()) for event in events]
    )
    slice_starts, share, _, _ = paused_share(pause_spans, run_spans)
    add("paused_share", "% of time paused", "share", (slice_starts, share), style="bars")

    cycles = cycle_spans(result.side_records, wall_clock=wall_clock)
    restarts, restarts_missing = _restarts_shown(result, {event.segment for event in events})
    offset = events[0].timestamp.utcoffset() if events else None
    return TimelineData(
        series=series,
        events=events,
        pause_starts=_array([event.pause_start.timestamp() for event in events]),
        pause_seconds=_array([event.pause_time_seconds for event in events]),
        full_gc_times=series["pause_Full"].x,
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
    )
