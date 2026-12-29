"""The analysis pipeline: files -> events -> segments -> window -> summary (no rendering)."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, tzinfo
from itertools import groupby, pairwise
from pathlib import Path

from .analysis import build_comprehensive_summary, resolve_max_heap
from .coverage import coverage_from_scan, merge_coverage
from .events import UPTIME_EPOCH, normalize_event, parse_log_timestamp
from .jvm_config import (
    ENVIRONMENT_HEADER_LINES,
    parse_jvm_environment,
    parse_jvm_heap_config,
    parse_max_heap_from_log,
)
from .models import (
    CandidateCoverage,
    DiagnosticThresholds,
    FileCoverage,
    GCEvent,
    GCSummary,
    JVMEnvironment,
    JVMHeapConfig,
    JVMRestart,
    SegmentInfo,
    SideRecord,
)
from .parsers import (
    CMS_CONCURRENT_LABEL,
    UnifiedGCParser,
    apply_pending_details_to_event,
    apply_region_counts_to_event,
    detect_gc_type_and_create_parser,
    log_line_times,
)
from .reader import LineWindow, open_log, read_lines_at
from .restarts import find_restarts, overlap_note
from .scan import FileScan
from .segments import (
    LoadedFile,
    assign_segments,
    describe_segments,
    filter_window,
    order_files,
    select_segment,
)

# The startup header is read from this many lines at the start of each run
RUN_HEADER_LINES = ENVIRONMENT_HEADER_LINES


class NoEventsError(ValueError):
    """No GC pauses could be parsed from the input."""

    def __init__(self, coverage: CandidateCoverage) -> None:
        super().__init__("No usable GC events found in log file")
        self.coverage = coverage


@dataclass
class AnalysisResult:
    """Everything computed for one run."""

    files: list[LoadedFile]
    gc_type: str
    coverage: CandidateCoverage
    all_events: list[GCEvent]
    segments: list[SegmentInfo]
    events: list[GCEvent]  # the analyzed window, sorted by time
    segment_label: str
    summary: GCSummary
    window_label: str | None = None
    comparison: GCSummary | None = None
    comparison_label: str = ""
    file_coverages: list[FileCoverage] = field(default_factory=list[FileCoverage])
    # Concurrent work, safepoints and pause-goal misses in the analyzed window
    side_records: list[SideRecord] = field(default_factory=list[SideRecord])
    # Between all runs in the input, whichever run is analyzed
    restarts: list[JVMRestart] = field(default_factory=list[JVMRestart])


def load_file(path: Path, jvm_start: datetime | None, label: str | None) -> LoadedFile:
    """Read one log file in a single streaming pass: detect, parse, scan, normalize.

    Memory depends on the number of pauses, not the size of the file: the parser sees a
    bounded window of lines and every other scanner takes each line once as it is read.
    """
    facts = FileScan(str(path))
    with open_log(path) as handle:
        window = LineWindow(handle, on_line=facts.on_line)
        try:
            parser = detect_gc_type_and_create_parser(window)
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        records = parser.parse(window)
        window.read_to_end()
    facts.finish()
    if parser.gc_type_name == "G1 GC" and not parser.collector_inferred:
        # JDK 17+ G1 logs "Concurrent Mark 1.7ms", worded like CMS, inside the cycle that its
        # "Concurrent Mark Cycle" line already covers: counting both would double the work
        facts.side_records = [
            record for record in facts.side_records if record.label != CMS_CONCURRENT_LABEL
        ]
    coverage = coverage_from_scan(
        facts.candidate_lines,
        facts.tail,
        facts.total_lines,
        records,
        lambda wanted: read_lines_at(path, wanted),
        label,
    )
    facts.candidate_lines = []  # only needed for coverage
    facts.tail.clear()
    unapplied = {
        index: dict(record.region_counts)
        for index, record in enumerate(records)
        if record.region_counts and record.region_size_kb is None
    }
    head_gc_ids: dict[int, int] = {}
    for index, record in enumerate(records[:4]):
        if record.gc_id is not None:
            head_gc_ids.setdefault(record.gc_id, index)
    return LoadedFile(
        path=path,
        parser=parser,
        coverage=coverage,
        facts=facts,
        events=[normalize_event(record, jvm_start, source_file=str(path)) for record in records],
        unapplied_regions=unapplied,
        head_gc_ids=head_gc_ids,
    )


def _carry_rotated_pending_details(files: list[LoadedFile]) -> None:
    """Attach detail lines left at the end of a rotated unified file to the next file's pause."""
    for earlier, later in pairwise(files):
        if not (
            isinstance(earlier.parser, UnifiedGCParser)
            and earlier.parser.tail_pending
            and earlier.events
            and later.events
        ):
            continue
        if earlier.events[-1].segment != later.events[0].segment:
            continue
        updated = list(later.events)
        changed = False
        for gc_id, updates in earlier.parser.tail_pending.items():
            event_index = later.head_gc_ids.get(gc_id)
            if event_index is None:
                continue
            counts = later.unapplied_regions.setdefault(event_index, {})
            updated[event_index] = apply_pending_details_to_event(
                updated[event_index], updates, counts
            )
            if not counts:
                del later.unapplied_regions[event_index]
            changed = True
        if changed:
            later.events = updated
    for loaded in files:
        if isinstance(loaded.parser, UnifiedGCParser):
            loaded.parser.tail_pending.clear()
        loaded.head_gc_ids.clear()


def _apply_segment_region_sizes(
    files: list[LoadedFile], configs: dict[int, JVMHeapConfig | None]
) -> None:
    """Propagate G1 Heap Region Size across rotated unified files in the same JVM run."""
    if not any(loaded.unapplied_regions for loaded in files):
        return
    region_kb_by_segment: dict[int, int] = {}
    for segment, config in configs.items():
        if config and config.g1_heap_region_size_bytes:
            region_kb_by_segment[segment] = config.g1_heap_region_size_bytes // 1024
    for loaded in files:
        if isinstance(loaded.parser, UnifiedGCParser):
            for event_index, size_kb in loaded.parser.region_sizes_by_event_index:
                if event_index < len(loaded.events):
                    region_kb_by_segment.setdefault(loaded.events[event_index].segment, size_kb)
            if loaded.parser.last_region_size_kb and loaded.events:
                segments_in_file = {event.segment for event in loaded.events}
                if len(segments_in_file) == 1:
                    region_kb_by_segment.setdefault(
                        next(iter(segments_in_file)), loaded.parser.last_region_size_kb
                    )
            loaded.parser.region_sizes_by_event_index.clear()
    # Eventless header-only files may carry Heap Region Size for the adjacent segment.
    for index, loaded in enumerate(files):
        if (
            not loaded.events
            and isinstance(loaded.parser, UnifiedGCParser)
            and loaded.parser.last_region_size_kb
        ):
            neighbor = next((f.events[0].segment for f in files[index + 1 :] if f.events), None)
            if neighbor is not None:
                region_kb_by_segment.setdefault(neighbor, loaded.parser.last_region_size_kb)
    for loaded in files:
        if not loaded.unapplied_regions:
            continue
        updated = list(loaded.events)
        applied = False
        for index, counts in list(loaded.unapplied_regions.items()):
            region_kb = region_kb_by_segment.get(updated[index].segment)
            if region_kb:
                updated[index] = apply_region_counts_to_event(updated[index], counts, region_kb)
                del loaded.unapplied_regions[index]
                applied = True
        if applied:
            loaded.events = updated


def _reconcile_collectors(files: list[LoadedFile]) -> None:
    """Resolve provisional collector guesses on headerless rotated files against siblings."""
    by_family: dict[str, set[str]] = {}
    for loaded in files:
        if not loaded.parser.collector_inferred:
            by_family.setdefault(loaded.parser.log_family, set()).add(loaded.parser.gc_type_name)
    for loaded in files:
        if loaded.parser.collector_inferred:
            confirmed = by_family.get(loaded.parser.log_family, set())
            if len(confirmed) == 1:
                loaded.parser.gc_type_name = next(iter(confirmed))
                loaded.parser.collector_inferred = False
        if loaded.parser.gc_type_name == "G1 GC":
            loaded.facts.side_records = [
                record
                for record in loaded.facts.side_records
                if record.label != CMS_CONCURRENT_LABEL
            ]


def load_files(paths: list[Path], jvm_start: datetime | None = None) -> list[LoadedFile]:
    """Read, validate, order and segment ``paths`` once (reusable across views)."""
    multiple = len(paths) > 1
    files = [load_file(p, jvm_start, p.name if multiple else None) for p in paths]
    _reconcile_collectors(files)
    gc_types = {f.parser.gc_type_name for f in files if f.events}
    if len(gc_types) > 1:
        raise ValueError(f"Input files use different collectors: {', '.join(sorted(gc_types))}")
    files = order_files(files)
    all_events, segments = assign_segments(files)
    if jvm_start is not None and len(segments) > 1:
        # One supplied anchor can only place the first JVM. Keep genuine datestamps on later runs.
        for loaded in files:
            loaded.events = [
                replace(
                    event,
                    timestamp=event.timestamp - jvm_start + UPTIME_EPOCH,
                    wall_clock=False,
                    tz_source=None,
                )
                if event.segment > 1
                and event.timestamp_raw is None
                and event.uptime_seconds is not None
                else event
                for event in loaded.events
            ]
        all_events = [event for loaded in files for event in loaded.events]
        segments = describe_segments(all_events)
    if all_events:
        _carry_rotated_pending_details(files)
        ranges_by_run = run_file_ranges(files, all_events)
        configs = {
            info.index: parse_jvm_heap_config(
                run_config_lines(ranges_by_run.get(info.index, []))[0]
            )
            for info in segments
        }
        _apply_segment_region_sizes(files, configs)
    return files


def run_file_ranges(
    files: list[LoadedFile], events: list[GCEvent]
) -> dict[int, list[tuple[LoadedFile, int, int]]]:
    """Assign line ranges to runs using the startup headers and the segmented pauses."""
    by_file: dict[str, list[GCEvent]] = {}
    for event in events:
        if event.source_file:
            by_file.setdefault(event.source_file, []).append(event)
    ranges: dict[int, list[tuple[LoadedFile, int, int]]] = {}
    for file_index, loaded in enumerate(files):
        file_events = by_file.get(str(loaded.path), [])
        if not file_events:
            # Attach eventless/header-only files to the next run (else the previous run) so
            # their startup headers, max heap and side records are not silently dropped.
            owner = next(
                (f.events[0].segment for f in files[file_index + 1 :] if f.events),
                None,
            ) or next(
                (f.events[-1].segment for f in reversed(files[:file_index]) if f.events),
                None,
            )
            if owner is not None and loaded.total_lines > 0:
                ranges.setdefault(owner, []).append((loaded, 0, loaded.total_lines))
            continue
        previous_line = 0
        starts: list[tuple[int, int]] = []
        for segment, group in groupby(file_events, key=lambda event: event.segment):
            run_events = list(group)
            first_line = run_events[0].line_number or 1
            header = max(
                (h for h in loaded.header_line_numbers if previous_line < h <= first_line),
                default=first_line,
            )
            start = header - 1
            # Pre-header startup fields (gc,init, Heap address/region size, Java 8 VM/Memory)
            # immediately precede the collector/flags announcement.
            if header in loaded.header_line_numbers:
                startup_lines = set(loaded.facts.gc_init_line_numbers)
                while start > previous_line and start in startup_lines:  # line ``start`` is 1-based
                    start -= 1
            starts.append((segment, start if starts else 0))
            previous_line = run_events[-1].line_number or first_line
        for (segment, start), (_, end) in zip(
            starts, [*starts[1:], (0, loaded.total_lines)], strict=True
        ):
            ranges.setdefault(segment, []).append((loaded, start, end))
    return ranges


def observed_wall_bounds(
    ranges: list[tuple[LoadedFile, int, int]], events: list[GCEvent]
) -> tuple[datetime, datetime]:
    """Use each range's first and last timestamped log lines, including non-pause records."""
    first = min(event.pause_start for event in events)
    last = max(event.pause_end for event in events)
    anchor = next(
        (
            event.timestamp - timedelta(seconds=event.uptime_seconds)
            for event in events
            if event.wall_clock and event.uptime_seconds is not None
        ),
        None,
    )
    for loaded, start, end in ranges:
        for moment in range_time_bounds(loaded, start, end, anchor):
            first, last = min(first, moment), max(last, moment)
    return first, last


def range_time_bounds(
    loaded: LoadedFile, start: int, end: int, anchor: datetime | None
) -> list[datetime]:
    """Times of the first and last timed lines among lines ``start`` up to ``end`` (0-based).

    A datestamped line is timed; an uptime-only line is timed when ``anchor`` (the run's JVM
    start) is known. Read from the time markers the scan left at every position where a
    range can begin or end; a position without one is read from the file again.
    """
    marks = loaded.facts.time_marks
    opening, closing = marks.get(start), marks.get(end)
    if opening is None or closing is None:  # pragma: no cover - ranges start and end at marks
        return _range_time_bounds_from_file(loaded.path, start, end, anchor)
    first_options: list[tuple[int, datetime]] = []
    last_options: list[tuple[int, datetime]] = []
    try:
        if opening.stamp_from is not None:
            index, stamp = opening.stamp_from
            first_options.append((index, parse_log_timestamp(stamp)))
        if closing.stamp_before is not None:
            index, stamp = closing.stamp_before
            last_options.append((index, parse_log_timestamp(stamp)))
    except ValueError:
        # an unreadable datestamp: the nearest readable one is further in, so read the range
        return _range_time_bounds_from_file(loaded.path, start, end, anchor)
    if anchor is not None:
        if opening.uptime_from is not None:
            index, uptime = opening.uptime_from
            first_options.append((index, anchor + timedelta(seconds=uptime)))
        if closing.uptime_before is not None:
            index, uptime = closing.uptime_before
            last_options.append((index, anchor + timedelta(seconds=uptime)))
    bounds: list[datetime] = []
    first = min((option for option in first_options if option[0] < end), default=None)
    last = max((option for option in last_options if option[0] >= start), default=None)
    if first is not None:
        bounds.append(first[1])
    if last is not None:
        bounds.append(last[1])
    return bounds


def _range_time_bounds_from_file(
    path: Path, start: int, end: int, anchor: datetime | None
) -> list[datetime]:
    moments: list[datetime] = []
    with open_log(path) as handle:
        for index, line in enumerate(handle):
            if index >= end:
                break
            if index < start:
                continue
            stamp, uptime = log_line_times(line)
            if stamp is not None:
                try:
                    moments.append(parse_log_timestamp(stamp))
                except ValueError:
                    continue
            elif anchor is not None and uptime is not None:
                moments.append(anchor + timedelta(seconds=uptime))
    return [moments[0], moments[-1]] if moments else []


def run_config_lines(ranges: list[tuple[LoadedFile, int, int]]) -> tuple[list[str], list[str]]:
    """The run's configuration lines, and those among its first ``RUN_HEADER_LINES`` lines.

    The startup header (max heap, JVM version, host memory) is only looked for near the
    start of the run, as when the run's lines were read in full.
    """
    lines: list[str] = []
    head: list[str] = []
    offset = 0  # position of the range's first line within the run
    for loaded, start, end in ranges:
        for index, line in loaded.facts.config_lines:
            if start <= index < end:
                lines.append(line)
                if offset + index - start < RUN_HEADER_LINES:
                    head.append(line)
        offset += end - start
    return lines, head


def select_side_records(
    ranges: list[tuple[LoadedFile, int, int]],
    events: list[GCEvent],
    segment: int,
    start: datetime | None,
    end: datetime | None,
) -> list[SideRecord]:
    """Keep records owned by the run and overlapping the requested time bounds."""
    anchor = next(
        (
            event.timestamp - timedelta(seconds=event.uptime_seconds)
            for event in events
            if event.wall_clock and event.uptime_seconds is not None
        ),
        None,
    )
    kept: list[SideRecord] = []
    for loaded, first, last in ranges:
        for record in loaded.side_records:
            if not first < record.line_number <= last:
                continue
            moment = record.timestamp
            if moment is None and anchor is not None and record.uptime_seconds is not None:
                moment = anchor + timedelta(seconds=record.uptime_seconds)
            if start or end:
                if moment is None:
                    continue
                if start and moment <= start:
                    continue
                if end and moment - timedelta(seconds=record.seconds) >= end:
                    continue
            kept.append(record.model_copy(update={"segment": segment, "timestamp": moment}))
    return kept


def parse_time_option(value: str | None, option: str, default_tz: tzinfo | None) -> datetime | None:
    """ISO 8601 time from an option; a time without offset takes ``default_tz``."""
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{option}: not an ISO 8601 time: {value}") from exc
    if parsed.tzinfo is None:
        if default_tz is None:
            raise ValueError(f"{option}: include a UTC offset, e.g. 2026-11-10T14:00:00-05:00")
        parsed = parsed.replace(tzinfo=default_tz)
    return parsed


def _default_tz_for(
    value: str | None, events: list[GCEvent], all_events: list[GCEvent]
) -> tzinfo | None:
    """Choose the log's UTC offset nearest to a naive ISO timestamp (handles DST shifts)."""
    dated = [e for e in events if e.wall_clock] or [e for e in all_events if e.wall_clock]
    if not dated:
        return None
    if value is not None:
        try:
            naive = datetime.fromisoformat(value)
        except ValueError:
            return dated[0].timestamp.tzinfo
        if naive.tzinfo is None:
            nearest = min(
                dated,
                key=lambda e: abs((e.timestamp.replace(tzinfo=None) - naive).total_seconds()),
            )
            return nearest.timestamp.tzinfo
    return dated[0].timestamp.tzinfo


def analyze_loaded(
    files: list[LoadedFile],
    *,
    thresholds: DiagnosticThresholds | None = None,
    max_heap_bytes: int | None = None,
    segment: str = "latest",
    start: str | None = None,
    end: str | None = None,
) -> AnalysisResult:
    """Analyze already-loaded and segmented ``files`` for a chosen JVM run and time window."""
    thresholds = thresholds or DiagnosticThresholds()
    gc_types = {f.parser.gc_type_name for f in files if f.events}
    gc_type = next(iter(gc_types)) if gc_types else files[0].parser.gc_type_name
    coverage = merge_coverage([f.coverage for f in files])

    all_events = [event for loaded in files for event in loaded.events]
    if not all_events:
        raise NoEventsError(coverage)
    segments = describe_segments(all_events)
    events, segment_label = select_segment(all_events, segments, segment)
    ranges_by_run = run_file_ranges(files, all_events)
    events_by_run: dict[int, list[GCEvent]] = {}
    for event in all_events:
        events_by_run.setdefault(event.segment, []).append(event)
    configs: dict[int, JVMHeapConfig | None] = {}
    max_heap_from_log: dict[int, int | None] = {}
    max_heap_by_run: dict[int, int | None] = {}
    environments: dict[int, JVMEnvironment | None] = {}
    observed: dict[int, tuple[datetime, datetime]] = {}
    for info in segments:
        ranges = ranges_by_run.get(info.index, [])
        lines, head = run_config_lines(ranges)
        configs[info.index] = parse_jvm_heap_config(lines)
        max_heap_from_log[info.index] = parse_max_heap_from_log(head)
        environments[info.index] = parse_jvm_environment(head)
        capacity, _ = resolve_max_heap(
            configs[info.index], max_heap_bytes, max_heap_from_log[info.index]
        )
        max_heap_by_run[info.index] = capacity
        info.max_heap_kb = capacity
        if all(event.wall_clock for event in events_by_run[info.index]):
            observed[info.index] = observed_wall_bounds(ranges, events_by_run[info.index])

    def side_records_of(
        runs: set[int], window_start: datetime | None, window_end: datetime | None
    ) -> list[SideRecord]:
        return [
            record
            for run in sorted(runs)
            for record in select_side_records(
                ranges_by_run.get(run, []), events_by_run[run], run, window_start, window_end
            )
        ]

    def summarize(
        window_events: list[GCEvent],
        candidate_runs: set[int],
        window_start: datetime | None,
        window_end: datetime | None,
    ) -> GCSummary:
        runs = {event.segment for event in window_events}
        if window_start or window_end:
            runs.update(
                run
                for run in candidate_runs
                if run in observed
                and (window_start is None or observed[run][1] > window_start)
                and (window_end is None or observed[run][0] < window_end)
            )
        single_run = next(iter(runs)) if len(runs) == 1 else None
        last_run = all_events[-1].segment
        includes_tail = last_run in runs and (
            window_end is None or (last_run in observed and window_end >= observed[last_run][1])
        )
        latest_event_run = max((e.segment for e in window_events), default=None)
        latest_config_run = (
            latest_event_run if latest_event_run is not None else max(runs, default=None)
        )
        summary = build_comprehensive_summary(
            window_events,
            thresholds,
            gc_type=gc_type,
            jvm_heap_config=configs[single_run] if single_run is not None else None,
            latest_run_heap_config=configs.get(latest_config_run)
            if latest_config_run is not None
            else None,
            max_heap_bytes=max_heap_bytes,
            max_heap_from_log_bytes=max_heap_from_log[single_run]
            if single_run is not None
            else None,
            max_heap_by_segment={run: max_heap_by_run[run] for run in runs},
            incomplete_input=bool(
                coverage.unparsed_candidate_lines
                or (coverage.truncated_final_record and includes_tail)
            ),
            window_start=window_start,
            window_end=window_end,
            observed_bounds={run: observed[run] for run in runs if run in observed},
            side_records=side_records_of(runs, window_start, window_end),
            environment=environments[single_run] if single_run is not None else None,
        )
        summary.includes_log_tail = includes_tail
        return summary

    selected_runs = {event.segment for event in events}
    start_dt = parse_time_option(start, "--start", _default_tz_for(start, events, all_events))
    end_dt = parse_time_option(end, "--end", _default_tz_for(end, events, all_events))
    if start_dt is not None and end_dt is not None and end_dt <= start_dt:
        raise ValueError("--end must be later than --start")
    window_label: str | None = None
    comparison: GCSummary | None = None
    comparison_label = ""
    if start_dt or end_dt:
        if not all(e.wall_clock for e in events):
            raise ValueError("--start/--end need wall-clock time: pass --jvm-start for this log")
        events = filter_window(events, start_dt, end_dt)
        window_label = (
            f"window {start_dt.isoformat() if start_dt else 'start'} to "
            f"{end_dt.isoformat() if end_dt else 'end'}"
        )
        if (
            not events
            and not any(
                select_side_records(
                    ranges_by_run.get(run, []), events_by_run[run], run, start_dt, end_dt
                )
                for run in selected_runs
            )
            and not any(
                run in observed
                and (start_dt is None or observed[run][0] <= start_dt < observed[run][1])
                and (end_dt is None or observed[run][0] < end_dt <= observed[run][1])
                for run in selected_runs
            )
        ):
            raise ValueError(f"No GC pauses or other evidence in the {window_label}")
        if start_dt and end_dt:
            day = timedelta(days=1)
            previous = filter_window(
                [event for event in all_events if event.wall_clock], start_dt - day, end_dt - day
            )
            previous_start, previous_end = start_dt - day, end_dt - day
            if previous or any(
                first <= previous_start and last >= previous_end
                for first, last in observed.values()
            ):
                comparison = summarize(previous, set(observed), previous_start, previous_end)
                comparison_label = "the same window 24 h earlier"

    file_coverages = [
        FileCoverage(
            path=str(f.path),
            gc_type=f.parser.gc_type_name,
            coverage=f.coverage,
            events=len(f.events),
            events_without_heap_data=sum(1 for e in f.events if not e.has_heap_data),
            events_with_inconsistent_data=sum(1 for e in f.events if e.data_inconsistencies),
        )
        for f in files
    ]
    restarts, overlapping_runs = find_restarts(
        events_by_run, ranges_by_run, observed, max_heap_by_run, is_g1="G1" in gc_type
    )
    ordered_events = sorted(events, key=lambda e: e.timestamp)
    summary = summarize(ordered_events, selected_runs, start_dt, end_dt)
    if overlapping_runs:
        summary.data_notes.append(overlap_note(overlapping_runs))
    return AnalysisResult(
        files=files,
        gc_type=gc_type,
        coverage=coverage,
        all_events=all_events,
        segments=segments,
        events=ordered_events,
        segment_label=segment_label,
        summary=summary,
        window_label=window_label,
        comparison=comparison,
        comparison_label=comparison_label,
        file_coverages=file_coverages,
        side_records=side_records_of(selected_runs, start_dt, end_dt),
        restarts=restarts,
    )


def run_analysis(
    paths: list[Path],
    *,
    thresholds: DiagnosticThresholds | None = None,
    jvm_start: datetime | None = None,
    max_heap_bytes: int | None = None,
    segment: str = "latest",
    start: str | None = None,
    end: str | None = None,
) -> AnalysisResult:
    """Parse ``paths`` and analyze the chosen JVM run and time window."""
    files = load_files(paths, jvm_start=jvm_start)
    return analyze_loaded(
        files,
        thresholds=thresholds,
        max_heap_bytes=max_heap_bytes,
        segment=segment,
        start=start,
        end=end,
    )
