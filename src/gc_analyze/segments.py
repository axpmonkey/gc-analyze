"""Multiple input files and JVM restarts.

A file (or a set of rotated files) can span several JVM runs. Mixing them corrupts rates,
trends and floors, so events are split into segments. What counts as a new JVM run is
defined once, in jvm_runs.py: a startup header between two events (not one repeated by
Java 8 log rotation), uptime going back, or a different process id. Files are ordered by
first wall-clock time, else first uptime; the next file continues the segment only when
its time continues forward.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path

from .events import parse_log_timestamp
from .jvm_runs import UPTIME_RESTART_TOLERANCE_SECONDS, pid_changed, uptime_went_back
from .models import CandidateCoverage, GCEvent, SegmentInfo, SideRecord
from .parsers import GCParser
from .scan import FileScan

# Generous tolerance for NTP drift on implied JVM boot time (timestamp - uptime) before
# concluding two headerless rotated files came from different JVMs or runs.
BOOT_TIME_DRIFT_TOLERANCE_SECONDS = 60.0


@dataclass
class LoadedFile:
    """One parsed input file."""

    path: Path
    parser: GCParser
    coverage: CandidateCoverage
    facts: FileScan  # what the single reading pass kept (no log lines)
    events: list[GCEvent] = field(default_factory=list[GCEvent])
    # Unified G1 rotated files parsed before Heap Region Size was seen: event index -> counts
    unapplied_regions: dict[int, dict[str, int]] = field(default_factory=dict[int, dict[str, int]])
    # Unified leading events' GC ids (for joining a pause split across a rotation boundary)
    head_gc_ids: dict[int, int] = field(default_factory=dict[int, int])

    @property
    def total_lines(self) -> int:
        """Lines in the file."""
        return self.facts.total_lines

    @property
    def header_line_numbers(self) -> list[int]:
        """1-based line numbers of JVM startup headers."""
        return self.facts.header_line_numbers

    @property
    def side_records(self) -> list[SideRecord]:
        """Concurrent phases, safepoints and pause-goal misses, in line order."""
        return self.facts.side_records

    @property
    def first_event(self) -> GCEvent | None:
        """First event in line order."""
        return self.events[0] if self.events else None


def _file_opening_time(loaded: LoadedFile, *, wall_clock: bool) -> float | None:
    """First timestamp/uptime from an eventless file's scan marks, if any."""
    mark = loaded.facts.time_marks.get(0)
    if mark is None:
        return None
    if wall_clock and mark.stamp_from is not None:
        try:
            return parse_log_timestamp(mark.stamp_from[1]).timestamp()
        except ValueError:
            return None
    if not wall_clock and mark.uptime_from is not None:
        return mark.uptime_from[1]
    return None


def _order_uptime_files(files: list[LoadedFile]) -> list[LoadedFile]:
    """Order uptime-only files, preserving in-file-restart rotation chains.

    When a file contains a restart (e.g., Run 1 500s..600s then Run 2 1s..100s) and the next
    rotated file continues Run 2 (100s..200s), sorting purely by first uptime puts the
    continuation before the restart file. Detect files whose tail uptime leads into another
    file's head uptime while their own head uptime is higher.
    """
    ordered = sorted(
        files,
        key=lambda f: (
            f.first_event.uptime_seconds
            if f.first_event and f.first_event.uptime_seconds is not None
            else 0.0
        ),
    )
    # Check if any file has an internal uptime restart whose tail feeds an earlier file's head
    restarted = [
        f
        for f in ordered
        if f.events
        and f.events[0].uptime_seconds is not None
        and f.events[-1].uptime_seconds is not None
        and uptime_went_back(f.events[0].uptime_seconds, f.events[-1].uptime_seconds)
    ]
    if not restarted:
        return ordered
    result = list(ordered)
    for pivot in restarted:
        pivot_tail = pivot.events[-1].uptime_seconds
        pivot_head = pivot.events[0].uptime_seconds
        assert pivot_tail is not None and pivot_head is not None
        continuations = [
            f
            for f in result
            if f is not pivot
            and f.first_event is not None
            and f.first_event.uptime_seconds is not None
            and pivot_tail - UPTIME_RESTART_TOLERANCE_SECONDS
            <= f.first_event.uptime_seconds
            < pivot_head
        ]
        if continuations:
            earliest_idx = min(result.index(f) for f in continuations)
            pivot_idx = result.index(pivot)
            if pivot_idx > earliest_idx:
                result.pop(pivot_idx)
                result.insert(earliest_idx, pivot)
    return result


def order_files(files: list[LoadedFile]) -> list[LoadedFile]:
    """Order files by first wall-clock time when every file has one, else by first uptime.

    Eventless files with a timed startup line are placed by that time rather than pushed
    behind later files (preserving startup config and avoiding masking EOF truncation).
    """
    with_events = [f for f in files if f.first_event is not None]
    if len(files) < 2 or not with_events:
        return files

    def first(f: LoadedFile) -> GCEvent:
        event = f.first_event
        assert event is not None
        return event

    use_wall_clock = all(first(f).wall_clock for f in with_events)
    if use_wall_clock:
        ordered = sorted(with_events, key=lambda f: first(f).timestamp.timestamp())
    else:
        ordered = _order_uptime_files(with_events)

    eventless = [f for f in files if f.first_event is None]
    if not eventless:
        return ordered
    result = list(ordered)
    for empty in eventless:
        opened = _file_opening_time(empty, wall_clock=use_wall_clock)
        if opened is None:
            # Keep untimed empty files before the first event file if they preceded it in input
            orig_pos = files.index(empty)
            if orig_pos == 0:
                result.insert(0, empty)
            else:
                result.append(empty)
            continue
        inserted = False
        for idx, candidate in enumerate(result):
            ref = (
                (
                    candidate.first_event.timestamp.timestamp()
                    if use_wall_clock
                    else (candidate.first_event.uptime_seconds or 0.0)
                )
                if candidate.first_event is not None
                else _file_opening_time(candidate, wall_clock=use_wall_clock)
            )
            if ref is not None and opened <= ref:
                result.insert(idx, empty)
                inserted = True
                break
        if not inserted:
            result.append(empty)
    return result


def _continues(previous: GCEvent, event: GCEvent) -> bool:
    """True when ``event`` can belong to the same JVM run as ``previous`` (see jvm_runs.py)."""
    if pid_changed(previous.pid, event.pid):
        return False
    if previous.uptime_seconds is not None and event.uptime_seconds is not None:
        if uptime_went_back(previous.uptime_seconds, event.uptime_seconds):
            return False
        if previous.wall_clock and event.wall_clock:
            prev_boot = previous.timestamp.timestamp() - previous.uptime_seconds
            curr_boot = event.timestamp.timestamp() - event.uptime_seconds
            if abs(curr_boot - prev_boot) > BOOT_TIME_DRIFT_TOLERANCE_SECONDS:
                return False
        return True
    if previous.wall_clock and event.wall_clock:
        return (previous.timestamp - event.timestamp).total_seconds() <= (
            UPTIME_RESTART_TOLERANCE_SECONDS
        )
    return True


_STW_SEQ_KINDS: frozenset[str] = frozenset({"Young", "Mixed", "Full"})


def assign_segments(files: list[LoadedFile]) -> tuple[list[GCEvent], list[SegmentInfo]]:
    """Tag every event with its segment; return them all (file order, then line order).

    Each file's ``events`` is replaced by its tagged events, so no second copy is kept.
    """
    segment = 1
    previous: GCEvent | None = None
    last_stw_gc_id: int | None = None
    tagged: list[GCEvent] = []
    for loaded in files:
        headers = loaded.header_line_numbers
        header_index = 0
        file_events: list[GCEvent] = []
        prior_line = 0
        for event in loaded.events:
            this_line = event.line_number or 0
            while header_index < len(headers) and headers[header_index] <= prior_line:
                header_index += 1
            header_between = header_index < len(headers) and headers[header_index] < this_line
            gc_id_reset = (
                previous is not None
                and (previous.uptime_seconds is None or event.uptime_seconds is None)
                and event.gc_kind in _STW_SEQ_KINDS
                and last_stw_gc_id is not None
                and event.gc_id is not None
                and event.gc_id <= last_stw_gc_id
            )
            if previous is not None and (
                not _continues(previous, event) or header_between or gc_id_reset
            ):
                segment += 1
                last_stw_gc_id = None
            segmented = event if event.segment == segment else replace(event, segment=segment)
            file_events.append(segmented)
            if segmented.gc_kind in _STW_SEQ_KINDS and segmented.gc_id is not None:
                last_stw_gc_id = segmented.gc_id
            previous, prior_line = segmented, this_line
        loaded.events = file_events
        tagged.extend(file_events)
    return tagged, describe_segments(tagged)


def describe_segments(events: list[GCEvent]) -> list[SegmentInfo]:
    """Summarize each segment."""
    by_segment: dict[int, list[GCEvent]] = {}
    for event in events:
        by_segment.setdefault(event.segment, []).append(event)
    infos: list[SegmentInfo] = []
    for index, seg_events in sorted(by_segment.items()):
        first, last = seg_events[0], seg_events[-1]
        files = list(dict.fromkeys(e.source_file for e in seg_events if e.source_file))
        infos.append(
            SegmentInfo(
                index=index,
                first_timestamp=first.timestamp,
                last_timestamp=last.timestamp,
                wall_clock=first.wall_clock,
                first_uptime_seconds=first.uptime_seconds,
                last_uptime_seconds=last.uptime_seconds,
                events=len(seg_events),
                files=files,
            )
        )
    return infos


def select_segment(
    events: list[GCEvent], segments: list[SegmentInfo], choice: str
) -> tuple[list[GCEvent], str]:
    """Pick events for ``choice`` ("latest", "all" or a 1-based number); return a label."""
    if choice == "all" or len(segments) <= 1:
        label = "all segments" if len(segments) > 1 else "single JVM run"
        return events, label
    if choice == "latest":
        number = segments[-1].index
    else:
        try:
            number = int(choice)
        except ValueError as exc:
            raise ValueError(
                f"--segment must be 'latest', 'all' or a number, not {choice!r}"
            ) from exc
        if not any(s.index == number for s in segments):
            raise ValueError(f"--segment {number}: the input has segments 1-{len(segments)}")
    return [e for e in events if e.segment == number], f"segment {number} of {len(segments)}"


def filter_window(
    events: list[GCEvent], start: datetime | None, end: datetime | None
) -> list[GCEvent]:
    """Keep pauses that overlap [start, end].

    A long pause that began before ``start`` or finished after ``end`` still stopped the
    application inside the window, so it is kept; the summary only counts the part inside.
    """
    return [
        e
        for e in events
        if (start is None or e.pause_end > start) and (end is None or e.pause_start < end)
    ]
