"""JVM restarts: the step from one JVM run to the next, and how the earlier run's log ends.

A GC log shows that a new JVM started, not why the earlier one ended, and an idle JVM logs
nothing. So this module reports the gap between log lines (not downtime) and the state after
the last collection (not a cause). Runs that overlap in time are separate JVMs, for example
the logs of two servers opened together, and are not counted as restarts.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta

from .analysis import (
    format_duration,
    format_size_kb,
    format_time,
    is_heap_pressure_full_gc,
)
from .coverage import TRUNCATION_TAIL_LINES, find_truncated_final_record, is_gc_candidate_line
from .events import OLD_AFTER_ABOVE_CAPACITY
from .models import GCEvent, JVMRestart
from .reader import open_log
from .segments import LoadedFile

# Log stamps of two runs may disagree by this much before the runs count as overlapping
OVERLAP_TOLERANCE_SECONDS = 1.0
# Full GCs closer together than this (end to start) are back to back
BACK_TO_BACK_SECONDS = 300.0

type RunRanges = dict[int, list[tuple[LoadedFile, int, int]]]
type ObservedBounds = dict[int, tuple[datetime, datetime]]


def _is_startup_line(line: str) -> bool:
    """Startup lines printed before the collector/flags announcement that starts a new run."""
    return (
        line.startswith("Memory: ")
        or (" VM (" in line and " JRE (" in line)
        or "[gc,init" in line
        or "Heap region size:" in line
        or "Heap Region Size:" in line
        or "Heap address:" in line
    )


def _lines_before(loaded: LoadedFile, positions: set[int]) -> dict[int, list[tuple[int, str]]]:
    """The last lines before each 0-based position, read in one pass over the file."""
    found: dict[int, list[tuple[int, str]]] = {}
    if not positions:
        return found
    max_position = max(positions)
    recent: deque[tuple[int, str]] = deque(maxlen=TRUNCATION_TAIL_LINES)
    with open_log(loaded.path) as handle:
        for index, line in enumerate(handle):
            if index in positions:
                found[index] = list(recent)
            if index >= max_position:
                break
            recent.append((index, line.rstrip("\r\n")))
    if loaded.total_lines in positions and loaded.total_lines not in found:
        found[loaded.total_lines] = list(recent)
    return found


def unfinished_records(ranges: RunRanges, runs: list[int]) -> dict[int, str]:
    """For each of ``runs`` whose log stops in the middle of a collection, that record."""
    ends = {run: ranges[run][-1] for run in runs if ranges.get(run)}
    cached_tails: dict[tuple[int, int], list[tuple[int, str]]] = {}
    by_file: dict[int, tuple[LoadedFile, set[int]]] = {}
    for loaded, _, end in ends.values():
        cached = loaded.facts.boundary_tails.get(end)
        if cached is not None:
            cached_tails[(id(loaded), end)] = [
                (index, line.rstrip("\r\n")) for index, line in cached
            ]
        else:
            by_file.setdefault(id(loaded), (loaded, set()))[1].add(end)
    disk_tails = {key: _lines_before(loaded, wanted) for key, (loaded, wanted) in by_file.items()}
    parsed_by_file = {
        id(loaded): {(event.line_number or 0) - 1 for event in loaded.events}
        for loaded, _, _ in ends.values()
    }
    records: dict[int, str] = {}
    for run, (loaded, start, end) in ends.items():
        raw_tail = cached_tails.get((id(loaded), end)) or disk_tails[id(loaded)][end]
        tail = [(index, line) for index, line in raw_tail if index >= start]
        while tail and not tail[-1][1].strip():
            tail.pop()
        while tail and _is_startup_line(tail[-1][1]) and not is_gc_candidate_line(tail[-1][1]):
            tail.pop()
        parsed = parsed_by_file[id(loaded)]
        index = find_truncated_final_record(tail, parsed.__contains__)
        if index is not None:
            records[run] = next(line.strip() for position, line in tail if position == index)
    return records


def _trailing_heap_full_gcs(events: list[GCEvent]) -> int:
    """Back-to-back heap-pressure Full GCs at the very end of a run."""
    count = 0
    later: GCEvent | None = None
    for event in reversed(events):
        if not is_heap_pressure_full_gc(event):
            break
        if (
            later is not None
            and (later.pause_start - event.pause_end).total_seconds() > BACK_TO_BACK_SECONDS
        ):
            break
        count += 1
        later = event
    return count


def _started_at(first: GCEvent, observed: tuple[datetime, datetime] | None) -> datetime:
    """JVM start from the first pause's uptime; without uptime, the run's first log line."""
    known = [first.pause_start]
    if observed is not None:
        known.append(observed[0])
    if first.uptime_seconds is not None:
        known.append(first.timestamp - timedelta(seconds=first.uptime_seconds))
    return min(known)


def _restart(
    before: list[GCEvent],
    after: list[GCEvent],
    observed: ObservedBounds,
    max_heap_kb: int | None,
    unfinished: str | None,
    *,
    is_g1: bool,
) -> JVMRestart:
    first, last = after[0], before[-1]
    restart = JVMRestart(
        previous_run=last.segment,
        run=first.segment,
        wall_clock=first.wall_clock and last.wall_clock,
        trailing_heap_full_gcs=_trailing_heap_full_gcs(before),
        last_pause=f"{last.gc_kind} ({last.cause or 'cause not logged'})",
        unfinished_record=unfinished,
        previous_run_uptime_seconds=last.uptime_seconds,
    )
    if restart.wall_clock:
        started = _started_at(first, observed.get(first.segment))
        # Lines the new JVM wrote before its first pause can be counted with the earlier run
        # when no startup header separates them; its last pause is then the last sure sign
        last_line = observed.get(last.segment, (last.pause_end, last.pause_end))[1]
        last_seen = min(last_line if last_line <= started else last.pause_end, started)
        restart.started_at, restart.last_seen_at = started, last_seen
        restart.gap_seconds = (started - last_seen).total_seconds()
        if last.uptime_seconds is not None:
            restart.previous_run_uptime_seconds = max(
                0.0, last.uptime_seconds + (last_seen - last.timestamp).total_seconds()
            )
    if (sized := next((e for e in reversed(before) if e.has_heap_data), None)) is not None:
        restart.heap_after_kb = sized.heap_after_kb
        if max_heap_kb and sized.heap_after_kb <= max_heap_kb:
            restart.heap_after_pct = sized.heap_after_kb / max_heap_kb * 100
    if (
        old := next(
            (
                e
                for e in reversed(before)
                if e.old_after_kb is not None
                and OLD_AFTER_ABOVE_CAPACITY not in e.data_inconsistencies
            ),
            None,
        )
    ) is not None:
        restart.old_after_kb = old.old_after_kb
        capacity = max_heap_kb if is_g1 else old.old_total_kb
        if capacity and old.old_after_kb is not None and old.old_after_kb <= capacity:
            restart.old_after_pct = old.old_after_kb / capacity * 100
            restart.old_pct_basis = "max heap" if is_g1 else "old generation capacity"
    return restart


def find_restarts(
    events_by_run: dict[int, list[GCEvent]],
    ranges: RunRanges,
    observed: ObservedBounds,
    max_heap_by_run: dict[int, int | None],
    *,
    is_g1: bool,
) -> tuple[list[JVMRestart], list[tuple[int, int]]]:
    """Restarts in time order, and the pairs of runs that overlap (separate JVMs)."""
    steps: list[tuple[int, int]] = []
    overlapping: list[tuple[int, int]] = []
    runs = sorted(events_by_run)
    for position, run in enumerate(runs[1:], start=1):
        first = events_by_run[run][0]
        previous = runs[position - 1]
        if all(
            events_by_run[r][0].wall_clock and events_by_run[r][-1].wall_clock
            for r in runs[: position + 1]
        ):
            previous = max(runs[:position], key=lambda r: events_by_run[r][-1].pause_end)
            overlap = events_by_run[previous][-1].pause_end - _started_at(first, observed.get(run))
            if overlap.total_seconds() > OVERLAP_TOLERANCE_SECONDS:
                overlapping.append((previous, run))
                continue
        steps.append((previous, run))
    unfinished = unfinished_records(ranges, [previous for previous, _ in steps])
    return [
        _restart(
            events_by_run[previous],
            events_by_run[run],
            observed,
            max_heap_by_run.get(previous),
            unfinished.get(previous),
            is_g1=is_g1,
        )
        for previous, run in steps
    ], overlapping


def overlap_note(pairs: list[tuple[int, int]]) -> str:
    """Why these runs are not counted as restarts."""
    named = ", ".join(f"{first} and {second}" for first, second in pairs)
    return (
        f"JVM runs {named} overlap in time: they are separate JVMs, not a restart. "
        "Analyze the logs of different servers separately"
    )


def _amount(size_kb: int | None, percentage: float | None, basis: str) -> str:
    if size_kb is None:
        return "not logged"
    share = f" ({percentage:.1f}% of {basis})" if percentage is not None else ""
    return format_size_kb(size_kb) + share


def describe_run_end(restart: JVMRestart) -> str:
    """How the earlier run's log ends: what it was doing, never why it stopped."""
    parts: list[str] = []
    if restart.trailing_heap_full_gcs >= 2:
        parts.append(f"in back-to-back Full GCs (the last {restart.trailing_heap_full_gcs} pauses)")
    if restart.unfinished_record is not None:
        kind = "a Full GC" if "Full" in restart.unfinished_record else "a collection"
        parts.append(f"in the middle of {kind}")
    return ", ".join(parts) or f"after a finished pause: {restart.last_pause}"


def describe_gap(restart: JVMRestart) -> str:
    """Time without log lines between the two runs."""
    if restart.gap_seconds is None:
        return "unknown (no dates in the log)"
    return format_duration(restart.gap_seconds)


def _started_text(restart: JVMRestart) -> str:
    if restart.started_at is None:
        return "unknown"
    return format_time(restart.started_at, True, None)


def build_restart_table(restarts: list[JVMRestart]) -> tuple[list[str], list[list[str]]]:
    """One row per restart."""
    headers = [
        "New run started",
        "Gap in the log",
        "Earlier run was up",
        "Heap after its last GC",
        "Old gen after its last GC",
        "Its log ends",
    ]
    rows = [
        [
            f"{_started_text(restart)} (run {restart.run})",
            describe_gap(restart),
            format_duration(restart.previous_run_uptime_seconds)
            if restart.previous_run_uptime_seconds is not None
            else "unknown",
            _amount(restart.heap_after_kb, restart.heap_after_pct, "max heap"),
            _amount(restart.old_after_kb, restart.old_after_pct, restart.old_pct_basis),
            describe_run_end(restart),
        ]
        for restart in restarts
    ]
    return headers, rows


def summarize_restarts(restarts: list[JVMRestart]) -> str:
    """The Summary row: how many, and the latest."""
    latest = restarts[-1]
    text = f"{len(restarts)} in the supplied logs"
    if latest.started_at is not None:
        text += f"; latest at {_started_text(latest)}, after a gap of {describe_gap(latest)}"
    return f"{text}. The earlier run's log ends {describe_run_end(latest)}"


def describe_restart(restart: JVMRestart) -> str:
    """One line for the timeline."""
    parts = ["JVM restart"]
    if restart.last_seen_at is not None:
        parts.append(f"last log line {format_time(restart.last_seen_at, True, None)}")
    parts += [
        f"new run started {_started_text(restart)}",
        f"gap {describe_gap(restart)}",
        f"heap {_amount(restart.heap_after_kb, restart.heap_after_pct, 'max heap')} before it",
        f"log ends {describe_run_end(restart)}",
    ]
    return "  ·  ".join(parts)
