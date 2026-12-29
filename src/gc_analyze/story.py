"""Findings that belong together, told once: what led to what, and what to do about it.

A story is only told when the log shows both ends of it: memory that stays in use after
collections, and heap-pressure Full GCs. Each step restates a finding or a figure of the
report. The order is how a heap runs out of room, not proof of what the application did.
"""

from __future__ import annotations

from datetime import timedelta

from .advice import jdk_major
from .analysis import format_mb_per_hour, format_size_kb, is_heap_pressure_full_gc
from .findings import floor_when, format_pause, memory_inspection_advice
from .models import Finding, GCEvent, GCSummary, PauseShareWindow, Story

GROWTH_CODES = frozenset({"live_set_growing", "live_set_step"})
MEMORY_CODES = GROWTH_CODES | {"heap_occupancy"}
SEE_ACTIONS = 'Inspect the memory as described under "What to Do"'


def build_story(summary: GCSummary, findings: list[Finding], events: list[GCEvent]) -> Story | None:
    """The chain from memory use to long pauses, or None when the log does not show one."""
    by_code = {finding.code: finding for finding in findings if finding.code}
    if not (MEMORY_CODES & by_code.keys() and "full_gc" in by_code):
        return None
    steps = [*_memory_steps(summary, by_code), *_full_gc_steps(summary, by_code)]
    linked = MEMORY_CODES | {"full_gc"}
    longest = max(events, key=lambda event: event.pause_time_seconds, default=None)
    if longest is not None and is_heap_pressure_full_gc(longest) and "long_pauses" in by_code:
        steps.append(
            f"Full GCs stop the application for their whole length: the longest took "
            f"{format_pause(summary.overall_pauses.maximum)} ({summary.longest_pause_when})."
        )
        linked |= {"long_pauses"}
    worst = next((w for w in summary.worst_pause_shares if w.window_seconds == 300.0), None)
    if "pause_share" in by_code and worst is not None and _mostly_full_gcs(worst, events):
        steps.append(
            f"In the worst 5 minutes the application was stopped "
            f"{worst.share_percentage:.0f}% of the time."
        )
        linked |= {"pause_share"}
    if "log_ends" in by_code:
        steps.append(
            "The log ends in the middle of a collection. It does not say what happened next."
        )
        linked |= {"log_ends"}
    return Story(
        steps=steps,
        actions=_actions(summary, by_code),
        finding_codes=sorted(linked & by_code.keys()),
    )


def _mostly_full_gcs(worst: PauseShareWindow, events: list[GCEvent]) -> bool:
    """Whether heap-pressure Full GCs made up at least half of the time paused in ``worst``."""
    end = worst.window_start + timedelta(seconds=worst.window_seconds)
    seconds = sum(
        max(
            0.0,
            (min(e.pause_end, end) - max(e.pause_start, worst.window_start)).total_seconds(),
        )
        for e in events
        if is_heap_pressure_full_gc(e) and (worst.segment is None or e.segment == worst.segment)
    )
    return seconds >= worst.paused_seconds / 2


def _memory_steps(summary: GCSummary, by_code: dict[str, Finding]) -> list[str]:
    trend = summary.floor_trend
    steps: list[str] = []
    if trend.step_change is not None:
        step = trend.step_change
        steps.append(
            f"Memory still in use after collections jumped from "
            f"{format_size_kb(step.before.value_kb)} to {format_size_kb(step.after.value_kb)} "
            f"between {floor_when(step.before)} and {floor_when(step.after)}."
        )
    if "live_set_growing" in by_code and trend.slope_mb_per_hour is not None:
        active = trend.active_trend_floors
        first, last = active[0], active[-1]
        prefix = (
            "After that jump, memory still in use kept rising: "
            if trend.step_change is not None
            else "Memory still in use after collections kept rising: "
        )
        steps.append(
            f"{prefix}{format_size_kb(first.value_kb)} to {format_size_kb(last.value_kb)} in "
            f"{trend.span_hours:.1f} h ({format_mb_per_hour(trend.slope_mb_per_hour)})."
        )
    peak = summary.peak_post_full_old
    if "heap_occupancy" in by_code:
        if (
            peak is not None
            and peak.pct_of_capacity is not None
            and peak.pct_of_capacity > summary.thresholds.heap_warning_percentage
        ):
            steps.append(
                f"The old generation had little room left: {peak.pct_of_capacity:.0f}% was still "
                f"in use right after a Full GC ({floor_when(peak)})."
            )
        elif any(
            f.measurement == "post-Full-GC heap occupancy"
            and (f.pct_of_capacity or 0.0) > summary.thresholds.heap_warning_percentage
            for f in trend.floors
            if not f.warmup
        ):
            steps.append("Most of the heap was still in use right after a Full GC.")
        else:
            steps.append("Most of the space was still in use right after comparable collections.")
    return steps


def _full_gc_steps(summary: GCSummary, by_code: dict[str, Finding]) -> list[str]:
    count = summary.heap_full_gc_count
    text = f"The JVM ran {count} Full GC{'s' if count != 1 else ''} to make room"
    if summary.full_gc_accelerating:
        text += ", closer and closer together"
    reclaimed = summary.heap_full_gc_reclaimed_pcts
    if reclaimed:
        text += f". The last one freed {reclaimed[-1]:.0f}% of the heap in use"
    return [f"{text}."]


def _actions(summary: GCSummary, by_code: dict[str, Finding]) -> list[str]:
    major = jdk_major(summary.environment, summary.unified_log)
    inspect_text, _ = memory_inspection_advice(summary, major)
    trend = summary.floor_trend
    actions = [f"Find out what holds the memory. {inspect_text}."]
    if trend.step_change is not None and "live_set_step" in by_code:
        step = trend.step_change
        actions.append(
            f"Check the application and access logs between {floor_when(step.before)} and "
            f"{floor_when(step.after)} for a very large request, a batch job or a cache load."
        )
    if "live_set_growing" in by_code:
        actions.append(
            "Compare two of these snapshots taken hours apart to see what is growing. A larger "
            "heap only delays the problem if the growth does not stop."
        )
    else:
        actions.append(
            "If the application really needs this much live data, raise -Xmx. If not, fix what "
            "retains it first."
        )
    return actions


def refer_to_actions(finding: Finding, story: Story, summary: GCSummary) -> Finding:
    """The finding without the memory advice that the story's actions already give."""
    if finding.code not in story.finding_codes:
        return finding
    major = jdk_major(summary.environment, summary.unified_log)
    inspect_text, _ = memory_inspection_advice(summary, major)
    return finding.model_copy(update={"action": finding.action.replace(inspect_text, SEE_ACTIONS)})
