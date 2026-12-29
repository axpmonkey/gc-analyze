"""Typer command-line interface."""

from __future__ import annotations

import cProfile
import math
import pstats
import sys
from collections.abc import Generator
from contextlib import contextmanager
from io import StringIO
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape as escape_markup
from typer.core import TyperGroup

from . import __version__
from .atomic import write_text_atomic
from .export import ExportError, export_events
from .jvm_config import parse_size_argument
from .models import DiagnosticThresholds
from .outputs import EXIT_CANNOT_ANALYZE, build_report, exit_code
from .pipeline import NoEventsError, parse_time_option, run_analysis
from .report import GC_ANALYZE_THEME, TerminalView, console, render_rich

TERMINAL_VIEWS: dict[str, TerminalView] = {
    "triage": "triage",
    "all": "all",
    "summary": "summary",
    "findings": "findings",
    "latency": "latency",
    "memory": "memory",
    "config": "config",
}

# Status messages when the report itself is written to stdout (--json -, --brief): kept off
# stdout so the report can be piped
status_console = Console(theme=GC_ANALYZE_THEME, stderr=True)

__all__ = ["app", "exit_code"]


@contextmanager
def _cannot_analyze_on_usage_error() -> Generator[None]:
    try:
        yield
    except typer.TyperException as exc:
        exc.exit_code = EXIT_CANNOT_ANALYZE
        raise


class CommandLineErrorsCannotAnalyze(TyperGroup):
    """Command-line errors exit with EXIT_CANNOT_ANALYZE.

    Typer's own code for a usage error is 2, which here means critical findings.
    """

    def make_context(self, *args: Any, **kwargs: Any) -> Any:
        with _cannot_analyze_on_usage_error():
            return super().make_context(*args, **kwargs)

    def invoke(self, *args: Any, **kwargs: Any) -> Any:
        with _cannot_analyze_on_usage_error():
            return super().invoke(*args, **kwargs)


app = typer.Typer(
    cls=CommandLineErrorsCannotAnalyze,
    name="gc-analyze",
    help="JVM GC log analyzer: G1, Parallel, CMS and Serial; Java 8 and unified (JDK 9+) logs",
    add_completion=False,
    rich_markup_mode="rich",
)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"gc-analyze {__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = False,
) -> None:
    """JVM GC log analyzer CLI."""
    _ = version


@app.command()
def analyze(
    log_files: Annotated[
        list[Path],
        typer.Argument(
            help="GC log file(s). Rotated files (gc.log.0, gc.log.1, ...) are ordered by time.",
            exists=True,
            file_okay=True,
            dir_okay=False,
            readable=True,
        ),
    ],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the report as Markdown to this file"),
    ] = None,
    brief: Annotated[
        bool,
        typer.Option(
            "--brief",
            help="Case-file summary (<= ~5 KB Markdown): to --output, or stdout without it",
        ),
    ] = False,
    json_output: Annotated[
        Path | None,
        typer.Option(
            "--json",
            help="Write the report as JSON to this file ('-' for stdout, without the "
            "terminal report)",
        ),
    ] = None,
    html_output: Annotated[
        Path | None,
        typer.Option(
            "--html", help="Write the report as one web page, with a timeline, to this file"
        ),
    ] = None,
    hide_log_names: Annotated[
        bool,
        typer.Option(
            "--hide-log-names", help='With --html: write "log 1" instead of the log file name'
        ),
    ] = False,
    export_events_path: Annotated[
        Path | None,
        typer.Option(
            "--export-events",
            help="Write one JSON line per GC pause (shared events.jsonl format)",
        ),
    ] = None,
    host: Annotated[
        str | None, typer.Option("--host", help="Host name to put in exported events")
    ] = None,
    start: Annotated[
        str | None,
        typer.Option("--start", help="Analyze from this time (ISO 8601; log's offset if none)"),
    ] = None,
    end: Annotated[
        str | None,
        typer.Option("--end", help="Analyze up to this time (ISO 8601; log's offset if none)"),
    ] = None,
    segment: Annotated[
        str,
        typer.Option(
            "--segment", help="JVM run to analyze when the input spans restarts: latest, all, or N"
        ),
    ] = "latest",
    jvm_start: Annotated[
        str | None,
        typer.Option(
            "--jvm-start",
            help=(
                "JVM start time (ISO 8601 with offset, e.g. 2026-11-10T14:00:00-05:00) to turn "
                "uptime into wall-clock time for logs without datestamps"
            ),
        ),
    ] = None,
    max_heap: Annotated[
        str | None,
        typer.Option("--max-heap", help="Max heap (-Xmx) when the log doesn't state it, e.g. 4g"),
    ] = None,
    min_rate_window: Annotated[
        float,
        typer.Option(
            "--min-rate-window",
            help="Minutes of log needed before per-hour rates and rate warnings are shown",
            min=0.0,
        ),
    ] = 60.0,
    full_gc_streak: Annotated[
        int,
        typer.Option(
            "--full-gc-streak",
            help="Heap-pressure Full GCs within 5 minutes that make a streak finding",
            min=2,
        ),
    ] = 3,
    heap_warning: Annotated[
        float,
        typer.Option(
            "--heap-warning",
            help="Occupancy % right after a Full GC (or comparable collection) that warns",
            min=0.0,
            max=100.0,
        ),
    ] = 80.0,
    heap_critical: Annotated[
        float,
        typer.Option(
            "--heap-critical",
            help="Occupancy % right after a Full GC (or comparable collection) that is critical",
            min=0.0,
            max=100.0,
        ),
    ] = 95.0,
    workload: Annotated[
        str,
        typer.Option(
            "--workload",
            help="Pause policy (server, batch, low-latency, web or batch-sensitive)",
        ),
    ] = "server",
    p99_warning: Annotated[
        float | None, typer.Option("--p99-warning-ms", help="P99 warning in milliseconds")
    ] = None,
    p99_critical: Annotated[
        float | None, typer.Option("--p99-critical-ms", help="P99 critical in milliseconds")
    ] = None,
    pause_warning: Annotated[
        float | None,
        typer.Option("--pause-warning-ms", help="Single pause warning in milliseconds"),
    ] = None,
    pause_critical: Annotated[
        float | None,
        typer.Option("--pause-critical-ms", help="Single pause critical in milliseconds"),
    ] = None,
    overhead_warning: Annotated[
        float | None, typer.Option("--overhead-warning", max=100, help="Pause share warning (%)")
    ] = None,
    overhead_critical: Annotated[
        float | None, typer.Option("--overhead-critical", max=100, help="Pause share critical (%)")
    ] = None,
    full: Annotated[
        bool,
        typer.Option(
            "--full",
            help="Show every detail table and appendix in the terminal (default is triage view)",
        ),
    ] = False,
    section: Annotated[
        str,
        typer.Option(
            "--section",
            help=(
                "Terminal chapter to show: triage, all, summary, findings, latency, memory, config"
            ),
        ),
    ] = "triage",
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show parsing details")] = False,
    profile: Annotated[bool, typer.Option("--profile", help="Show profiling statistics")] = False,
    profile_output: Annotated[
        Path | None, typer.Option("--profile-output", help="Save profiling data to this file")
    ] = None,
) -> None:
    """Analyze JVM GC log file(s).

    Exit codes: 0 = OK, 1 = warning findings or incomplete parse, 2 = critical findings,
    3 = could not analyze (usage error, unreadable or unsupported log, failed output).
    """
    if hide_log_names and html_output is None:
        raise typer.BadParameter("--hide-log-names applies to --html, which is missing")
    if profile_output is not None and not profile:
        raise typer.BadParameter("--profile-output requires --profile")
    json_to_stdout = json_output is not None and str(json_output) == "-"
    if json_to_stdout and brief and output is None:
        raise typer.BadParameter(
            "--json - and --brief both write to stdout; pass --output for --brief"
        )
    if section not in TERMINAL_VIEWS:
        raise typer.BadParameter(
            f"--section must be one of {', '.join(TERMINAL_VIEWS)}. Received {section!r}"
        )
    input_resolved = {path.resolve() for path in log_files}
    output_targets: list[tuple[str, Path]] = []
    for flag_name, target in (
        ("--output", output),
        ("--json", None if json_to_stdout else json_output),
        ("--html", html_output),
        ("--export-events", export_events_path),
        ("--profile-output", profile_output),
    ):
        if target is None:
            continue
        resolved = target.resolve()
        if resolved in input_resolved:
            raise typer.BadParameter(f"{flag_name} cannot overwrite input log file: {target}")
        if any(resolved == prior for _, prior in output_targets) and (
            not target.exists() or target.is_file()
        ):
            raise typer.BadParameter(f"{flag_name} collides with another output file: {target}")
        output_targets.append((flag_name, resolved))
    terminal_view: TerminalView = "all" if full else TERMINAL_VIEWS[section]
    profiler = cProfile.Profile() if profile else None

    try:
        jvm_start_dt = parse_time_option(jvm_start, "--jvm-start", None)
        max_heap_bytes = parse_size_argument(max_heap) if max_heap is not None else None
        policy = DiagnosticThresholds.for_workload(workload)
        overrides: dict[str, float] = {}
        for field, warning, critical, scale in (
            ("pause_{}_seconds", p99_warning, p99_critical, 1000),
            ("longest_pause_{}_seconds", pause_warning, pause_critical, 1000),
            ("gc_overhead_{}_percentage", overhead_warning, overhead_critical, 1),
        ):
            for key, value in (("warning", warning), ("critical", critical)):
                if value is not None:
                    if not math.isfinite(value) or value <= 0:
                        raise ValueError("Pause and overhead limits must be finite and positive")
                    overrides[field.format(key)] = value / scale
        for option_name, value in (
            ("--min-rate-window", min_rate_window),
            ("--heap-warning", heap_warning),
            ("--heap-critical", heap_critical),
        ):
            if not math.isfinite(value):
                raise ValueError(f"{option_name} must be finite")
        thresholds = policy.model_copy(
            update={
                **overrides,
                "heap_warning_percentage": heap_warning,
                "heap_critical_percentage": heap_critical,
                "min_rate_window_hours": min_rate_window / 60,
                "full_gc_streak_count": full_gc_streak,
            }
        )
        for name, lower, upper in (
            (
                "Heap occupancy",
                thresholds.heap_warning_percentage,
                thresholds.heap_critical_percentage,
            ),
            ("P99", thresholds.pause_warning_seconds, thresholds.pause_critical_seconds),
            (
                "Single pause",
                thresholds.longest_pause_warning_seconds,
                thresholds.longest_pause_critical_seconds,
            ),
            (
                "Overhead",
                thresholds.gc_overhead_warning_percentage,
                thresholds.gc_overhead_critical_percentage,
            ),
        ):
            if lower >= upper:
                raise ValueError(f"{name} warning limit must be below the critical limit")
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    if profiler:
        profiler.enable()
    try:
        try:
            result = run_analysis(
                log_files,
                thresholds=thresholds,
                jvm_start=jvm_start_dt,
                max_heap_bytes=max_heap_bytes,
                segment=segment,
                start=start,
                end=end,
            )
        except NoEventsError as exc:
            status_console.print(f"[critical]ERROR: {escape_markup(str(exc))}[/critical]")
            status_console.print(
                f"[critical]{exc.coverage.candidate_lines} GC event lines found, "
                f"{exc.coverage.parsed_candidate_lines} parsed.[/critical]"
            )
            for sample in exc.coverage.unparsed_samples:
                status_console.print(f"  Unparsed sample {sample}", markup=False, highlight=False)
            sys.exit(EXIT_CANNOT_ANALYZE)
        report_on_stdout = json_to_stdout or (brief and output is None)
        notify = status_console if report_on_stdout else console
        if verbose:
            for f in result.files:
                notify.print(
                    f"[info]{escape_markup(str(f.path))}: {escape_markup(f.parser.gc_type_name)} "
                    f"({escape_markup(f.parser.log_family)}), "
                    f"{f.total_lines} lines, {len(f.events)} pauses[/info]"
                )
        summary = result.summary
        report = build_report(result)

        if json_to_stdout:
            sys.stdout.write(report.json())
        elif brief and output is None:
            sys.stdout.write(report.markdown(brief=True))
        else:
            limits: list[str] = list(summary.observation_limits)
            if not summary.heap.max_heap_known and len(summary.max_heap_by_segment) <= 1:
                limits.append("max heap unavailable")
            if summary.safepoint_stats is None:
                limits.append("no safepoint timing")
            if summary.cpu_stats is None:
                limits.append("no CPU timing")
            render_rich(
                report.sections,
                kpi_cards=report.kpi_cards,
                full=full,
                view=terminal_view,
                data_limits=limits,
            )
        if output is not None:
            write_text_atomic(output, report.markdown(brief=brief))
            notify.print(f"\n[success]✓ Summary exported to {escape_markup(str(output))}[/success]")
        if json_output is not None and not json_to_stdout:
            write_text_atomic(json_output, report.json())
            notify.print(
                f"[success]✓ JSON report written to {escape_markup(str(json_output))}[/success]"
            )
        if html_output is not None:
            write_text_atomic(html_output, report.html(hide_log_names=hide_log_names))
            notify.print(
                f"[success]✓ HTML report written to {escape_markup(str(html_output))}[/success]"
            )
        if export_events_path is not None:
            max_heap_kb = summary.heap.max_heap_kb if summary.heap.max_heap_known else None
            written = export_events(
                result.events,
                export_events_path,
                host=host,
                max_heap_kb=max_heap_kb,
                max_heap_by_segment=summary.max_heap_by_segment,
            )
            notify.print(
                f"[success]✓ {written} events exported to "
                f"{escape_markup(str(export_events_path))}[/success]"
            )

        if profiler:
            profiler.disable()
            if profile_output:
                profiler.dump_stats(str(profile_output))
                notify.print(
                    f"\n[info]Profiling data saved to {escape_markup(str(profile_output))}[/info]"
                )
            stream = StringIO()
            stats = pstats.Stats(profiler, stream=stream)
            stats.strip_dirs().sort_stats("cumulative").print_stats(20)
            notify.print(stream.getvalue(), markup=False, highlight=False)

        code = report.exit_code
        if code:
            sys.exit(code)

    except (ValueError, ExportError, OSError) as exc:  # OSError: a log or output file
        status_console.print(f"[critical]ERROR: {escape_markup(str(exc))}[/critical]")
        sys.exit(EXIT_CANNOT_ANALYZE)
    finally:
        if profiler:
            profiler.disable()


@app.command()
def version() -> None:
    """Display version."""
    console.print(f"gc-analyze {__version__}")


if __name__ == "__main__":
    app()
