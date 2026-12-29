"""Run a packaged gc-analyze-gui on a made-up log and check the figures it reports.

    python packaging/smoke_test.py PROGRAM OUTPUT_FOLDER

The log is generated here, so every expected figure is known. No real log is involved.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

PAUSE_COUNT = 200
SECONDS_BETWEEN_PAUSES = 30
TIME_LIMIT_SECONDS = 180


def pause_milliseconds(index: int) -> int:
    """20, 21, ... 29 ms, repeating; the last pause is 500 ms."""
    return 500 if index == PAUSE_COUNT - 1 else 20 + index % 10


def made_up_log() -> str:
    """A JDK 17 style G1 log: young pauses 30 s apart, each 600 MB -> 100 MB of 1 GB."""
    jvm_start = datetime(2026, 1, 1, tzinfo=UTC)

    def line(uptime: float, tags: str, text: str) -> str:
        stamp = (jvm_start + timedelta(seconds=uptime)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        return f"[{stamp}+0000][{uptime:.3f}s][info][{tags}] {text}"

    lines = [
        line(0.01, "gc,init", "Version: 17.0.9+9 (release)"),
        line(0.01, "gc,init", "Heap Region Size: 1M"),
        line(0.01, "gc,init", "Heap Max Capacity: 1G"),
        line(0.01, "gc", "Using G1"),
    ]
    for index in range(PAUSE_COUNT):
        ended = (index + 1) * SECONDS_BETWEEN_PAUSES
        name = f"GC({index}) Pause Young (Normal) (G1 Evacuation Pause)"
        lines += [
            line(ended, "gc,heap", f"GC({index}) Eden regions: 500->0(500)"),
            line(ended, "gc,heap", f"GC({index}) Survivor regions: 10->10(64)"),
            line(ended, "gc,heap", f"GC({index}) Old regions: 90->90"),
            line(ended, "gc,heap", f"GC({index}) Humongous regions: 0->0"),
            line(ended, "gc", f"{name} 600M->100M(1024M) {pause_milliseconds(index)}.000ms"),
        ]
    return "\n".join(lines) + "\n"


def differences(summary: dict[str, object]) -> list[str]:
    """Reported figures that are not the ones the made-up log contains."""
    pauses = [pause_milliseconds(index) / 1000 for index in range(PAUSE_COUNT)]
    heap = cast("dict[str, object]", summary["heap"])
    expected_and_reported: dict[str, tuple[float, object]] = {
        "pauses": (PAUSE_COUNT, summary["total_event_count"]),
        "time in GC pauses": (sum(pauses), summary["total_gc_time_sec"]),
        "peak heap before GC": (600 * 1024, heap["peak_before_gc_kb"]),
        "peak heap after GC": (100 * 1024, heap["peak_after_gc_kb"]),
        "max heap": (1024 * 1024, heap["max_heap_kb"]),
    }
    return [
        f"{name}: expected {expected}, reported {reported}"
        for name, (expected, reported) in expected_and_reported.items()
        if not isinstance(reported, int | float) or abs(reported - expected) > 1e-6
    ]


def main() -> int:
    program, folder = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    log = folder / "made up.log"  # the space is deliberate
    log.write_text(made_up_log(), encoding="utf-8")
    finished = subprocess.run(
        [program, "--self-check", folder, log], check=False, timeout=TIME_LIMIT_SECONDS
    )
    error = folder / "error.txt"
    if finished.returncode != 0:
        details = error.read_text(encoding="utf-8") if error.exists() else "no error text"
        print(f"The program ended with exit code {finished.returncode}: {details}")
        return 1
    picture = folder / "window.png"
    if not picture.is_file() or picture.stat().st_size == 0:
        print("The picture of the window is missing or empty")
        return 1
    markdown = folder / "report.md"
    if not markdown.is_file() or "# GC Analysis Report" not in markdown.read_text(encoding="utf-8"):
        print("The Markdown report is missing or invalid")
        return 1
    if "<svg" not in (folder / "report.html").read_text(encoding="utf-8"):
        print("The HTML report has no timeline")
        return 1
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    if wrong := differences(report["summary"]):
        print("Wrong figures:", *wrong, sep="\n  ")
        return 1
    print(f"OK: gc-analyze {report['version']} started, drew the log and reported it correctly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
