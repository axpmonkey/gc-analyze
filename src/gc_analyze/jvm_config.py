"""JVM heap and GC tuning flags from the 'CommandLine flags:' header."""

from __future__ import annotations

import re
from typing import Any

from .jvm_runs import PRINTED_FLAGS_LINE
from .models import JVMEnvironment, JVMHeapConfig


def parse_jvm_size_to_bytes(value: str, unit: str | None) -> int:
    """Convert JVM size notation to bytes.

    Args:
        value: Numeric value as string
        unit: Unit suffix (k/m/g or None for bytes)

    Returns:
        Size in bytes
    """
    num = int(value)
    if unit is None:
        return num

    unit_lower = unit.lower()
    if unit_lower == "k":
        return num * 1024
    elif unit_lower == "m":
        return num * 1024 * 1024
    elif unit_lower == "g":
        return num * 1024 * 1024 * 1024
    elif unit_lower == "t":
        return num * 1024 * 1024 * 1024 * 1024
    return num


def parse_jvm_heap_config(log_lines: list[str]) -> JVMHeapConfig | None:
    """Extract JVM heap and GC tuning arguments from CommandLine flags.

    Args:
        log_lines: Raw GC log lines

    Returns:
        JVMHeapConfig if CommandLine flags found, None otherwise
    """
    # Pattern to match CommandLine flags line
    commandline_pattern = re.compile(r"CommandLine flags:\s*(.+)")
    printed_flags_pattern = re.compile(PRINTED_FLAGS_LINE)  # -XX:+PrintCommandLineFlags

    # Heap-related flag patterns (byte values, with optional K/M/G/T suffix on echoed commands)
    byte_patterns = {
        "initial_heap_size_bytes": re.compile(r"-XX:InitialHeapSize=(\d+)([kmgtKMGT])?\b"),
        "max_heap_size_bytes": re.compile(r"-XX:MaxHeapSize=(\d+)([kmgtKMGT])?\b"),
        "new_size_bytes": re.compile(r"-XX:NewSize=(\d+)([kmgtKMGT])?\b"),
        "max_new_size_bytes": re.compile(r"-XX:MaxNewSize=(\d+)([kmgtKMGT])?\b"),
        "old_size_bytes": re.compile(r"-XX:OldSize=(\d+)([kmgtKMGT])?\b"),
        "max_ram_bytes": re.compile(r"-XX:MaxRAM=(\d+)([kmgtKMGT])?\b"),
        "soft_max_heap_size_bytes": re.compile(r"-XX:SoftMaxHeapSize=(\d+)([kmgtKMGT])?\b"),
        "metaspace_size_bytes": re.compile(r"-XX:MetaspaceSize=(\d+)([kmgtKMGT])?\b"),
        "max_metaspace_size_bytes": re.compile(r"-XX:MaxMetaspaceSize=(\d+)([kmgtKMGT])?\b"),
        "max_direct_memory_size_bytes": re.compile(r"-XX:MaxDirectMemorySize=(\d+)([kmgtKMGT])?\b"),
        "g1_heap_region_size_bytes": re.compile(r"-XX:G1HeapRegionSize=(\d+)([kmgtKMGT])?\b"),
    }

    # Integer/percentage patterns
    int_patterns = {
        "new_ratio": re.compile(r"-XX:NewRatio=(\d+)"),
        "survivor_ratio": re.compile(r"-XX:SurvivorRatio=(\d+)"),
        "initial_survivor_ratio": re.compile(r"-XX:InitialSurvivorRatio=(\d+)"),
        "target_survivor_ratio": re.compile(r"-XX:TargetSurvivorRatio=(\d+)"),
        "max_tenuring_threshold": re.compile(r"-XX:MaxTenuringThreshold=(\d+)"),
        "max_heap_free_ratio": re.compile(r"-XX:MaxHeapFreeRatio=(\d+)"),
        "min_heap_free_ratio": re.compile(r"-XX:MinHeapFreeRatio=(\d+)"),
        "parallel_gc_threads": re.compile(r"-XX:ParallelGCThreads=(\d+)"),
        "conc_gc_threads": re.compile(r"-XX:ConcGCThreads=(\d+)"),
        "max_gc_pause_millis": re.compile(r"-XX:MaxGCPauseMillis=(\d+)"),
        "gc_time_ratio": re.compile(r"-XX:GCTimeRatio=(\d+)"),
        "adaptive_size_policy_weight": re.compile(r"-XX:AdaptiveSizePolicyWeight=(\d+)"),
        "max_ram_fraction": re.compile(r"-XX:MaxRAMFraction=(\d+)"),
        "thread_stack_size_kb": re.compile(r"-XX:ThreadStackSize=(\d+)"),
        "initiating_heap_occupancy_percent": re.compile(
            r"-XX:InitiatingHeapOccupancyPercent=(\d+)"
        ),
        "g1_reserve_percent": re.compile(r"-XX:G1ReservePercent=(\d+)"),
        "g1_new_size_percent": re.compile(r"-XX:G1NewSizePercent=(\d+)"),
        "g1_max_new_size_percent": re.compile(r"-XX:G1MaxNewSizePercent=(\d+)"),
        "g1_mixed_gc_count_target": re.compile(r"-XX:G1MixedGCCountTarget=(\d+)"),
        "g1_heap_waste_percent": re.compile(r"-XX:G1HeapWastePercent=(\d+)"),
        "g1_mixed_gc_live_threshold_percent": re.compile(
            r"-XX:G1MixedGCLiveThresholdPercent=(\d+)"
        ),
        "g1_rset_updating_pause_time_percent": re.compile(
            r"-XX:G1RSetUpdatingPauseTimePercent=(\d+)"
        ),
        "g1_old_cset_region_threshold_percent": re.compile(
            r"-XX:G1OldCSetRegionThresholdPercent=(\d+)"
        ),
        "cms_initiating_occupancy_fraction": re.compile(
            r"-XX:CMSInitiatingOccupancyFraction=(\d+)"
        ),
        "cms_full_gcs_before_compaction": re.compile(r"-XX:CMSFullGCsBeforeCompaction=(\d+)"),
        "cms_wait_duration": re.compile(r"-XX:CMSWaitDuration=(\d+)"),
    }

    float_patterns = {
        "initial_ram_percentage": re.compile(r"-XX:InitialRAMPercentage=(\d+(?:\.\d+)?)"),
        "min_ram_percentage": re.compile(r"-XX:MinRAMPercentage=(\d+(?:\.\d+)?)"),
        "max_ram_percentage": re.compile(r"-XX:MaxRAMPercentage=(\d+(?:\.\d+)?)"),
    }

    bool_patterns = {
        "always_pre_touch": re.compile(r"-XX:([+-])AlwaysPreTouch\b"),
        "heap_dump_on_out_of_memory_error": re.compile(r"-XX:([+-])HeapDumpOnOutOfMemoryError\b"),
        "use_adaptive_size_policy": re.compile(r"-XX:([+-])UseAdaptiveSizePolicy\b"),
        "use_adaptive_size_policy_footprint_goal": re.compile(
            r"-XX:([+-])UseAdaptiveSizePolicyFootprintGoal\b"
        ),
        "use_cms_initiating_occupancy_only": re.compile(
            r"-XX:([+-])UseCMSInitiatingOccupancyOnly\b"
        ),
    }

    # Also support -Xms, -Xmx, -Xmn formats
    xms_pattern = re.compile(r"-Xms(\d+)([kmgtKMGT])?\b")
    xmx_pattern = re.compile(r"-Xmx(\d+)([kmgtKMGT])?\b")
    xmn_pattern = re.compile(r"-Xmn(\d+)([kmgtKMGT])?\b")

    # Search for CommandLine flags
    config_dict: dict[str, Any] = {}
    for line in log_lines:
        if match := commandline_pattern.search(line):
            flags_str = match.group(1)
        elif printed_flags_pattern.match(line):
            flags_str = line.strip()
        else:
            flags_str = None
        if flags_str is not None:
            # Parse byte-value flags
            for field, pattern in byte_patterns.items():
                if field_match := pattern.search(flags_str):
                    config_dict[field] = parse_jvm_size_to_bytes(
                        field_match.group(1), field_match.group(2)
                    )

            # Parse integer/percentage flags
            for field, pattern in int_patterns.items():
                if field_match := pattern.search(flags_str):
                    config_dict[field] = int(field_match.group(1))

            # Parse floating-point flags (HotSpot prints double flags like 75.500000)
            for field, pattern in float_patterns.items():
                if field_match := pattern.search(flags_str):
                    config_dict[field] = float(field_match.group(1))

            # Parse -Xms, -Xmx, -Xmn (convert to bytes, override if present)
            if xms := xms_pattern.search(flags_str):
                config_dict["initial_heap_size_bytes"] = parse_jvm_size_to_bytes(
                    xms.group(1), xms.group(2)
                )
            if xmx := xmx_pattern.search(flags_str):
                config_dict["max_heap_size_bytes"] = parse_jvm_size_to_bytes(
                    xmx.group(1), xmx.group(2)
                )
            if xmn := xmn_pattern.search(flags_str):
                xmn_bytes = parse_jvm_size_to_bytes(xmn.group(1), xmn.group(2))
                config_dict["new_size_bytes"] = xmn_bytes
                # -Xmn fixes both NewSize and MaxNewSize unless MaxNewSize was also given
                config_dict.setdefault("max_new_size_bytes", xmn_bytes)

            # Parse boolean flags (both +enabled and -disabled)
            for field, pattern in bool_patterns.items():
                if bool_match := pattern.search(flags_str):
                    config_dict[field] = bool_match.group(1) == "+"

            if config_dict:
                break

    # Pick up what unified startup lines state (also fills fields missing from -XX: lines).
    # The max heap is resolved separately (parse_max_heap_from_log) so its source is labelled.
    from_flags = set(config_dict)
    unified_region_size_pattern = re.compile(
        r"Heap region size:\s*(\d+)\s*(MB|KB|M|K)?", re.IGNORECASE
    )
    unified_workers_pattern = re.compile(
        r"Using\s+(\d+)\s+workers?\s+of\s+(\d+)(?:\s+for\s+(?P<role>\S+))?"
    )
    concurrent_worker_roles = frozenset({"marking", "rebuild", "concurrent"})

    for line in log_lines:
        if "g1_heap_region_size_bytes" not in from_flags and (
            match := unified_region_size_pattern.search(line)
        ):
            size_value = int(match.group(1))
            unit = (match.group(2) or "M").upper()
            multiplier = 1024 if unit in ("KB", "K") else 1024 * 1024
            config_dict["g1_heap_region_size_bytes"] = size_value * multiplier
        if match := unified_workers_pattern.search(line):
            role = (match.group("role") or "").lower()
            if role in concurrent_worker_roles:
                if "conc_gc_threads" not in config_dict:
                    config_dict["conc_gc_threads"] = int(match.group(2))
            elif "parallel_gc_threads" not in config_dict:
                config_dict["parallel_gc_threads"] = int(match.group(2))
        if "[gc,init" in line or "Heap " in line or "Workers:" in line:
            # JDK 17+ prints the sizing the JVM settled on, whatever flags produced it
            for pattern, field in _INIT_SIZES:
                if field not in config_dict and (match := pattern.search(line)):
                    config_dict[field] = int(
                        float(match.group("value").replace(",", "."))
                        * _UNIT_BYTES[match.group("unit")]
                    )
            for pattern, field in _INIT_COUNTS:
                if field not in config_dict and (match := pattern.search(line)):
                    config_dict[field] = int(match.group("count"))

    if config_dict:
        return JVMHeapConfig(**config_dict)

    return None


# Unified logging startup lines that state the maximum heap:
#   JDK 11:  "[gc,heap,coops] Heap address: 0x0000000740000000, size: 3072 MB, ..."
#   JDK 17+: "[gc,init] Heap Max Capacity: 3G"
_UNIFIED_MAX_HEAP = (
    re.compile(r"Heap Max Capacity:\s+(?P<value>\d+(?:[.,]\d+)?)(?P<unit>[KMGT]?)B?\b"),
    re.compile(r"Heap address: 0x[0-9a-fA-F]+, size: (?P<value>\d+) (?P<unit>[KMGT]?)B\b"),
)
_UNIT_BYTES = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}


# JDK 17+ "[gc,init]" sizing and worker lines
_INIT_SIZE = r":\s+(?P<value>\d+(?:[.,]\d+)?)(?P<unit>[KMGT]?)B?\b"
_INIT_SIZES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"Heap Min Capacity" + _INIT_SIZE), "min_heap_size_bytes"),
    (re.compile(r"Heap Initial Capacity" + _INIT_SIZE), "initial_heap_size_bytes"),
)
_INIT_COUNTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:\]|^)\s*Parallel Workers: (?P<count>\d+)"), "parallel_gc_threads"),
    (re.compile(r"(?:\]|^)\s*Concurrent Workers: (?P<count>\d+)"), "conc_gc_threads"),
)


def parse_max_heap_from_log(log_lines: list[str]) -> int | None:
    """Max heap in bytes from unified-logging startup lines, if present."""
    for line in log_lines[:400]:
        if "Heap" not in line:
            continue
        for pattern in _UNIFIED_MAX_HEAP:
            if match := pattern.search(line):
                return int(
                    float(match.group("value").replace(",", ".")) * _UNIT_BYTES[match.group("unit")]
                )
    return None


_SIZE_ARG = re.compile(r"^(?P<value>\d+(?:\.\d+)?)\s*(?P<unit>[kmgtKMGT]?)[bB]?$")


def parse_size_argument(text: str) -> int:
    """Parse a positive size like "4g", "3072m", "4294967296" into bytes."""
    match = _SIZE_ARG.match(text.strip())
    if match is None:
        raise ValueError(f"not a size: {text!r} (use e.g. 4g, 3072m)")
    size_bytes = int(float(match.group("value")) * _UNIT_BYTES[match.group("unit").upper()])
    if size_bytes < 1024:
        raise ValueError(f"size must be at least 1 KiB: {text!r}")
    return size_bytes


# Java 8 header:
#   "OpenJDK 64-Bit Server VM (25.202-b08) for linux-amd64 JRE (1.8.0_202-b08), built on ..."
#   "Memory: 4k page, physical 16000000k(8000000k free), swap 2000000k(2000000k free)"
_LEGACY_VERSION = re.compile(
    r"^(?P<vm>.*\bVM) \((?P<build>[^)]+)\) for (?P<platform>\S+) JRE \((?P<jre>[^)]+)\)"
)
_LEGACY_MEMORY = re.compile(
    r"^Memory: \d+k page, physical (?P<physical>\d+)k\((?P<free>\d+)k free\)"
    r"(?:, swap (?P<swap>\d+)k\((?P<swap_free>\d+)k free\))?"
)
# JDK 17+ "[gc,init]" lines
_INIT_VERSION = re.compile(r"\] Version: (?P<version>.+?)\s*$")
_INIT_CPUS = re.compile(r"\] CPUs: (?P<total>\d+) total, (?P<available>\d+) available")
_INIT_MEMORY = re.compile(r"\] Memory: (?P<value>\d+)(?P<unit>[KMGT])\b")
_INIT_LARGE_PAGES = re.compile(r"\] Large Page Support: (?P<value>.+?)\s*$")
_INIT_PRE_TOUCH = re.compile(r"\] Pre-touch: (?P<value>.+?)\s*$")
ENVIRONMENT_HEADER_LINES = 400


def parse_jvm_environment(log_lines: list[str]) -> JVMEnvironment | None:
    """JVM version and host memory/CPU facts from the log header, if it has any."""
    found: dict[str, Any] = {}
    for line in log_lines[:ENVIRONMENT_HEADER_LINES]:
        if match := _LEGACY_VERSION.match(line):
            found.setdefault(
                "jvm_version",
                f"{match.group('jre')} ({match.group('vm')}, {match.group('platform')})",
            )
        elif match := _LEGACY_MEMORY.match(line):
            found.setdefault("physical_memory_kb", int(match.group("physical")))
            found.setdefault("free_memory_kb", int(match.group("free")))
            if match.group("swap") is not None:
                found.setdefault("swap_total_kb", int(match.group("swap")))
                found.setdefault("swap_free_kb", int(match.group("swap_free")))
        elif "[gc,init" in line or line.startswith("["):
            if match := _INIT_VERSION.search(line):
                found.setdefault("jvm_version", match.group("version"))
            elif match := _INIT_CPUS.search(line):
                found.setdefault("cpus_total", int(match.group("total")))
                found.setdefault("cpus_available", int(match.group("available")))
            elif match := _INIT_MEMORY.search(line):
                kb = int(match.group("value")) * _UNIT_BYTES[match.group("unit")] // 1024
                found.setdefault("physical_memory_kb", kb)
            elif match := _INIT_LARGE_PAGES.search(line):
                found.setdefault("large_pages", match.group("value"))
            elif match := _INIT_PRE_TOUCH.search(line):
                found.setdefault("pre_touch", match.group("value"))
    return JVMEnvironment(**found) if found else None
