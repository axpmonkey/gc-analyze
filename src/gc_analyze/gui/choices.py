"""What can be switched on in the timeline, the presets, and the colors."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import GC_KINDS

CYCLES_KEY = "marker_cycles"
FULL_GC_KEY = "marker_full_gc"
FAILURE_KEY = "marker_failure"
CHANGE_KEY = "marker_change"
THRESHOLD_KEY = "marker_threshold"
RESTART_KEY = "marker_restart"
SAFEPOINT_KEY = "pause_safepoint"
PAUSE_KEYS: tuple[str, ...] = (*(f"pause_{kind}" for kind in GC_KINDS), SAFEPOINT_KEY)
SPACE_KEYS: tuple[str, ...] = ("young", "eden", "survivor", "old", "humongous", "metaspace")
HEAP_KEYS: tuple[str, ...] = (
    *("heap_used", "heap_after", "heap_committed", "heap_max"),
    *("floor", "floor_trend"),
)
RATE_KEYS: tuple[str, ...] = ("alloc_rate", "promo_rate")
MARKER_KEYS: tuple[str, ...] = (
    FULL_GC_KEY,
    FAILURE_KEY,
    CYCLES_KEY,
    CHANGE_KEY,
    THRESHOLD_KEY,
    RESTART_KEY,
)
SHARE_KEYS: tuple[str, ...] = ("paused_share",)

# Group title and its checkboxes, in the order shown
CHOICE_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Heap", HEAP_KEYS),
    ("Spaces", SPACE_KEYS),
    ("Pauses", PAUSE_KEYS),
    ("Rates", RATE_KEYS),
    ("Time paused", SHARE_KEYS),
    ("Overlays", MARKER_KEYS),
)
ALL_KEYS: frozenset[str] = frozenset(key for _, keys in CHOICE_GROUPS for key in keys)

OVERVIEW = "Overview"
PRESETS: dict[str, frozenset[str]] = {
    OVERVIEW: frozenset(
        {"heap_used", "heap_max", FULL_GC_KEY, FAILURE_KEY, THRESHOLD_KEY, RESTART_KEY, *PAUSE_KEYS}
    ),
    "Memory leak": frozenset(
        {
            *("heap_after", "heap_max", "floor", "floor_trend", "old", "metaspace"),
            *(FULL_GC_KEY, CHANGE_KEY, THRESHOLD_KEY, RESTART_KEY),
        }
    ),
    "Long pauses": frozenset(
        {
            *PAUSE_KEYS,
            "paused_share",
            FULL_GC_KEY,
            FAILURE_KEY,
            CYCLES_KEY,
            CHANGE_KEY,
            THRESHOLD_KEY,
            RESTART_KEY,
        }
    ),
    "Promotion & allocation": frozenset(
        {
            *("young", "survivor", "old", "alloc_rate", "promo_rate"),
            *(FULL_GC_KEY, FAILURE_KEY, RESTART_KEY),
        }
    ),
    "Everything": ALL_KEYS,
}


@dataclass(frozen=True, slots=True)
class Theme:
    """Colors for one appearance. Each series keeps its color whatever else is shown."""

    surface: str
    text: str
    muted_text: str
    grid: str
    crosshair: str
    full_gc: str
    cycle: str
    window: str  # behind the cards
    border: str
    hover: str
    stripe: str
    selection: str
    handle: str
    accent_strong: str
    warning: str
    warning_soft: str
    critical: str
    critical_soft: str
    series: dict[str, str]


def _theme(
    hues: tuple[str, str, str, str, str, str],
    *,
    violet: str,
    red: str,
    surface: str,
    text: str,
    muted_text: str,
    grid: str,
    neutrals: dict[str, str],
) -> Theme:
    blue, orange, aqua, yellow, magenta, _green = hues
    return Theme(
        surface=surface,
        text=text,
        muted_text=muted_text,
        grid=grid,
        crosshair=muted_text,
        full_gc=red,
        cycle=violet,
        **neutrals,
        series={
            "heap_used": blue,
            "heap_after": aqua,
            "heap_committed": yellow,
            "heap_max": text,
            "floor": orange,
            "floor_trend": magenta,
            **dict(zip(SPACE_KEYS, hues, strict=True)),
            "pause_Young": blue,
            "pause_Mixed": orange,
            "pause_Full": red,
            "pause_Initial Mark": magenta,
            "pause_Remark": aqua,
            "pause_Cleanup": yellow,
            SAFEPOINT_KEY: violet,
            "alloc_rate": blue,
            "promo_rate": orange,
            "paused_share": blue,
            FULL_GC_KEY: red,
            FAILURE_KEY: orange,
            CYCLES_KEY: violet,
            CHANGE_KEY: magenta,
            THRESHOLD_KEY: muted_text,
            RESTART_KEY: text,
        },
    )


LIGHT = _theme(
    ("#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17"),
    violet="#6a4ce2",
    red="#ec4647",
    surface="#ffffff",
    text="#191919",
    muted_text="#666666",
    grid="#191919",
    neutrals={
        "window": "#f4f5f7",
        "border": "#e1e4e9",
        "hover": "#ebeef2",
        "stripe": "#f8f9fb",
        "selection": "#dbe9fb",
        "handle": "#c4c9d1",
        "accent_strong": "#1b66bb",
        "warning": "#8a5a00",
        "warning_soft": "#fdf0d5",
        "critical": "#b3261e",
        "critical_soft": "#fbe4e2",
    },
)
DARK = _theme(
    ("#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23"),
    violet="#9887ef",
    red="#eb6263",
    surface="#191919",
    text="#efefef",
    muted_text="#9c9c9c",
    grid="#efefef",
    neutrals={
        "window": "#0f1012",
        "border": "#303237",
        "hover": "#26282c",
        "stripe": "#1d1e20",
        "selection": "#23405f",
        "handle": "#45484f",
        "accent_strong": "#2673c7",
        "warning": "#f0b429",
        "warning_soft": "#3a2e10",
        "critical": "#ff8a80",
        "critical_soft": "#421c1a",
    },
)

# Pause kinds also differ by shape, so they can be told apart without color
PAUSE_SYMBOLS: dict[str, str] = {
    "pause_Young": "o",
    "pause_Mixed": "t1",
    "pause_Full": "d",
    "pause_Initial Mark": "p",
    "pause_Remark": "s",
    "pause_Cleanup": "+",
    SAFEPOINT_KEY: "x",
}
