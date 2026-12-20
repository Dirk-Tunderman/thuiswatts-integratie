"""What an Eufy device is, from its device type number (mega-yfue eufy-sdk src/model/device-types.ts and classify.ts,
read only, DIR-2207). Only for showing it: whatever it is, nothing in this package operates it."""

from __future__ import annotations

from typing import Any

HOMEBASE = frozenset({0, 18, 25, 27, 28, 300})
DEURBEL = frozenset({5, 7, 16, 91, 93, 94, 95, 96, 203})  # 203: the T85V0 video doorbell with a lock: shown as a doorbell
SLOT = frozenset({50, 51, 52, 53, 54, 55, 56, 57, 58, 180, 184, 189, 201, 202, 209, 140, 141, 142, 143})
ALARM = frozenset({11, 21, 123})  # keypad and sirens: shown, never operated
SENSOR = frozenset({2, 10, 20, 22, 126, 127})  # entry, motion, water, smoke: 1101 is no percentage on them
# mains-powered cameras report a fixed 100 for battery: no battery for them
NETSTROOM = ("T8425", "T8419", "T8410", "T84A1", "T8423", "T8E00", "T8P00", "T8P10", "T8416")
BATTERIJ_PARAM = 1101


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def soort_van(device_type: Any, model: Any = None) -> str:
    """Every device on the account gets a kind; one we cannot place is "onbekend" (shown with its name and type)."""
    t = _int(device_type)
    m = str(model or "").upper()
    if m.startswith(("T2", "T1")):
        return "stofzuiger"  # Eufy's robot vacuums share the account (category eufy_home)
    if t in HOMEBASE:
        return "homebase"
    if t in DEURBEL:
        return "deurbel"
    if t in SLOT:
        return "slot"
    if t in ALARM:
        return "alarm"
    if t in SENSOR:
        return "sensor"
    if m.startswith(("T8L", "T87")):
        return "onbekend"  # lights, displays, trackers: not placed yet, still shown
    if t is not None and (0 <= t <= 210 or 300 <= t <= 301 or 10000 <= t <= 10100):
        return "camera"
    return "onbekend"


def batterij(raw: dict[str, Any], soort: str) -> int | None:
    """Param 1101 as a percentage, only where it is one (not a mains camera, not a sensor, not a HomeBase)."""
    if soort in ("homebase", "onbekend", "alarm", "sensor"):
        return None
    model = str(raw.get("device_model") or "").upper()
    if model.startswith(NETSTROOM):
        return None
    for p in raw.get("params") or []:
        if isinstance(p, dict) and _int(p.get("param_type")) == BATTERIJ_PARAM:
            v = _int(p.get("param_value"))
            return v if v is not None and 0 <= v <= 100 else None
    return None


def laatst_gezien(raw: dict[str, Any]) -> int | None:
    """The newest update_time of the device's params (unix seconds): the only sign of life the cloud gives."""
    tijden = [_int(p.get("update_time")) for p in raw.get("params") or [] if isinstance(p, dict)]
    tijden = [t for t in tijden if t]
    return max(tijden) if tijden else None
