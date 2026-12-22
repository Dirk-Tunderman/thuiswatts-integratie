"""A car's state from the Uconnect answers, only what the app shows (DIR-2250). Pure: no HA, no network.

Never passed on: the VIN (only a short hash as an id), the nickname (it may be the number plate), the location, doors,
windows, engine or anything that could be operated.
"""

from __future__ import annotations

import hashlib
import math
import re
import time
from typing import Any

EENHEDEN = {"km": "km", "mi": "mi"}


def _pak(d: Any, *pad: str) -> Any:
    for k in pad:
        d = d.get(k) if isinstance(d, dict) else None
    return None if d == "null" else d


def _getal(d: Any, *pad: str) -> float | None:
    v = _pak(d, *pad)
    if isinstance(v, bool) or v is None:
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) and f >= 0 else None  # -1 means "not available"


def _ja(d: Any, *pad: str) -> bool | None:
    v = _pak(d, *pad)
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.lower() in ("true", "false"):
        return v.lower() == "true"
    return None


def _afstand(d: Any, *pad: str) -> dict[str, Any] | None:
    w = _getal(d, *pad, "value")
    eenheid = EENHEDEN.get(str(_pak(d, *pad, "unit") or "").lower())
    return {"waarde": round(w), "eenheid": eenheid} if w is not None and eenheid else None


def _pct(v: float | None) -> int | None:
    return round(v) if v is not None and v <= 100 else None


def auto_id(vin: str) -> str:
    return hashlib.sha256(vin.encode()).hexdigest()[:12]


def heeft(voertuig: Any, dienst: str) -> bool:
    for s in (voertuig.get("services") if isinstance(voertuig, dict) else None) or []:
        if isinstance(s, dict) and s.get("service") == dienst:
            return str(s.get("serviceEnabled")).lower() == "true"
    return False


def _naam(voertuig: dict[str, Any]) -> str:
    """The car's model as Jeep calls it ("Compass 4xe"), never the nickname."""
    for veld in ("modelDescription", "model"):
        v = voertuig.get(veld)
        if isinstance(v, str) and v.strip():
            return re.sub(r"[^\w .+/-]", "", v).strip()[:40] or "Jeep"
    return "Jeep"


def _tijd(ms: Any) -> str | None:
    try:
        t = float(ms) / 1000
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)) if t > 0 else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def auto(voertuig: dict[str, Any], status: dict[str, Any]) -> dict[str, Any]:
    """One car for the report: every value only when the car gives it. `t` is the time of the state itself."""
    vi, ev = _pak(status, "vehicleInfo"), _pak(status, "evInfo")
    batt = _pak(ev, "battery")
    jaar = _getal(voertuig, "year")
    uit: dict[str, Any] = {"id": auto_id(voertuig["vin"]), "naam": _naam(voertuig)}
    if jaar and 1990 < jaar < 2100:
        uit["jaar"] = int(jaar)
    laadstand = _pak(batt, "chargingStatus")
    laadt = str(laadstand).upper() == "CHARGING" if isinstance(laadstand, str) and laadstand.upper() not in ("", "NA") else None
    waarden = {
        "accu": _pct(_getal(batt, "stateOfCharge")),
        "bereik": _afstand(batt, "distanceToEmpty"),
        "laadt": laadt,
        "stekker": _ja(batt, "plugInStatus"),
        "brandstof": _pct(_getal(vi, "fuel", "fuelAmountLevel")),
        "bereik_brandstof": _afstand(vi, "fuel", "distanceToEmpty"),
        "km": _afstand(vi, "odometer", "odometer"),
    }
    if waarden["bereik_brandstof"] is None and waarden["bereik"] is not None:
        gas = _getal(batt, "gasRange")
        if gas is not None:
            waarden["bereik_brandstof"] = {"waarde": round(gas), "eenheid": waarden["bereik"]["eenheid"]}
    if laadt:
        niveau = str(_pak(batt, "chargingLevel") or "").upper()
        veld = {"LEVEL_1": "timeToFullyChargeL1", "LEVEL_3": "timeToFullyChargeL3"}.get(niveau, "timeToFullyChargeL2")
        minuten = _getal(batt, veld)
        if minuten and minuten < 7 * 24 * 60:  # minutes, as the reference project reads it (not measured on a car)
            waarden["vol_min"] = round(minuten)
    uit.update({k: v for k, v in waarden.items() if v is not None})
    tijden = [t for t in (_getal(status, "timestamp"), _getal(ev, "timestamp")) if t]
    if tijden and (t := _tijd(max(tijden))):
        uit["t"] = t
    return uit
