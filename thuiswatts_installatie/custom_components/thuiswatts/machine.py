"""Washing machines and dryers (DIR-2065): recognise them on the HA device, for every brand.

The integration reports the parts of such a machine (its state, end time, time
left, progress, program, its control and its remote-control sensor), so the
Thuiswatts app can show them. It runs one kind of command on them: start, pause
or stop, through the machine's own control in Home Assistant, and only on a
machine recognised here. Nothing else of a machine (spin, temperature,
detergent) and nothing of any other select or button.

Recognised like the app does it (app/src/home/apparaat.js in the Thuiswatts
repo): words in the device's maker, model and name, and in the ids and
translation keys of its entities. SmartThings gives translation keys such as
washer_machine_state and dryer_job_state; Miele, Home Connect, LG ThinQ and
Electrolux give names with washer, washing machine, dryer, Wasmachine, Droger.
"""

from __future__ import annotations

import re

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr, entity_registry as er

WAS = re.compile(
    r"wasmachine|wasautomaat|washer|washing|waschmaschine|waschtrockner|"
    r"lave.?linge|lavatrice|lavadora|was.?droo?g|washer.?dryer",
    re.IGNORECASE,
)
DROOG = re.compile(
    r"droger|droogtrommel|dryer|trockner|tumble|s[eèé]che.?linge|asciugatrice|secadora",
    re.IGNORECASE,
)
NIET = re.compile(
    r"dish|vaatwas|geschirr|vaisselle|lavastoviglie|afwas|oven|fridge|koelkast|"
    r"airco|air.?purifier|robot|vacuum|stofzuig",
    re.IGNORECASE,
)

# The only options a machine's select may get, and the words of its buttons.
OPTIONS = frozenset({"run", "pause", "stop"})
BUTTON = re.compile(r"(^|[._])(start|run|resume|pause|stop)", re.IGNORECASE)

# The domains a machine's parts are in (reported view only, except the control).
PART_DOMAINS = frozenset({"sensor", "select", "button", "binary_sensor"})


def kind_of(text: str) -> str | None:
    """Return 'wasmachine', 'droger' or None from a device's own words."""
    if not text:
        return None
    washer = bool(WAS.search(text))
    dryer = bool(DROOG.search(text))
    if not washer and not dryer:
        return None
    # "dishwasher" says washer too
    if NIET.search(re.sub(r"washer|washing|dryer", "", text, flags=re.IGNORECASE)):
        return None
    return "wasmachine" if washer else "droger"


def machine_devices(hass: HomeAssistant) -> dict[str, str]:
    """Return {device_id: kind} for every washing machine and dryer of this home."""
    ents = er.async_get(hass)
    devs = dr.async_get(hass)
    words: dict[str, list[str]] = {}
    for entry in ents.entities.values():
        if entry.device_id:
            words.setdefault(entry.device_id, []).extend(
                w for w in (entry.entity_id, entry.translation_key, entry.original_name, entry.platform) if w
            )
    out: dict[str, str] = {}
    for device_id, parts in words.items():
        device = devs.async_get(device_id)
        if device is None:
            continue
        text = " ".join(
            w
            for w in (
                device.manufacturer,
                device.model,
                device.name_by_user,
                device.name,
                *parts,
            )
            if isinstance(w, str)
        )
        if kind := kind_of(text):
            out[device_id] = kind
    return out


def is_control(hass: HomeAssistant, entity_id: str, machines: dict[str, str] | None = None) -> bool:
    """True for the start/pause/stop of a recognised machine: its select or buttons."""
    domain = entity_id.split(".", 1)[0]
    if domain not in ("select", "button"):
        return False
    entry = er.async_get(hass).async_get(entity_id)
    if entry is None or entry.device_id is None or entry.entity_category is not None:
        return False
    if entry.device_id not in (machines if machines is not None else machine_devices(hass)):
        return False
    state = hass.states.get(entity_id)
    if state is None:
        return False
    if domain == "select":
        return len(OPTIONS & set(state.attributes.get("options") or [])) >= 2
    words = " ".join(w for w in (entry.translation_key, entity_id.split(".", 1)[1]) if w)
    return bool(BUTTON.search(words))
