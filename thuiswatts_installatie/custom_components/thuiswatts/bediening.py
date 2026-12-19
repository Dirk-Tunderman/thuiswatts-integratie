"""Control of every controllable device (DIR-2082-2, integration 0.3.0).

Which services a device has follows from what Home Assistant itself gives: the
domain, the number supported_features and a few attributes (the choices and the
limits). Never per device or brand: a new device in HA can be controlled at once.

The app and our server check the same table (app/src/home/bediening.js in the
Thuiswatts repo); here it is checked again against the state in the house,
whatever the server sends. The table is the spec of docs/techniek/bediening.md
as data: per domain, per service, the condition and the data it may carry.

Never: lock, alarm_control_panel, camera, siren, update, or any domain not in the
table; an entity on a device that also has a lock, alarm panel or camera (a
vacuum entity itself excepted: a robot vacuum often has a camera for its map);
our own entities; a scene that names a lock, alarm or camera (or a device with
one); a script that names one, targets an area, floor or label, calls another
script or an automation, or cannot be inspected at all.
"""

from __future__ import annotations

from enum import Enum
import math
import re
from typing import Any

from homeassistant.core import HomeAssistant, State
from homeassistant.helpers import entity_registry as er

from .const import DOMAIN, REFUSED_DOMAINS

# Never operated, whatever the server sends; REFUSED_DOMAINS (lock, alarm, camera) plus these two.
NEVER_DOMAINS = REFUSED_DOMAINS | frozenset({"siren", "update"})
# A script that calls one of these cannot be inspected: what it runs lives elsewhere (an old-style group
# may hold a lock or a siren, and homeassistant.turn_on on it reaches them).
OPAQUE_DOMAINS = frozenset({"script", "automation", "group"})
COMMAND_BEDIEN = "bedien"

# --- The table ----------------------------------------------------------------
# A service has one or more variants; a call is allowed when one variant's condition
# holds and the data passes it. Conditions on the service:
#   ("always",)            always there
#   ("sf", n)              supported_features & n
#   ("list", attr)         the attribute is a non-empty list
#   ("known", lo, hi)      both attributes are finite numbers
#   ("fan", "on"|"off"|"toggle")  the fan rule (see _service_there)
# Checks on a data key:
#   ("range", lo, hi)      a number; lo/hi a number or ("attr", name, default)
#   ("in", attr)           a text out of the attribute's list
#   ("choice", values)     a text out of a fixed set
#   ("bool",)              yes or no
#   ("rgb",)               [r, g, b], whole numbers 0..255
# A key may carry its own condition: ("sf", n), ("modes", {...}) (supported_color_modes
# has one of them), ("modes_besides", mode) (supported_color_modes has another than it).

ALWAYS = ("always",)


def _sf(bit: int) -> tuple[str, int]:
    return ("sf", bit)


def _attr(name: str, default: float | None = None) -> tuple[str, str, float | None]:
    return ("attr", name, default)


def _range(lo: Any, hi: Any) -> tuple[str, Any, Any]:
    return ("range", lo, hi)


def _in(attr: str) -> tuple[str, str]:
    return ("in", attr)


BOOL = ("bool",)
PCT = _range(0, 100)
TEMP = _range(_attr("min_temp"), _attr("max_temp"))
HUMIDITY = _range(_attr("min_humidity", 0), _attr("max_humidity", 100))


def V(cond: tuple, keys: dict[str, Any] | None = None, need: tuple[str, ...] = (), order: tuple[str, str] | None = None) -> dict[str, Any]:
    """One variant of a service: its condition, the keys it takes (check, key condition), the keys it needs,
    and a pair that must be low <= high."""
    return {
        "if": cond,
        "keys": {k: (v if isinstance(v, list) else [v, None]) for k, v in (keys or {}).items()},
        "need": frozenset(need),
        "order": order,
    }


def K(check: tuple, cond: tuple | None = None) -> list:
    """A data key with its own condition."""
    return [check, cond]


def _plain_services(cond: tuple, *services: str) -> dict[str, tuple]:
    return {s: (V(cond),) for s in services}


def _bits(pairs: dict[str, int]) -> dict[str, tuple]:
    return {s: (V(_sf(bit)),) for s, bit in pairs.items()}


_ON_OFF_TOGGLE = _plain_services(ALWAYS, "turn_on", "turn_off", "toggle")

TABLE: dict[str, dict[str, tuple[dict[str, Any], ...]]] = {
    "light": {
        "turn_on": (V(ALWAYS, {
            "brightness_pct": K(_range(1, 100), ("modes_besides", "onoff")),
            "color_temp_kelvin": K(_range(_attr("min_color_temp_kelvin"), _attr("max_color_temp_kelvin")), ("modes", frozenset({"color_temp"}))),
            "rgb_color": K(("rgb",), ("modes", frozenset({"hs", "xy", "rgb", "rgbw", "rgbww"}))),
            "effect": K(_in("effect_list"), _sf(4)),
        }),),
        "turn_off": (V(ALWAYS),),
        "toggle": (V(ALWAYS),),
    },
    "switch": dict(_ON_OFF_TOGGLE),
    "input_boolean": dict(_ON_OFF_TOGGLE),
    "fan": {
        "turn_on": (V(("fan", "on")),),
        "turn_off": (V(("fan", "off")),),
        "toggle": (V(("fan", "toggle")),),
        "set_percentage": (V(_sf(1), {"percentage": PCT}, need=("percentage",)),),
        "oscillate": (V(_sf(2), {"oscillating": BOOL}, need=("oscillating",)),),
        "set_direction": (V(_sf(4), {"direction": ("choice", frozenset({"forward", "reverse"}))}, need=("direction",)),),
        "set_preset_mode": (V(_sf(8), {"preset_mode": _in("preset_modes")}, need=("preset_mode",)),),
    },
    "climate": {
        "turn_on": (V(_sf(256)),),
        "turn_off": (V(_sf(128)),),
        "set_hvac_mode": (V(("list", "hvac_modes"), {"hvac_mode": _in("hvac_modes")}, need=("hvac_mode",)),),
        "set_temperature": (
            V(_sf(1), {"temperature": TEMP}, need=("temperature",)),
            V(_sf(2), {"target_temp_low": TEMP, "target_temp_high": TEMP},
              need=("target_temp_low", "target_temp_high"), order=("target_temp_low", "target_temp_high")),
        ),
        "set_humidity": (V(_sf(4), {"humidity": HUMIDITY}, need=("humidity",)),),
        "set_fan_mode": (V(_sf(8), {"fan_mode": _in("fan_modes")}, need=("fan_mode",)),),
        "set_preset_mode": (V(_sf(16), {"preset_mode": _in("preset_modes")}, need=("preset_mode",)),),
        "set_swing_mode": (V(_sf(32), {"swing_mode": _in("swing_modes")}, need=("swing_mode",)),),
    },
    "cover": {
        **_bits({"open_cover": 1, "close_cover": 2, "stop_cover": 8,
                 "open_cover_tilt": 16, "close_cover_tilt": 32, "stop_cover_tilt": 64}),
        "set_cover_position": (V(_sf(4), {"position": PCT}, need=("position",)),),
        "set_cover_tilt_position": (V(_sf(128), {"tilt_position": PCT}, need=("tilt_position",)),),
    },
    "valve": {
        **_bits({"open_valve": 1, "close_valve": 2, "stop_valve": 8}),
        "set_valve_position": (V(_sf(4), {"position": PCT}, need=("position",)),),
    },
    "media_player": {
        **_bits({"turn_on": 128, "turn_off": 256, "media_play": 16384, "media_pause": 1, "media_stop": 4096,
                 "media_previous_track": 16, "media_next_track": 32, "volume_up": 1024, "volume_down": 1024}),
        "volume_set": (V(_sf(4), {"volume_level": _range(0, 1)}, need=("volume_level",)),),
        "volume_mute": (V(_sf(8), {"is_volume_muted": BOOL}, need=("is_volume_muted",)),),
        "select_source": (V(_sf(2048), {"source": _in("source_list")}, need=("source",)),),
        "select_sound_mode": (V(_sf(65536), {"sound_mode": _in("sound_mode_list")}, need=("sound_mode",)),),
        "shuffle_set": (V(_sf(32768), {"shuffle": BOOL}, need=("shuffle",)),),
        "repeat_set": (V(_sf(262144), {"repeat": ("choice", frozenset({"off", "all", "one"}))}, need=("repeat",)),),
    },
    "vacuum": {
        **_bits({"start": 8192, "pause": 4, "stop": 8, "return_to_base": 16, "locate": 512, "clean_spot": 1024}),
        "set_fan_speed": (V(_sf(32), {"fan_speed": _in("fan_speed_list")}, need=("fan_speed",)),),
    },
    "lawn_mower": _bits({"start_mowing": 1, "pause": 2, "dock": 4}),
    "humidifier": {
        **_ON_OFF_TOGGLE,
        "set_humidity": (V(ALWAYS, {"humidity": HUMIDITY}, need=("humidity",)),),
        "set_mode": (V(_sf(1), {"mode": _in("available_modes")}, need=("mode",)),),
    },
    "water_heater": {
        **_bits({"turn_on": 8, "turn_off": 8}),
        "set_temperature": (V(_sf(1), {"temperature": TEMP}, need=("temperature",)),),
        "set_operation_mode": (V(_sf(2), {"operation_mode": _in("operation_list")}, need=("operation_mode",)),),
        "set_away_mode": (V(_sf(4), {"away_mode": BOOL}, need=("away_mode",)),),
    },
    "select": {"select_option": (V(("list", "options"), {"option": _in("options")}, need=("option",)),)},
    "input_select": {"select_option": (V(("list", "options"), {"option": _in("options")}, need=("option",)),)},
    "number": {"set_value": (V(("known", "min", "max"), {"value": _range(_attr("min"), _attr("max"))}, need=("value",)),)},
    "input_number": {"set_value": (V(("known", "min", "max"), {"value": _range(_attr("min"), _attr("max"))}, need=("value",)),)},
    "button": {"press": (V(ALWAYS),)},
    "input_button": {"press": (V(ALWAYS),)},
    "scene": {"turn_on": (V(ALWAYS),)},
    "script": {"turn_on": (V(ALWAYS),)},
}
TABLE_DOMAINS = frozenset(TABLE)

# --- Checking -----------------------------------------------------------------


def _finite(value: Any) -> bool:
    """A plain finite number: never a bool, NaN or infinity."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _features(state: State) -> int:
    sf = state.attributes.get("supported_features")
    return int(sf) if isinstance(sf, int) and not isinstance(sf, bool) else 0


def _texts(value: Any) -> list[str]:
    """The texts of a list attribute (enums as their value); [] when it is no list."""
    if not isinstance(value, (list, tuple, set, frozenset)):
        return []
    return [str(v.value) if isinstance(v, Enum) else v for v in value if isinstance(v, (str, Enum))]


def _bound(spec: Any, attrs: Any) -> float | None:
    if isinstance(spec, tuple) and spec and spec[0] == "attr":
        value = attrs.get(spec[1], spec[2])
        if value is None:
            value = spec[2]
        return value if _finite(value) else None
    return spec if _finite(spec) else None


def _cond_holds(cond: tuple | None, state: State) -> bool:
    if cond is None or cond[0] == "always":
        return True
    attrs = state.attributes
    kind = cond[0]
    if kind == "sf":
        return bool(_features(state) & cond[1])
    if kind == "list":
        return bool(_texts(attrs.get(cond[1])))
    if kind == "known":
        return _finite(attrs.get(cond[1])) and _finite(attrs.get(cond[2]))
    if kind == "modes":
        return bool(set(_texts(attrs.get("supported_color_modes"))) & cond[1])
    if kind == "modes_besides":
        return bool(set(_texts(attrs.get("supported_color_modes"))) - {cond[1]})
    if kind == "fan":
        sf = _features(state)
        neither = not sf & (16 | 32)
        on, off = bool(sf & 32) or neither, bool(sf & 16) or neither
        return {"on": on, "off": off, "toggle": on and off}[cond[1]]
    return False


def _check_value(check: tuple, value: Any, attrs: Any) -> str | None:
    kind = check[0]
    if kind == "range":
        if not _finite(value):
            return "not a number"
        lo, hi = _bound(check[1], attrs), _bound(check[2], attrs)
        if lo is None or hi is None:
            return "no range known"
        return None if lo <= value <= hi else "out of range"
    if kind == "in":
        return None if isinstance(value, str) and value in _texts(attrs.get(check[1])) else "not one of the choices"
    if kind == "choice":
        return None if isinstance(value, str) and value in check[1] else "not one of the choices"
    if kind == "bool":
        return None if isinstance(value, bool) else "not yes or no"
    if kind == "rgb":
        ok = (
            isinstance(value, list)
            and len(value) == 3
            and all(isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 255 for v in value)
        )
        return None if ok else "not a colour"
    return "unknown check"


def _variant_refusal(variant: dict[str, Any], state: State, data: dict[str, Any]) -> str | None:
    """Why the data does not fit this variant, or None."""
    for key in data:
        if key not in variant["keys"]:
            return f"data {key} not allowed"
    for key in variant["need"]:
        if key not in data:
            return f"data {key} missing"
    for key, value in data.items():
        check, cond = variant["keys"][key]
        if not _cond_holds(cond, state):
            return f"data {key} not supported by this device"
        if (why := _check_value(check, value, state.attributes)) is not None:
            return f"data {key} {why}"
    if variant["order"]:
        low, high = variant["order"]
        if data[low] > data[high]:
            return f"{low} above {high}"
    return None


def service_refusal(state: State, service: Any, data: dict[str, Any]) -> str | None:
    """Why the table refuses this service with this data on this state, or None."""
    domain = state.entity_id.split(".", 1)[0]
    variants = TABLE.get(domain, {}).get(service) if isinstance(service, str) else None
    if not variants:
        return "service not allowed"
    there = [v for v in variants if _cond_holds(v["if"], state)]
    if not there:
        return "service not supported by this device"
    reasons = [_variant_refusal(v, state, data) for v in there]
    return None if None in reasons else reasons[0]


def _device_has(hass: HomeAssistant, device_id: str, domains: frozenset[str]) -> bool:
    registry = er.async_get(hass)
    return any(
        e.domain in domains
        for e in er.async_entries_for_device(registry, device_id, include_disabled_entities=True)
    )


def _on_security_device(hass: HomeAssistant, entity_id: str, domains: frozenset[str] = REFUSED_DOMAINS) -> bool:
    """Whether the entity shares its device with a lock, alarm panel or camera."""
    entry = er.async_get(hass).async_get(entity_id)
    if entry is None or entry.device_id is None:
        return False
    return _device_has(hass, entry.device_id, domains)


def _named_refusal(hass: HomeAssistant, entity_id: Any) -> str | None:
    """Why an entity a scene or script names makes it refused, or None."""
    if not isinstance(entity_id, str) or "." not in entity_id:
        return "names something that is no entity"
    domain = entity_id.split(".", 1)[0]
    if domain in NEVER_DOMAINS:
        return f"names {domain}"
    if domain in OPAQUE_DOMAINS:
        return f"calls a {domain}"
    if domain != "vacuum" and _on_security_device(hass, entity_id):
        return "names a device with a lock, alarm or camera"
    return None


def _scene_refusal(hass: HomeAssistant, state: State) -> str | None:
    named = state.attributes.get("entity_id")
    for entity_id in named if isinstance(named, (list, tuple)) else ():
        if (why := _named_refusal(hass, entity_id)) is not None:
            return f"scene {why}"
    return None


# Anything in a script's own config that names a refused or opaque domain (a service, an entity id, a template).
_SCRIPT_WORDS = re.compile(r"(?<![a-z0-9_])(lock|alarm_control_panel|camera|siren|script|automation|group)\.", re.I)
_TEMPLATE = re.compile(r"\{\{|\{%")
# Keys under which a template could pick the target or the action at run time.
_TARGET_KEYS = frozenset({"entity_id", "device_id", "area_id", "floor_id", "label_id", "target", "action", "service", "service_template", "scene", "data_template"})


def _scan(value: Any, in_target: bool = False, depth: int = 0) -> str | None:
    """Why a script's raw config is refused, or None; walks every dict, list and text."""
    if depth > 40:
        return "script too deep to inspect"
    if isinstance(value, str):
        if _SCRIPT_WORDS.search(value):
            return "script names a refused domain, a script or an automation"
        if in_target and _TEMPLATE.search(value):
            return "script picks its target with a template"
        if in_target and value.strip().lower() == "all":
            return "script targets all entities"
        return None
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and key == "domain" and isinstance(item, str) and item in NEVER_DOMAINS | OPAQUE_DOMAINS:
                return "script has a device action of a refused domain"
            if (why := _scan(key, in_target, depth + 1)) is not None:
                return why
            if (why := _scan(item, in_target or key in _TARGET_KEYS, depth + 1)) is not None:
                return why
        return None
    if isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            if (why := _scan(item, in_target, depth + 1)) is not None:
                return why
    return None


def _script_refusal(hass: HomeAssistant, entity_id: str) -> str | None:
    """A script runs only when it can be inspected and names nothing refused."""
    from homeassistant.components import script as script_component  # noqa: PLC0415 - only when a script is asked

    component = hass.data.get(script_component.DOMAIN) if isinstance(getattr(hass, "data", None), dict) else None
    entity = component.get_entity(entity_id) if component is not None and hasattr(component, "get_entity") else None
    raw = getattr(entity, "raw_config", None)
    if not isinstance(raw, dict):
        return "script cannot be inspected"
    for named in script_component.entities_in_script(hass, entity_id):
        if (why := _named_refusal(hass, named)) is not None:
            return f"script {why}"
        scene = hass.states.get(named) if named.startswith("scene.") else None
        if scene is not None and (why := _scene_refusal(hass, scene)) is not None:
            return f"script turns on: {why}"
    for device_id in script_component.devices_in_script(hass, entity_id):
        if _device_has(hass, device_id, NEVER_DOMAINS):
            return "script names a device with a lock, alarm, camera or siren"
    if (
        script_component.areas_in_script(hass, entity_id)
        or script_component.floors_in_script(hass, entity_id)
        or script_component.labels_in_script(hass, entity_id)
    ):
        return "script targets an area, floor or label"
    for config in (raw, getattr(entity, "raw_blueprint_inputs", None)):
        if config is not None and (why := _scan(config)) is not None:
            return why
    return None


def bedien_refusal(hass: HomeAssistant, entity_id: Any, service: Any, data: Any) -> str | None:
    """Why this command is refused, or None when it may run; in the order of the spec."""
    if not isinstance(entity_id, str) or entity_id.count(".") != 1 or not all(entity_id.split(".")):
        return "no valid entity_id"
    domain = entity_id.split(".", 1)[0]
    if domain in NEVER_DOMAINS:
        return f"domain {domain} is never operated"
    if domain not in TABLE:
        return f"domain {domain} is not in the table"
    if not isinstance(data, dict):
        return "no valid data"
    state = hass.states.get(entity_id)
    if state is None:
        return "entity does not exist"
    entry = er.async_get(hass).async_get(entity_id)
    if entry is not None and entry.platform == DOMAIN:
        return "our own entities are not operated this way"
    if domain != "vacuum" and _on_security_device(hass, entity_id):
        return "part of a lock, alarm or camera"
    if (why := service_refusal(state, service, data)) is not None:
        return why
    if domain == "scene":
        return _scene_refusal(hass, state)
    if domain == "script":
        return _script_refusal(hass, entity_id)
    return None


# --- The report -----------------------------------------------------------------

# The attributes a device's controls need (spec, Het rapport); nothing else goes in ba.
BA_KEYS = (
    "supported_color_modes", "color_mode", "brightness", "color_temp_kelvin", "min_color_temp_kelvin",
    "max_color_temp_kelvin", "rgb_color", "effect_list", "effect", "volume_level", "is_volume_muted", "source_list",
    "source", "sound_mode_list", "sound_mode", "shuffle", "repeat", "hvac_modes", "hvac_action", "temperature",
    "target_temp_low", "target_temp_high", "current_temperature", "min_temp", "max_temp", "target_temp_step",
    "fan_modes", "fan_mode", "preset_modes", "preset_mode", "swing_modes", "swing_mode", "humidity",
    "current_humidity", "min_humidity", "max_humidity", "current_position", "current_tilt_position", "percentage",
    "percentage_step", "oscillating", "direction", "fan_speed_list", "fan_speed", "available_modes", "mode",
    "operation_list", "operation_mode", "away_mode", "options", "min", "max", "step",
)
BA_LIST_MAX = 40
BA_TEXT_MAX = 120
_SKIP = object()


def _scalar(value: Any) -> Any:
    if isinstance(value, Enum):
        value = value.value
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else _SKIP
    if isinstance(value, str):
        return _SKIP if "token=" in value or len(value) > 200 else str(value)[:BA_TEXT_MAX]
    return _SKIP


def _ba_value(value: Any) -> Any:
    """An attribute as plain JSON: a number, yes/no, text up to 120, or a list of up to 40 of these."""
    if isinstance(value, (set, frozenset)):
        value = sorted(value, key=str)
    if isinstance(value, (list, tuple)):
        items = [_scalar(v) for v in list(value)[:BA_LIST_MAX]]
        return _SKIP if any(i is _SKIP for i in items) else items
    return _scalar(value)


def report_fields(state: State) -> dict[str, Any]:
    """sf and ba of a state of a table domain, for the report and for the answer after a command."""
    attrs = state.attributes
    sf = attrs.get("supported_features")
    ba: dict[str, Any] = {}
    for key in BA_KEYS:
        if key in attrs:
            try:
                clean = _ba_value(attrs[key])
            except Exception:  # noqa: BLE001 - one strange attribute is skipped
                continue
            if clean is not _SKIP:
                ba[key] = clean
    return {"sf": int(sf) if isinstance(sf, int) and not isinstance(sf, bool) else None, "ba": ba}


# --- Confirmation ---------------------------------------------------------------

_NO_WAIT_DOMAINS = frozenset({"scene", "script", "button", "input_button"})
_STATE_AFTER = {
    "turn_off": frozenset({"off", "standby"}),
    "open_cover": frozenset({"open", "opening"}),
    "close_cover": frozenset({"closed", "closing"}),
    "open_valve": frozenset({"open", "opening"}),
    "close_valve": frozenset({"closed", "closing"}),
    "media_play": frozenset({"playing", "buffering"}),
    "media_pause": frozenset({"paused", "idle"}),
    "start": frozenset({"cleaning"}),
    "return_to_base": frozenset({"returning", "docked"}),
    "start_mowing": frozenset({"mowing"}),
    "dock": frozenset({"returning", "docked"}),
}
_STATE_IS = {"select_option": "option", "set_hvac_mode": "hvac_mode", "set_value": "value"}
_ATTR_OF = {"position": "current_position", "tilt_position": "current_tilt_position"}


def _same(shown: Any, asked: Any) -> bool:
    if isinstance(asked, bool):
        if isinstance(shown, str):
            return (shown == "on") == asked
        return shown is asked
    if _finite(asked):
        try:
            return abs(float(shown) - asked) < 1e-6
        except (TypeError, ValueError):
            return False
    return shown == asked


def confirmation(domain: str, service: str, data: dict[str, Any]) -> Any:
    """A test on the state that shows the request took effect; None when there is nothing to check.

    Since 0.3.6 (DIR-2127) nothing waits on it: the answer names the state only when this test already holds.
    """
    if domain in _NO_WAIT_DOMAINS:
        return None
    if service in _STATE_IS:
        key = _STATE_IS[service]
        return lambda st: _same(st.state, data.get(key))
    if service == "turn_on":
        return lambda st: st.state not in ("off", "unavailable")
    if service in _STATE_AFTER:
        return lambda st: st.state in _STATE_AFTER[service]
    if data:  # a set_* (and volume, mute, oscillate, shuffle, repeat, source): each attribute shows its value
        return lambda st: all(_same(st.attributes.get(_ATTR_OF.get(k, k)), v) for k, v in data.items())
    return None
