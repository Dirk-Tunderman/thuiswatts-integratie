"""Talk to the Thuiswatts server: report the house, run light commands,
start, pause or stop a washing machine or dryer (DIR-2065), and from 0.3.0 run
a "bedien" command on any controllable device (bediening.py, DIR-2082-2).

Everything here is outbound. The integration asks our server for work with a
long poll; the server never connects to Home Assistant and never gets an HA token.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import time
from enum import Enum
from contextlib import suppress
import logging
from typing import Any

from aiohttp import ClientError, ClientResponseError, ClientTimeout

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EVENT_STATE_CHANGED
from homeassistant.core import Event, HomeAssistant, State, callback
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers import (
    area_registry as ar,
    device_registry as dr,
    entity_registry as er,
    floor_registry as fr,
)
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.config_entry_oauth2_flow import OAuth2Session
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.icon import async_get_icons

from .adres import AdresZoeker
from .bediening import COMMAND_BEDIEN, TABLE_DOMAINS, bedien_refusal, confirmation, report_fields
from .bijwerken import core_state, find_addon, startup_refusal, supervisor_state, update_and_start
from .herstel import COMMAND_HERSTEL, herstel_van
from .ontdekt import COMMAND_TOEVOEGEN, Ontdekker
from .calex import COMMAND_CALEX, Calex
from .lezen import enable_default_off
from .machine import OPTIONS, PART_DOMAINS, is_control, machine_devices
from .radio import COMMAND_RADIO, radio_data, radio_refusal
from .media import EXPECTED as MEDIA_EXPECTED, MEDIA_DOMAIN, MEDIA_WAIT, media_refusal, volume_level
from .samsung.manager import SamsungManager
from .eufy.manager import ACTIES as EUFY_ACTIES, EufyManager
from .jeep.manager import ACTIES as JEEP_ACTIES, JeepManager
from .samsung.client import SamsungError
from .const import (
    COMMAND_EUFY,
    COMMAND_JEEP,
    EUFY_FOTO_TIMEOUT,
    PATH_EUFY_FOTO,
    PATH_EUFY_LIVE,
    AANZETTEN_DISABLED_BY,
    AANZETTEN_DOMAINS,
    BATTERY_MODE_UNIQUE_ID,
    COMMAND_AANZETTEN,
    COMMAND_SAMSUNG,
    SAMSUNG_ACTIONS,
    ANDER_DOMAINS,
    MACHINE_SERVICES,
    COMMAND_DOMAIN,
    COMMAND_SERVICES,
    DOMAIN,
    ENERGY_DEVICE_CLASSES,
    ENERGY_UNITS,
    IDLE_CHECK,
    KLAAR_TIMEOUT,
    MAG_TIMEOUT,
    MAX_ANDER,
    MAX_APPARATEN,
    MAX_COMMANDS,
    MAX_RUIMTES,
    MAX_UITGEZET,
    OTHER_SENSOR_DEVICE_CLASSES,
    OTHER_SENSOR_UNITS,
    PATH_KLAAR,
    PATH_MAG,
    PATH_OPHALEN,
    POLL_TIMEOUT,
    PUSH_DELAY,
    PUSH_DELAY_TIK,
    TIK_RECENT,
    PUSH_DOMAINS,
    PUSH_TIMEOUT,
    REFUSED_DOMAINS,
    REPORT_VERSION,
    RETRY_DELAY,
    RETRY_DELAYS,
    CONNECT_TIMEOUT,
    ADEM_READ_TIMEOUT,
    ADEM_BEWEZEN,
    STILTE_MELD,
    SUPERVISOR_KIJK,
    SERVICE_TIMEOUT,
    SERVICE_UPDATE,
    STATE_WAIT,
)

_LOGGER = logging.getLogger(__name__)


class _LoggedOut(Exception):
    """The server answered 401: the resident has to log in again."""


class AdemWeg(TimeoutError):
    """DIR-2132: the server said it breathes, and the connection went silent: dead, given up early."""


class _ServerStatus(Exception):
    """The poll itself got another error status (413, 422, 5xx...): never a login problem, so try again later.

    DIR-2067-6 (Joost, 15-12): our proxy answered 413 to a report over 64 KB, and the plain 4xx was taken for a
    refused login: polling stopped and HA asked to log in again, so his house went dark until he acted.
    """

    def __init__(self, status: int) -> None:
        super().__init__(f"status {status}")
        self.status = status


# --- The report --------------------------------------------------------------


def _text(value: Any) -> str | None:
    """A plain string, else None: an integration may put anything in an attribute."""
    return value if isinstance(value, str) else None


def _number(value: Any) -> int | float | None:
    """A plain number, else None (a bool is not a number here)."""
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _sensor_rank(state: State) -> int | None:
    """Return 0 for energy sensors, 1 for the other allowed sensors, else None."""
    device_class = _text(state.attributes.get("device_class"))
    unit = _text(state.attributes.get("unit_of_measurement"))
    if device_class in ENERGY_DEVICE_CLASSES or unit in ENERGY_UNITS:
        return 0
    if device_class in OTHER_SENSOR_DEVICE_CLASSES or unit in OTHER_SENSOR_UNITS:
        return 1
    return None


def _all_devices(devices: Any) -> list[Any]:
    """Every device entry of the registry, on old and new Home Assistant alike.

    New HA iterates `devices.devices` as entries (the mapping use is deprecated),
    old HA iterates it as ids.
    """
    found = []
    for item in devices.devices:
        device = devices.async_get(item) if isinstance(item, str) else item
        if device is not None:
            found.append(device)
    return found


def _config_entry_of(device: Any) -> str | None:
    """The device's config entry: config_entry_id on new HA, the older fields before."""
    for name in ("config_entry_id", "primary_config_entry"):
        value = getattr(device, name, None)
        if isinstance(value, str):
            return value
    return next(iter(getattr(device, "config_entries", None) or ()), None)


def _safe(make: Any, what: Any) -> dict[str, Any] | None:
    """One item of the report, or None: an item that fails or does not fit in JSON is
    skipped, so one strange device or entity never stops the report of the house."""
    try:
        item = make(what)
        json.dumps(item)
    except Exception as err:  # noqa: BLE001 - any failure skips this one item only
        _LOGGER.debug("Thuiswatts skipped %s in the report (%s)", getattr(what, "entity_id", None) or getattr(what, "id", "?"), type(err).__name__)
        return None
    return item


_ICON = re.compile(r"^mdi:[a-z0-9-]{1,64}$")

# The other attributes of a value, for the resident's Alle data (DIR-2078-3): what the report already carries is left
# out, and what is private or a key never leaves the house (a phone's location, a token in a picture's address).
_ATTR_KNOWN = {"friendly_name", "unit_of_measurement", "device_class", "state_class", "icon", "options", "supported_features"}
_ATTR_PRIVATE = re.compile(r"token|passw|secret|api_?key|auth|access|cookie|latitude|longitude|gps|altitude|location|picture|url|address|mac$|^ip$|ssid|bssid", re.I)
_ATTR_MAX = 25
REPORT_BUDGET = 140_000  # bytes; the server takes 160 kB per report: past this the attributes go first, never the values


def _attr_value(value: Any) -> Any:
    """An attribute as plain JSON (text, number, yes/no, a short list), or _SKIP."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value if value == value and abs(value) != float("inf") else _SKIP
    if isinstance(value, str):
        return _SKIP if "token=" in value or len(value) > 200 else value[:120]
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, (list, tuple)):
        items = [_attr_value(v) for v in list(value)[:10]]
        if all(i is not _SKIP and not isinstance(i, list) for i in items):
            return items
        return _SKIP
    if isinstance(value, Enum):
        return _plain(value)
    return _SKIP


_SKIP = object()


def _attributes(state: State) -> dict[str, Any] | None:
    """The other attributes of a state, cleaned; None when it has none."""
    out: dict[str, Any] = {}
    for key, value in list(state.attributes.items())[:80]:
        if not isinstance(key, str) or key in _ATTR_KNOWN or _ATTR_PRIVATE.search(key):
            continue
        try:
            clean = _attr_value(value)
        except Exception:  # noqa: BLE001 - one strange attribute is skipped
            continue
        if clean is not _SKIP:
            out[key[:40]] = clean
        if len(out) >= _ATTR_MAX:
            break
    return out or None


def _icon_of(spec: Any, state: str | None) -> str | None:
    """The icon of one icons.json entry: its icon for this state, else its default."""
    if not isinstance(spec, dict):
        return None
    by_state = spec.get("state")
    if state is not None and isinstance(by_state, dict) and isinstance(by_state.get(state), str):
        return by_state[state]
    return spec.get("default") if isinstance(spec.get("default"), str) else None


def entity_icon(entry: Any, state: State | None, icons: dict[str, Any] | None) -> str | None:
    """The icon Home Assistant shows for an entity (DIR-2078-3), as its own frontend picks it:
    the icon the user set, the entity's own icon, the icon of its integration's translation key,
    else the icon of its domain and device class. Only mdi:<name>; anything else is None."""
    icons = icons or {}
    attrs = getattr(state, "attributes", None) or {}
    value = state.state if state is not None else None
    domain = (state.domain if state is not None else getattr(entry, "domain", None)) or ""
    found = [getattr(entry, "icon", None), attrs.get("icon"), getattr(entry, "original_icon", None)]
    platform, key = getattr(entry, "platform", None), getattr(entry, "translation_key", None)
    if platform and key:
        found.append(_icon_of(icons.get("entity", {}).get(platform, {}).get(domain, {}).get(key), value))
    component = icons.get("component", {}).get(domain, {})
    if isinstance(component, dict):
        device_class = attrs.get("device_class") or _plain(getattr(entry, "original_device_class", None))
        if isinstance(device_class, str):
            found.append(_icon_of(component.get(device_class), value))
        found.append(_icon_of(component.get("_"), value))
    return next((i for i in found if isinstance(i, str) and _ICON.match(i)), None)


_NO_ICONS: set[str] = set()  # integrations whose icons could not be read (gone, broken): not asked again


async def _icons(hass: HomeAssistant, category: str, components: set[str]) -> dict[str, Any]:
    """async_get_icons for every component it can read: one that fails (a removed custom
    integration whose entities are still in the registry) is skipped, never all of them."""
    components = components - _NO_ICONS
    try:
        return await async_get_icons(hass, category, integrations=components)
    except Exception:  # noqa: BLE001 - find the one that fails
        found: dict[str, Any] = {}
        for component in components:
            try:
                found.update(await async_get_icons(hass, category, integrations={component}))
            except Exception:  # noqa: BLE001
                _NO_ICONS.add(component)
        return found


async def report_icons(hass: HomeAssistant) -> dict[str, Any]:
    """The icons.json of every integration and domain in the house (cached by HA itself);
    empty when HA cannot give them: the report then goes without icons."""
    try:
        entities = er.async_get(hass)
        platforms = {e.platform for e in entities.entities.values() if e.platform}
        domains = {s.domain for s in hass.states.async_all()} | {e.domain for e in entities.entities.values()}
        return {"entity": await _icons(hass, "entity", platforms), "component": await _icons(hass, "entity_component", domains)}
    except Exception as err:  # noqa: BLE001 - icons are an extra, never a reason to skip a report
        _LOGGER.debug("Thuiswatts could not read the icons (%s)", type(err).__name__)
        return {}


def build_report(
    hass: HomeAssistant,
    version: str,
    icons: dict[str, Any] | None = None,
    samsung: dict[str, Any] | None = None,
    ontdekt: list[dict[str, Any]] | None = None,
    eufy: dict[str, Any] | None = None,
    jeep: dict[str, Any] | None = None,
    adres: dict[str, Any] | None = None,
    calex: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the report from the current states; called fresh for every poll.

    icons: from report_icons; each view-only item and each switched-off entity gets its icon.
    samsung: the local Samsung washers/dryers the manager found (DIR-2075), or None.
    ontdekt: the devices Home Assistant discovered (DIR-2090, ontdekt.py), or None.
    adres: postcode and house number from the house's own location (DIR-2238, adres.py), or None; never a point.
    """
    entities = er.async_get(hass)
    devices = dr.async_get(hass)
    areas = ar.async_get(hass)

    def common(state: State) -> dict[str, Any]:
        """Fields shared by lights and view-only items."""
        entry = entities.async_get(state.entity_id)
        device = devices.async_get(entry.device_id) if entry and entry.device_id else None
        # The entity's own area wins; otherwise the area of its device.
        area_id = (entry.area_id if entry else None) or (device.area_id if device else None)
        area = areas.async_get_area(area_id) if area_id else None
        return {
            "e": state.entity_id,
            "s": _text(state.state),
            "n": _text(state.name) or state.entity_id,
            "k": _text(area.name) if area else None,
            "a": area_id,
            "f": _text(device.manufacturer) if device else None,
            "m": _text(device.model) if device else None,
            "i": entry.platform if entry else None,
            "d": device.id if device else None,
        }

    def is_ours(state: State) -> bool:
        entry = entities.async_get(state.entity_id)
        return entry is not None and entry.platform == DOMAIN

    def lamp_item(state: State) -> dict[str, Any]:
        item = common(state)
        item["b"] = _number(state.attributes.get("brightness"))
        item.update(report_fields(state))
        return item

    lampen = []
    for state in hass.states.async_all("light"):
        if is_ours(state):
            continue
        if (item := _safe(lamp_item, state)) is not None:
            lampen.append(item)

    def view_item(state: State) -> dict[str, Any]:
        """A view-only item: the common fields plus the extras of report v3."""
        entry = entities.async_get(state.entity_id)
        device = devices.async_get(entry.device_id) if entry and entry.device_id else None
        item = common(state)
        item["c"] = _text(state.attributes.get("device_class"))
        item["u"] = _text(state.attributes.get("unit_of_measurement"))
        item["sc"] = _text(state.attributes.get("state_class"))
        item["dn"] = _text(device.name_by_user or device.name) if device else None
        item["ec"] = _plain(entry.entity_category) if entry else None
        item["dt"] = _plain(device.entry_type) if device else None
        item["lu"] = state.last_changed.isoformat() if state.last_changed else None
        item["ic"] = entity_icon(entry, state, icons)
        item["lw"] = state.last_updated.isoformat() if getattr(state, "last_updated", None) else None
        item["at"] = _attributes(state)
        if state.domain in TABLE_DOMAINS:
            # what its controls need (DIR-2082-2): never trimmed by the budget below, only "at" is
            item.update(report_fields(state))
        return item

    def visible(state: State) -> bool:
        if state.domain in REFUSED_DOMAINS:
            return False
        entry = entities.async_get(state.entity_id)
        return not (entry and (entry.hidden_by or entry.disabled_by))

    # The parts of a washing machine or dryer (DIR-2065) go first: a few per machine,
    # and the app needs all of them to show the time left.
    try:
        machines = machine_devices(hass)
    except Exception as err:  # noqa: BLE001 - no machine parts rather than no report
        _LOGGER.debug("Thuiswatts could not find the machines (%s)", type(err).__name__)
        machines = {}
    parts: list[State] = []
    if machines:
        for state in hass.states.async_all(sorted(PART_DOMAINS)):
            entry = entities.async_get(state.entity_id)
            if entry and entry.device_id in machines and not entry.hidden_by and not entry.disabled_by:
                parts.append(state)
    part_ids = {state.entity_id for state in parts}

    ander = []
    def part_item(state: State) -> dict[str, Any]:
        entry = entities.async_get(state.entity_id)
        item = view_item(state)
        options = state.attributes.get("options")
        if isinstance(options, list):
            item["o"] = [o for o in options if isinstance(o, str)][:40]
        item["t"] = _text(entry.translation_key) if entry else None
        item["w"] = True
        return item

    for state in parts:
        if state.domain in REFUSED_DOMAINS or is_ours(state):
            continue
        if (item := _safe(part_item, state)) is not None:
            ander.append(item)

    # Energy sensors, other ranked sensors, the old view-only domains, then
    # everything else: without category, diagnostic, config. The cap drops the end.
    ranked: list[tuple[int, State]] = []
    for state in hass.states.async_all("sensor"):
        try:
            rank = _sensor_rank(state)
        except Exception:  # noqa: BLE001 - a strange sensor goes with the rest
            rank = None
        if rank is not None:
            ranked.append((rank, state))
    ranked.sort(key=lambda pair: pair[0])
    candidates = [state for _, state in ranked]
    candidates += hass.states.async_all(sorted(ANDER_DOMAINS))
    taken = part_ids | {state.entity_id for state in candidates}
    rest: dict[int, list[State]] = {0: [], 1: [], 2: []}
    for state in hass.states.async_all():
        try:
            if state.entity_id in taken or state.domain == COMMAND_DOMAIN or not visible(state):
                continue
            entry = entities.async_get(state.entity_id)
            category = _plain(entry.entity_category) if entry else None
        except Exception:  # noqa: BLE001 - never stop on one entity
            continue
        rest[{None: 0, "diagnostic": 1}.get(category, 2)].append(state)
    for group in (0, 1, 2):
        candidates += sorted(rest[group], key=lambda st: st.entity_id)

    for state in candidates:
        if len(ander) >= MAX_ANDER:
            break
        if state.entity_id in part_ids or not visible(state):
            continue
        if (item := _safe(view_item, state)) is not None:
            ander.append(item)

    floors = fr.async_get(hass)

    def ruimte(area: Any) -> dict[str, Any]:
        floor = floors.async_get_floor(area.floor_id) if getattr(area, "floor_id", None) else None
        return {
            "a": area.id,
            "n": _text(area.name),
            "f": _text(floor.name) if floor else None,
            "fl": floor.level if floor and isinstance(floor.level, int) else None,
        }

    ruimtes = [r for area in list(areas.async_list_areas())[:MAX_RUIMTES] if (r := _safe(ruimte, area)) is not None]

    # Every device of the registry, and the entities Home Assistant has switched off or hidden (DIR-2078).
    def apparaat(device: Any) -> dict[str, Any]:
        config_id = _config_entry_of(device)
        config = hass.config_entries.async_get_entry(config_id) if config_id else None
        return {
            "d": device.id,
            "n": _text(device.name_by_user or device.name),
            "f": _text(device.manufacturer),
            "m": _text(device.model),
            "dt": _plain(device.entry_type),
            "a": device.area_id,
            "i": config.domain if config else None,
            "dis": _plain(device.disabled_by),
        }

    try:
        alle_apparaten = _all_devices(devices)
    except Exception as err:  # noqa: BLE001 - the report goes without the device list
        _LOGGER.debug("Thuiswatts could not list the devices (%s)", type(err).__name__)
        alle_apparaten = []
    apparaten = [a for device in alle_apparaten[:MAX_APPARATEN] if (a := _safe(apparaat, device)) is not None]

    def uit_item(entry: Any) -> dict[str, Any]:
        return {
            "e": entry.entity_id,
            "n": _text(entry.name or entry.original_name),
            "d": entry.device_id,
            "i": entry.platform,
            "c": _text(_plain(entry.original_device_class)),
            "u": _text(entry.unit_of_measurement),
            "ec": _plain(entry.entity_category),
            "x": _plain(entry.disabled_by),
            "h": _plain(entry.hidden_by),
            "ic": entity_icon(entry, None, icons),
        }

    uitgezet = []
    for entry in list(entities.entities.values()):
        if len(uitgezet) >= MAX_UITGEZET:
            break
        try:
            if entry.domain in REFUSED_DOMAINS or not (entry.disabled_by or entry.hidden_by):
                continue
        except Exception:  # noqa: BLE001 - never stop on one entity
            continue
        if (item := _safe(uit_item, entry)) is not None:
            uitgezet.append(item)

    # within the server's limit: past the budget the attributes go, from the end, never a value
    size = len(json.dumps({"ander": ander, "uitgezet": uitgezet, "apparaten": apparaten, "lampen": lampen, "ruimtes": ruimtes}))
    for item in reversed(ander):
        if size <= REPORT_BUDGET:
            break
        if item.get("at"):
            size -= len(json.dumps(item["at"])) + 8
            item["at"] = None

    report = {
        "versie": REPORT_VERSION,
        "bron": "integratie",
        "integratie": version,
        "lampen": lampen,
        "ander": ander,
        "ruimtes": ruimtes,
        "apparaten": apparaten,
        "uitgezet": uitgezet,
    }
    if samsung is not None:
        report["samsung"] = samsung
    if ontdekt is not None:
        report["ontdekt"] = ontdekt
    if eufy is not None:
        report["eufy"] = eufy  # DIR-2207: state, devices and events, never a token or a password
    if jeep is not None:
        report["jeep"] = jeep  # DIR-2250: the car's state, held in memory by our server only; never a VIN or a login
    if adres is not None:
        report["adres"] = adres  # DIR-2238: only postcode and house number (or why none); the point stays in the house
    if calex is not None:
        report["calex"] = calex  # DIR-2094: the Tuya coupling and a member's step, never the User Code
    return report


def _plain(value: Any) -> str | None:
    """An enum (EntityCategory, DeviceEntryType) as its plain string, else None."""
    if value is None:
        return None
    return str(getattr(value, "value", value))


# --- Commands ----------------------------------------------------------------


def _is_battery_mode(entry: Any) -> bool:
    """The strategy of the group of batteries on a HomeWizard meter (DIR-2256): one select, by its unique id."""
    return (
        entry.domain == "select"
        and entry.platform == "homewizard"
        and str(getattr(entry, "unique_id", "") or "").endswith(BATTERY_MODE_UNIQUE_ID)
    )


def aanzetten_refusal(entry: Any) -> str | None:
    """Why a switched-off entity may not be enabled (DIR-2078), or None.

    Only a sensor or binary sensor, only when Home Assistant itself or the user
    switched it off, never one of ours. One control may too (DIR-2256): the
    strategy of a HomeWizard battery, which HA switches off when the battery
    came after the meter (homeassistant/components/homewizard/select.py).
    """
    if entry is None:
        return "entity does not exist"
    if not _is_battery_mode(entry) and (entry.domain not in AANZETTEN_DOMAINS or entry.domain in REFUSED_DOMAINS):
        return f"domain {entry.domain} cannot be enabled"
    if entry.platform == DOMAIN:
        return "our own entities are not enabled this way"
    if _plain(entry.disabled_by) not in AANZETTEN_DISABLED_BY:
        return "not disabled by the integration or the user"
    return None


def refusal_reason(
    hass: HomeAssistant, entity_id: Any, service: Any, option: Any = None, volume: Any = None
) -> str | None:
    """Return why a command is refused, or None when it may run.

    The refusal set comes first and does not depend on what the server sends.
    Lights: on, off, toggle. A washing machine or dryer (DIR-2065): its own
    select to run, pause or stop, or its start/pause/stop button. A media
    player (DIR-2082): on, off, pause, play, volume (media.py); nothing else.
    """
    if not isinstance(entity_id, str) or "." not in entity_id:
        return "no valid entity_id"
    domain = entity_id.split(".", 1)[0]
    if domain in REFUSED_DOMAINS:
        return f"domain {domain} is never operated"
    if domain in MACHINE_SERVICES:
        if service != MACHINE_SERVICES[domain]:
            return "service not allowed"
        if domain == "select" and option not in OPTIONS:
            return "option not allowed"
        if not is_control(hass, entity_id):
            return "not the control of a washing machine or dryer"
        if domain == "select" and option not in (hass.states.get(entity_id).attributes.get("options") or []):
            return "this machine has no such option"
        return None
    if domain == MEDIA_DOMAIN:
        return media_refusal(hass, entity_id, service, volume)
    if domain != COMMAND_DOMAIN:
        return f"domain {domain} is not a light"
    if hass.states.get(entity_id) is None:
        return "entity does not exist"
    if service not in COMMAND_SERVICES:
        return "service not allowed"
    return None


def _brightness_pct(value: Any) -> int | None:
    """Clamp the requested brightness to 1..100; None when absent or invalid."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return max(1, min(100, round(float(value))))
    except (TypeError, ValueError):
        return None


class Connection:
    """One long-poll loop for one config entry (one house)."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        session: OAuth2Session,
        server: str,
        version: str,
    ) -> None:
        """Set up the connection; the loop starts in async_run."""
        self.hass = hass
        self.entry = entry
        self.session = session
        self.server = server
        self.version = version
        # The resident's own off-switch ("Thuiswatts op afstand").
        self.remote_enabled = True
        # Set once the switch has restored its last state.
        self.switch_ready = asyncio.Event()
        self._http = async_get_clientsession(hass)
        self._failing = False
        # A report on a change (DIR-2069): one waiting, one on its way at most.
        self._push_handle = None
        self._pushing = False
        self._push_again = False
        # Read every value (DIR-2078-4): switch on HA's default-off sensors at start and after a new entity
        self._lezen = True
        # Samsung washers/dryers over the local network (DIR-2075): a background job finds and
        # reads them; build_report sends its snapshot. No network while the off-switch is off.
        self.samsung = SamsungManager(hass)
        # Gevonden in je huis (DIR-2090): the devices HA discovered; a member's tap walks HA's own flow, backup first
        self.ontdekt = Ontdekker(hass, self._schedule_push)
        # Calex koppelen (DIR-2094): HA's own Tuya flow with the Calex app, walked from our app; backup first
        self.calex = Calex(hass, self._schedule_push, self.ontdekt._backup)  # noqa: SLF001 - the one backup of this house
        # Eufy (DIR-2207): log in from our app, the devices, a ring with its photo; show only (eufy/manager.py)
        self.eufy = EufyManager(hass, self._schedule_push, hass.data.get(f"{DOMAIN}_eufy_cloud"))
        self.eufy.set_uploader(self._upload_foto)
        # Jeep (DIR-2250): the login and the car stay in this house; read only (jeep/manager.py)
        self.jeep = JeepManager(hass, self._schedule_push, hass.data.get(f"{DOMAIN}_jeep_cloud"))
        # The address for the waste calendar (DIR-2238): from HA's own location through PDOK, only postcode and number out
        self.adres = AdresZoeker(hass, self._http)
        self.eufy.set_signaal(self._eufy_signaal)
        self.camera_geladen = False
        # Commands run beside the poll (DIR-2127), one at a time per device in the order they came: a slow or offline
        # lamp no longer holds up the next tap, nor the poll that brings it. Per device: the moment of its last command.
        self._opdracht_locks: dict[str, asyncio.Lock] = {}
        self._getikt: dict[str, float] = {}
        # A silence (DIR-2132): failures in a row, their kinds, since when no good report, and how late HA's own event
        # loop ran meanwhile (a frozen HA and a dead network look the same from our server; this tells them apart).
        self._goed()
        self._adem = False  # the server said it breathes during the poll (X-Thuiswatts-Adem)
        # DIR-2190: the Supervisor's own state for the report (`ha`), looked up beside the poll; and an update that
        # failed after its "bezig", told in every report until HA restarts or a new update begins
        self._supervisor: str | None = None
        self._bijwerken: dict[str, Any] | None = None
        # DIR-2231: the outcome of the last Supervisor restart our server asked for, told in every report until the next
        self._herstel: dict[str, Any] | None = None

    def set_remote_enabled(self, enabled: bool) -> None:
        """Called by the switch."""
        self.remote_enabled = enabled
        self.samsung.set_enabled(enabled)
        self.eufy.set_enabled(enabled)
        self.jeep.set_enabled(enabled)
        self.adres.set_enabled(enabled)
        self.switch_ready.set()

    async def async_run(self) -> None:
        """Poll the server until the entry unloads or the server says 401."""
        # Wait briefly for the switch, so a switched-off house never polls after a
        # restart. A disabled switch never reports; then we keep the default (on).
        with suppress(TimeoutError):
            async with asyncio.timeout(10):
                await self.switch_ready.wait()

        self.entry.async_on_unload(self.hass.bus.async_listen(EVENT_STATE_CHANGED, self._on_state_changed))
        self.entry.async_on_unload(self._cancel_push)
        self.entry.async_on_unload(self.hass.bus.async_listen(er.EVENT_ENTITY_REGISTRY_UPDATED, self._on_entity_registry))
        self.entry.async_on_unload(self.ontdekt.listen())
        self.entry.async_on_unload(self.ontdekt.cancel)
        self.entry.async_on_unload(self.calex.cancel)
        # Find and read the house's local Samsung laundry alongside the poll (cancelled on unload).
        self.entry.async_create_background_task(
            self.hass, self.samsung.async_run(), f"{DOMAIN} samsung {self.entry.entry_id}"
        )
        self.entry.async_create_background_task(self.hass, self._hartslag(), f"{DOMAIN} hartslag {self.entry.entry_id}")
        self.entry.async_create_background_task(self.hass, self._supervisor_kijk(), f"{DOMAIN} supervisor {self.entry.entry_id}")
        self.entry.async_create_background_task(self.hass, self.eufy.async_run(), f"{DOMAIN} eufy {self.entry.entry_id}")
        self.entry.async_create_background_task(self.hass, self.jeep.async_run(), f"{DOMAIN} jeep {self.entry.entry_id}")
        self.entry.async_create_background_task(self.hass, self.adres.async_run(), f"{DOMAIN} adres {self.entry.entry_id}")

        while True:
            if not self.remote_enabled:
                await asyncio.sleep(IDLE_CHECK)
                continue
            if self._lezen:
                self._lezen = False
                try:
                    enable_default_off(self.hass)
                except Exception:  # noqa: BLE001 - reading more never stops the loop
                    _LOGGER.exception("Thuiswatts could not switch on the default-off values")
            try:
                commands = await self._poll()
            except _LoggedOut:
                _LOGGER.warning("Thuiswatts asks to log in again; polling stopped")
                self.entry.async_start_reauth(self.hass)
                return
            except ConfigEntryAuthFailed:
                # The token refresh failed for good; the helper started reauth.
                _LOGGER.warning("Thuiswatts login expired; polling stopped")
                return
            except _ServerStatus as err:
                await self._retry_later(str(err))
                continue
            except ClientResponseError as err:
                if 400 <= err.status < 500 and err.status != 429:
                    # Older HA: a refused token refresh arrives as a plain 4xx (only the refresh raises this now).
                    _LOGGER.warning("Thuiswatts login refused; polling stopped")
                    self.entry.async_start_reauth(self.hass)
                    return
                await self._retry_later(f"status {err.status}")
                continue
            except (ClientError, TimeoutError, ValueError, HomeAssistantError) as err:
                await self._retry_later(type(err).__name__)
                continue
            except Exception as err:  # noqa: BLE001 - the loop must never die
                _LOGGER.exception("Unexpected error in the Thuiswatts loop")
                await self._retry_later(type(err).__name__)
                continue

            if self._failing:
                _LOGGER.info("Connection with Thuiswatts restored")
                self._failing = False
            for command in commands[:MAX_COMMANDS]:
                self._start(command)

    @callback
    def _start(self, command: Any) -> None:
        """Run one command as its own task (DIR-2127), after the commands for the same device that came before it."""
        key = "_"
        if isinstance(command, dict):
            for field in ("entity_id", "machine"):
                if isinstance(command.get(field), str):
                    key = command[field]
                    break
        lock = self._opdracht_locks.setdefault(key, asyncio.Lock())

        async def run() -> None:
            async with lock:
                await self._execute(command)

        self.entry.async_create_background_task(self.hass, run(), f"{DOMAIN} opdracht {self.entry.entry_id}")

    @callback
    def _on_entity_registry(self, event: Event) -> None:
        """A new entity (a new device, or a new value of one): read it too (DIR-2078-4)."""
        if event.data.get("action") == "create":
            self._lezen = True

    # --- A report on a change (DIR-2069) ---------------------------------------

    @callback
    def _on_state_changed(self, event: Event) -> None:
        """A device switched (also by hand on the wall): report it now."""
        entity_id = event.data.get("entity_id", "")
        if entity_id.split(".", 1)[0] not in PUSH_DOMAINS:
            return
        old, new = event.data.get("old_state"), event.data.get("new_state")
        if old is not None and new is not None and old.state == new.state:
            return  # only an attribute changed
        entry = er.async_get(self.hass).async_get(entity_id)
        if entry is not None and entry.platform == DOMAIN:
            return  # our own switch
        if time.monotonic() < self._getikt.get(entity_id, 0):
            # the result of our own command (DIR-2127): the app shows the tap and waits for this report
            self._cancel_push()
            self._schedule_push(PUSH_DELAY_TIK)
            return
        self._schedule_push()

    @callback
    def _schedule_push(self, delay: float = PUSH_DELAY) -> None:
        if not self.remote_enabled or self._failing or self._push_handle is not None:
            return
        self._push_handle = async_call_later(self.hass, delay, self._push_now)

    @callback
    def _push_now(self, _now: Any) -> None:
        self._push_handle = None
        if self._pushing:
            self._push_again = True
            return
        self.entry.async_create_background_task(self.hass, self._push(), f"{DOMAIN} report {self.entry.entry_id}")

    @callback
    def _cancel_push(self) -> None:
        if self._push_handle is not None:
            self._push_handle()
            self._push_handle = None

    async def _push(self) -> None:
        """Send the report at once; run what the server has for us, like the long poll does."""
        self._pushing = True
        try:
            commands = await self._poll(direct=True)
            for command in commands[:MAX_COMMANDS]:
                self._start(command)
        except Exception as err:  # noqa: BLE001 - the long poll stays the way in; this is only sooner
            _LOGGER.debug("Thuiswatts report on a change failed (%s)", type(err).__name__)
        finally:
            self._pushing = False
        if self._push_again:
            self._push_again = False
            self._schedule_push()

    async def _retry_later(self, why: str) -> None:
        """Note the failure, log the first as a warning and the rest at debug; then wait a little, longer in a row."""
        self._fouten_rij += 1
        if len(self._fouten) < 6 or why in self._fouten:
            self._fouten[why] = self._fouten.get(why, 0) + 1
        delay = RETRY_DELAYS[min(self._fouten_rij, len(RETRY_DELAYS)) - 1]
        if not self._failing:
            _LOGGER.warning("Thuiswatts not reachable (%s); retrying in %s s, at most every %s s", why, delay, RETRY_DELAY)
            self._failing = True
        else:
            _LOGGER.debug("Thuiswatts still not reachable (%s)", why)
        await asyncio.sleep(delay)

    async def _hartslag(self) -> None:
        """How late HA's event loop runs (DIR-2132): the longest delay since the last good report, in seconds."""
        while True:
            begin = time.monotonic()
            await asyncio.sleep(1)
            self._hing = max(self._hing, time.monotonic() - begin - 1)

    async def _supervisor_kijk(self) -> None:
        """The Supervisor's state every SUPERVISOR_KIJK s (DIR-2190); a change is reported at once.

        Our server sends `bijwerken` only while HA and its Supervisor both say running: on 21-12 Joost's update came
        while the Supervisor was still starting and its backup was refused.
        """
        while True:
            nu = await supervisor_state(self.hass)
            if nu != self._supervisor:
                self._supervisor = nu
                self._schedule_push()
            await asyncio.sleep(SUPERVISOR_KIJK)

    def _stilte(self) -> dict[str, Any] | None:
        """The silence to tell the server about (DIR-2132): only kinds and counts, never an address or a token."""
        stil = time.monotonic() - self._laatst_goed
        if stil < STILTE_MELD and not self._fouten_rij:
            return None
        return {"s": round(stil), "n": self._fouten_rij, "fouten": dict(self._fouten), "hing": round(self._hing, 1)}

    def _goed(self) -> None:
        """A good report: the silence is told and over."""
        self._laatst_goed = time.monotonic()
        self._fouten_rij = 0
        self._fouten = {}
        self._hing = 0.0

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.session.token['access_token']}"}

    async def _poll(self, direct: bool = False) -> list[Any]:
        """Send the report and return the commands the server has for us.

        direct: a report on a change; the server answers at once instead of holding it.
        DIR-2132: the whole round (token, report, request, answer) has one time-out, so nothing in it can hold the loop.
        """
        total = PUSH_TIMEOUT if direct else POLL_TIMEOUT
        async with asyncio.timeout(total + CONNECT_TIMEOUT):
            return await self._poll_once(direct, total)

    async def _poll_once(self, direct: bool, total: int) -> list[Any]:
        await self.session.async_ensure_token_valid()
        try:
            ontdekt = await self.ontdekt.report()
        except Exception as err:  # noqa: BLE001 - the report goes without the discovered devices
            _LOGGER.debug("Thuiswatts could not list the discovered devices (%s)", type(err).__name__)
            ontdekt = None
        body = build_report(self.hass, self.version, await report_icons(self.hass), self.samsung.report(), ontdekt, eufy=self.eufy.report(), jeep=self.jeep.report(), adres=self.adres.report(), calex=self._calex_report())
        body["radio"] = True  # DIR-2248: this version can put a radio station on a speaker (radio.py)
        if direct:
            body["direct"] = True
        else:
            body["adem"] = True  # DIR-2132: ask the server to breathe while it holds this poll
        if (stilte := self._stilte()) is not None:
            body["stilte"] = stilte
        if self._supervisor is not None:
            body["ha"] = {"core": core_state(self.hass), "supervisor": self._supervisor}  # DIR-2190: only states, never an address
        if self._bijwerken is not None:
            body["bijwerken"] = self._bijwerken
        if self._herstel is not None:
            body["herstel"] = self._herstel
        # DIR-2132: a server that breathes (it said so in X-Thuiswatts-Adem) sends its head at once and then a space
        # every few seconds: past ADEM_READ_TIMEOUT without a byte the connection is dead. An older server holds the poll
        # in silence, so the head is only bounded while the last answer said it breathes, and a head that does not come
        # makes the next try wait the old way (a server rolled back never locks the loop).
        bewaakt = self._adem and not direct
        try:
            async with asyncio.timeout(ADEM_READ_TIMEOUT if bewaakt else None):
                resp = await self._http.post(
                    f"{self.server}{PATH_OPHALEN}",
                    json=body,
                    headers=self._headers(),
                    timeout=ClientTimeout(total=total, connect=CONNECT_TIMEOUT, sock_connect=CONNECT_TIMEOUT),
                )
        except TimeoutError as err:
            if bewaakt:
                self._adem = False
                raise AdemWeg from err
            raise
        async with resp:
            if resp.status == 401:
                raise _LoggedOut
            if resp.status >= 400:
                raise _ServerStatus(resp.status)
            adem = bool(resp.headers.get("X-Thuiswatts-Adem")) and not direct
            if not adem and not direct:
                self._adem = False
            if adem:
                kop = time.monotonic()
                raw = b""
                while True:
                    try:
                        async with asyncio.timeout(ADEM_READ_TIMEOUT):
                            chunk = await resp.content.readany()
                    except TimeoutError as err:
                        raise AdemWeg from err
                    if not chunk:
                        break
                    raw += chunk
                # only an answer that really came in over time proves the spaces pass every proxy on the way; one that
                # came at once keeps what was known (a proxy that holds the answer back would make a bounded head fail)
                if time.monotonic() - kop >= ADEM_BEWEZEN:
                    self._adem = True
                data = json.loads(raw)
            else:
                data = await resp.json(content_type=None)
        if not isinstance(data, dict) or not isinstance(data.get("opdrachten", []), list):
            raise ValueError("unexpected answer")
        self._goed()
        return data.get("opdrachten", [])

    async def _execute(self, command: Any) -> None:
        """Run one command (bedien, or the older light, machine and media commands), or refuse it; then tell the server."""
        if not isinstance(command, dict) or not isinstance(command.get("id"), str):
            _LOGGER.warning("Thuiswatts sent a command without an id; ignored")
            return
        command_id = command["id"]
        entity_id = command.get("entity_id")
        service = command.get("service")

        if command.get("vraag") and not await self._nog_geldig(command_id):
            return

        option = command.get("optie")
        if command.get("type") == COMMAND_BEDIEN:
            await self._execute_bedien(command_id, entity_id, service, command.get("data", {}))
            return
        if command.get("type") == COMMAND_RADIO:
            await self._execute_radio(command_id, entity_id, command.get("url"), command.get("naam"))
            return
        if command.get("type") == COMMAND_AANZETTEN:
            await self._execute_aanzetten(command_id, entity_id)
            return
        if command.get("type") == COMMAND_SAMSUNG:
            await self._execute_samsung(command_id, command.get("machine"), command.get("actie"))
            return
        if command.get("type") == COMMAND_EUFY:
            await self._execute_eufy(command_id, command.get("actie"), command.get("geheim"), command.get("apparaat"),
                                     command.get("sdp"), command.get("sessie"))
            return
        if command.get("type") == COMMAND_JEEP:
            await self._execute_jeep(command_id, command.get("actie"), command.get("geheim"))
            return
        if command.get("type") == COMMAND_HERSTEL:
            await self._execute_herstel(command_id, command.get("actie"))
            return
        if command.get("type") == COMMAND_TOEVOEGEN:
            await self._execute_toevoegen(command_id, command.get("flow"), command.get("actie"), command.get("code"))
            return
        if command.get("type") == COMMAND_CALEX:
            await self._execute_calex(command_id, command.get("actie"), command.get("code"))
            return
        if service == SERVICE_UPDATE and entity_id is None:
            await self._execute_update(command_id)
            return
        if not self.remote_enabled:
            reason: str | None = "remote control is switched off"
        else:
            reason = refusal_reason(self.hass, entity_id, service, option, command.get("volume"))
        if reason is not None:
            # Never call a service, and never report the state of a refused entity.
            _LOGGER.warning(
                "Refused Thuiswatts command %s for %s (%s): %s",
                command_id, entity_id, service, reason,
            )
            await self._report_done(command_id, None, None, refused=True)
            return

        domain = entity_id.split(".", 1)[0]
        if domain in MACHINE_SERVICES:
            await self._execute_machine(command_id, entity_id, domain, option)
            return
        if domain == MEDIA_DOMAIN:
            await self._execute_media(command_id, entity_id, service, command.get("volume"))
            return

        data: dict[str, Any] = {"entity_id": entity_id}
        if service == "turn_on" and (pct := _brightness_pct(command.get("helderheid"))):
            data["brightness_pct"] = pct
        before = self.hass.states.get(entity_id)
        expected = {"turn_on": "on", "turn_off": "off"}.get(
            service, "off" if before and before.state == "on" else "on"
        )

        failed = False
        try:
            async with asyncio.timeout(SERVICE_TIMEOUT):
                await self.hass.services.async_call(
                    COMMAND_DOMAIN, service, data, blocking=True
                )
        except Exception as err:  # noqa: BLE001 - any failure is reported as refused
            _LOGGER.warning(
                "Thuiswatts command %s for %s failed: %s", command_id, entity_id, err
            )
            failed = True

        # Give the light up to STATE_WAIT seconds to reach the expected state.
        if not failed:
            for _ in range(int(STATE_WAIT / 0.2)):
                state = self.hass.states.get(entity_id)
                if state is not None and state.state == expected:
                    break
                await asyncio.sleep(0.2)

        state = self.hass.states.get(entity_id)
        await self._report_done(
            command_id,
            state.state if state else None,
            state.attributes.get("brightness") if state else None,
            refused=failed,
        )

    async def _nog_geldig(self, command_id: str) -> bool:
        """May this command still run? The server knows its age; this house cannot (DIR-2351).

        A command that was fetched just before the machine slept is read after it wakes, maybe hours later, and in a
        paused virtual machine no clock here has moved. So ask the server right before running. No yes, no action:
        also when the server cannot be reached.
        """
        try:
            async with self._http.post(
                f"{self.server}{PATH_MAG}",
                json={"id": command_id},
                headers=self._headers(),
                timeout=ClientTimeout(total=MAG_TIMEOUT),
            ) as resp:
                if resp.status == 200 and (await resp.json(content_type=None)).get("mag") is True:
                    return True
        except (ClientError, TimeoutError, ValueError, AttributeError) as err:
            _LOGGER.warning("Thuiswatts command %s not run: could not ask if it still counts (%s)", command_id, type(err).__name__)
            return False
        _LOGGER.warning("Thuiswatts command %s not run: it no longer counts", command_id)
        return False

    async def _execute_aanzetten(self, command_id: str, entity_id: Any) -> None:
        """Enable a switched-off sensor (DIR-2078) on a member's tap; HA reloads its entry by itself."""
        reason: str | None
        registry = er.async_get(self.hass)
        if not self.remote_enabled:
            reason = "remote control is switched off"
        elif not isinstance(entity_id, str):
            reason = "no valid entity_id"
        else:
            entry = registry.async_get(entity_id)
            reason = aanzetten_refusal(entry)
        if reason is not None:
            _LOGGER.warning("Refused Thuiswatts enable %s (%s): %s", command_id, entity_id, reason)
            await self._report_done(command_id, None, None, refused=True)
            return
        failed = False
        try:
            update: dict[str, Any] = {"disabled_by": None}
            if _plain(entry.hidden_by) in AANZETTEN_DISABLED_BY:
                update["hidden_by"] = None
            registry.async_update_entity(entity_id, **update)
        except Exception as err:  # noqa: BLE001 - reported as refused
            _LOGGER.warning("Thuiswatts enable %s for %s failed: %s", command_id, entity_id, err)
            failed = True
        await self._report_done(command_id, None if failed else "aangezet", None, refused=failed)

    async def _execute_update(self, command_id: str) -> None:
        """Bijwerken (DIR-2067-2): answer at once, then update our add-on and start it.

        Home Assistant restarts at the end, so the answer cannot wait for it; the
        next report carries the new version.
        """
        slug = None
        self._bijwerken = None
        # DIR-2190: while HA or its Supervisor still starts nothing begins (a backup would be refused); the server tries later
        if self.remote_enabled and await startup_refusal(self.hass):
            _LOGGER.info("Thuiswatts update not begun: Home Assistant or its Supervisor is still starting")
            await self._report_done(command_id, "opstarten", None, refused=True)
            return
        if self.remote_enabled:
            try:
                slug = await find_addon(self.hass)
            except Exception as err:  # noqa: BLE001 - reported as refused
                _LOGGER.warning("Thuiswatts: could not look for the add-on: %s", err)
        if slug is None:
            _LOGGER.warning("Refused Thuiswatts update: %s", "remote control is switched off" if not self.remote_enabled else "no add-on (HACS or no Supervisor)")
            await self._report_done(command_id, "geen add-on" if self.remote_enabled else None, None, refused=True)
            return
        await self._report_done(command_id, "bezig", None, refused=False)

        async def run() -> None:
            try:
                fout = await update_and_start(self.hass, slug, self.version)
            except Exception as err:  # noqa: BLE001 - never kill the loop; HA logs it
                _LOGGER.warning("Thuiswatts update failed: %s", err)
                fout = str(err) or type(err).__name__
            if fout:
                # DIR-2190: told at once in the next report (HA's own text, cut short); our server says why in plain words
                self._bijwerken = {"id": command_id, "staat": "mislukt", "fout": fout[:300]}
                self._schedule_push()

        self.hass.async_create_background_task(run(), "thuiswatts_bijwerken")

    async def _execute_herstel(self, command_id: str, actie: Any) -> None:
        """Herstel (DIR-2231): restart the Supervisor's unit over D-Bus, on an admin's tap; never the host.

        Checked here again whatever the server sent (herstel.py). Answered at once with the state before; the outcome
        (new start and running, or why not, and whether an update can begin again) comes with the next reports.
        """
        herstel = herstel_van(self.hass, DOMAIN)
        reden, bus, naam = await herstel.weigering(self.hass, actie, self.remote_enabled)
        if reden is not None:
            _LOGGER.warning("Refused Thuiswatts herstel %s: %s", command_id, reden)
            await self._report_done(command_id, reden, None, refused=True)
            return
        try:
            voor = await herstel.voor(self.hass, bus, naam)
        except Exception as err:  # noqa: BLE001 - reported as refused
            bus.disconnect()
            _LOGGER.warning("Thuiswatts herstel %s: could not read the unit (%s)", command_id, err)
            await self._report_done(command_id, "systemd antwoordt niet", None, refused=True)
            return
        self._herstel = {"id": command_id, "staat": "bezig", "voor": voor}
        await self._report_done(command_id, "bezig", None, refused=False, extra={"herstel": {"voor": voor}})

        async def run() -> None:
            uit = await herstel.voer_uit(self.hass, bus, naam)
            self._herstel = {"id": command_id, "voor": voor, **uit}
            # the Supervisor's own state in the same report, not up to SUPERVISOR_KIJK s later: the admin's row
            # said "Supervisor weg" next to "weer running" (gate run 21-12)
            try:
                self._supervisor = await supervisor_state(self.hass)
            except Exception as err:  # noqa: BLE001 - the watch loop reads it again within SUPERVISOR_KIJK s
                _LOGGER.debug("Thuiswatts herstel: Supervisor state after the restart not read (%s)", err)
            self._schedule_push()

        self.hass.async_create_background_task(run(), "thuiswatts_herstel")

    async def _execute_toevoegen(self, command_id: str, flow_id: Any, actie: Any, code: Any) -> None:
        """Add a device Home Assistant discovered (DIR-2090), on a member's tap: answered at once, walked in the background.

        Checked here again whatever the server sent: a discovered flow of an integration HA ships, never one for
        locks, alarm panels or cameras (ontdekt.toegestaan). The next reports show each step and the outcome.
        """
        reason: str | None = "remote control is switched off" if not self.remote_enabled else None
        if reason is None:
            try:
                reason = await self.ontdekt.refusal(flow_id, actie, code)
            except Exception as err:  # noqa: BLE001 - reported as refused
                reason = f"could not check ({type(err).__name__})"
        if reason is not None:
            _LOGGER.warning("Refused Thuiswatts toevoegen %s (%s %s): %s", command_id, flow_id, actie, reason)
            await self._report_done(command_id, None, None, refused=True)
            return
        self.ontdekt.start(flow_id, actie, code if isinstance(code, str) else None)
        await self._report_done(command_id, "bezig", None, refused=False)

    def _calex_report(self) -> dict[str, Any] | None:
        try:
            return self.calex.report()
        except Exception as err:  # noqa: BLE001 - the report goes without the Calex part
            _LOGGER.debug("Thuiswatts could not read the Calex state (%s)", type(err).__name__)
            return None

    async def _execute_calex(self, command_id: str, actie: Any, code: Any) -> None:
        """A member's step to couple Calex through HA's own Tuya integration (DIR-2094): answered at once ("bezig"),
        walked in the background, a backup first; the reports carry each step. Checked here again whatever the server
        sent: never a second Tuya coupling beside one that is there (P10), only our own flow, a User Code of the right form."""
        reason: str | None = "remote control is switched off" if not self.remote_enabled else None
        if reason is None:
            reason = self.calex.refusal(actie, code)
        if reason is not None:
            _LOGGER.warning("Refused Thuiswatts calex %s (%s): %s", command_id, actie, reason)
            await self._report_done(command_id, None, None, refused=True)
            return
        self.calex.start(actie, code if isinstance(code, str) else None)
        await self._report_done(command_id, "bezig", None, refused=False)

    async def _execute_eufy(self, command_id: str, actie: Any, geheim: Any, apparaat: Any = None, sdp: Any = None,
                            sessie: Any = None) -> None:
        """A member's Eufy step (DIR-2207): log in, a captcha answer or a code (sealed in the app for this house), log
        out, look again; since DIR-2223 also a fresh picture or a live view of one camera, after a member's tap.
        Answered at once ("bezig"); the reports carry the outcome. Never a command that changes a device."""
        reason: str | None = "remote control is switched off" if not self.remote_enabled else None
        if reason is None:
            reason = self.eufy.refusal(actie, geheim, apparaat)
        if reason is None and actie == "live" and not self.camera_geladen:
            reason = "camera platform not loaded"
        if reason is None:
            reason = self.eufy.start(actie, geheim, apparaat, sdp, sessie)
        if reason is not None:
            _LOGGER.warning("Refused Thuiswatts eufy %s (%s): %s", command_id, actie if actie in EUFY_ACTIES else "?", reason)
            await self._report_done(command_id, None, None, refused=True)
            return
        await self._report_done(command_id, "bezig", None, refused=False)

    async def _execute_jeep(self, command_id: str, actie: Any, geheim: Any) -> None:
        """A member's Jeep step (DIR-2250): log in (sealed in the app for this house), log out, or read again.
        Answered at once ("bezig"); the reports carry the outcome. Never a command to a car."""
        reason: str | None = "remote control is switched off" if not self.remote_enabled and actie != "uitloggen" else None
        if reason is None:
            reason = self.jeep.refusal(actie, geheim)
        if reason is not None:
            _LOGGER.warning("Refused Thuiswatts jeep %s (%s): %s", command_id, actie if actie in JEEP_ACTIES else "?", reason)
            await self._report_done(command_id, None, None, refused=True)
            return
        self.jeep.start(actie, geheim)
        await self._report_done(command_id, "bezig", None, refused=False)

    async def _eufy_signaal(self, bericht: dict[str, Any]) -> None:
        """One WebRTC message of a live view (answer, candidate, end) to our server, for the member's app (DIR-2223)."""
        await self.session.async_ensure_token_valid()
        async with self._http.post(f"{self.server}{PATH_EUFY_LIVE}", json=bericht, headers=self._headers(),
                                   timeout=ClientTimeout(total=EUFY_FOTO_TIMEOUT)) as resp:
            if resp.status >= 400:
                _LOGGER.debug("Thuiswatts Eufy live signal refused: %s", resp.status)

    async def _upload_foto(self, foto_id: str, data: bytes) -> bool:
        """The photo of a ring to our server, in parts (its Caddy takes 64 kB per request). True when it came in whole."""
        text = base64.b64encode(data).decode("ascii")
        delen = [text[i:i + 45_000] for i in range(0, len(text), 45_000)] or [""]
        if len(delen) > 12:
            return False
        klaar = False
        for nr, deel in enumerate(delen):
            await self.session.async_ensure_token_valid()
            async with self._http.post(
                f"{self.server}{PATH_EUFY_FOTO}",
                json={"id": foto_id, "deel": nr, "delen": len(delen), "data": deel},
                headers=self._headers(),
                timeout=ClientTimeout(total=EUFY_FOTO_TIMEOUT),
            ) as resp:
                if resp.status >= 400:
                    return False
                klaar = bool((await resp.json(content_type=None) or {}).get("klaar"))
        return klaar

    async def _execute_samsung(self, command_id: str, machine: Any, actie: Any) -> None:
        """Start, pause or stop a local Samsung washer/dryer (DIR-2075).

        The allowlist (three actions) is the first guard; the client checks Smart
        Control as the second. A refusal or no answer is reported as refused.
        """
        if not self.remote_enabled:
            reason, why = "remote control is switched off", "bediening_uit"
        elif not isinstance(machine, str) or not machine:
            reason, why = "no machine id", "niet_gevonden"
        elif actie not in SAMSUNG_ACTIONS:
            reason, why = f"action {actie!r} not allowed", "geweigerd"
        else:
            reason = why = None
        if reason is not None:
            _LOGGER.warning("Refused Thuiswatts samsung %s (%s): %s", command_id, machine, reason)
            await self._report_done(command_id, None, None, refused=True, extra={"reden": why})
            return
        try:
            state = await self.samsung.control(machine, actie)
            staat = state.get("fase") or ("gepauzeerd" if state.get("gepauzeerd") else "ok")
            await self._report_done(command_id, staat, None, refused=False)
        except SamsungError as err:
            _LOGGER.warning("Thuiswatts samsung %s for %s refused: %s", command_id, machine, err.reason)
            why = "geen_antwoord" if err.reason in ("timeout", "closed") else err.reason[:30]
            await self._report_done(command_id, None, None, refused=True, extra={"reden": why})
        except Exception as err:  # noqa: BLE001 - any failure is reported as refused
            _LOGGER.warning("Thuiswatts samsung %s for %s failed: %s", command_id, machine, type(err).__name__)
            await self._report_done(command_id, None, None, refused=True, extra={"reden": "fout"})

    async def _execute_machine(
        self, command_id: str, entity_id: str, domain: str, option: Any
    ) -> None:
        """Start, pause or stop a washing machine or dryer; report what HA says then.

        A machine whose own remote control is off refuses in HA itself (for
        SmartThings a ServiceValidationError); that is reported as refused.
        """
        data: dict[str, Any] = {"entity_id": entity_id}
        if domain == "select":
            data["option"] = option
        failed = False
        try:
            async with asyncio.timeout(SERVICE_TIMEOUT):
                await self.hass.services.async_call(
                    domain, MACHINE_SERVICES[domain], data, blocking=True
                )
        except Exception as err:  # noqa: BLE001 - any failure is reported as refused
            _LOGGER.warning(
                "Thuiswatts command %s for %s failed: %s", command_id, entity_id, err
            )
            failed = True
        # A select shows the machine's state: wait until it says what was asked.
        if not failed and domain == "select":
            for _ in range(int(STATE_WAIT / 0.2)):
                state = self.hass.states.get(entity_id)
                if state is not None and state.state == option:
                    break
                await asyncio.sleep(0.2)
        state = self.hass.states.get(entity_id)
        await self._report_done(
            command_id, state.state if state else None, None, refused=failed
        )

    async def _execute_media(
        self, command_id: str, entity_id: str, service: str, volume: Any
    ) -> None:
        """Switch a media player on or off, pause, play or set its volume (DIR-2082); report what HA says then."""
        data: dict[str, Any] = {"entity_id": entity_id}
        if service == "volume_set":
            data["volume_level"] = volume_level(volume)
        failed = False
        try:
            async with asyncio.timeout(SERVICE_TIMEOUT):
                await self.hass.services.async_call(MEDIA_DOMAIN, service, data, blocking=True)
        except Exception as err:  # noqa: BLE001 - any failure is reported as refused
            _LOGGER.warning("Thuiswatts command %s for %s failed: %s", command_id, entity_id, err)
            failed = True

        def reached() -> bool:
            state = self.hass.states.get(entity_id)
            if state is None or state.state not in MEDIA_EXPECTED[service]:
                return False
            return service != "volume_set" or state.attributes.get("volume_level") == data["volume_level"]

        if not failed:
            for _ in range(int(MEDIA_WAIT / 0.2)):
                if reached():
                    break
                await asyncio.sleep(0.2)
        state = self.hass.states.get(entity_id)
        level = state.attributes.get("volume_level") if state else None
        await self._report_done(
            command_id,
            state.state if state else None,
            None,
            refused=failed,
            volume=level if isinstance(level, (int, float)) and not isinstance(level, bool) else None,
        )

    async def _execute_bedien(self, command_id: str, entity_id: Any, service: Any, data: Any) -> None:
        """Any controllable device (DIR-2082-2): the table checked again here, the service, then what HA shows."""
        if not self.remote_enabled:
            reason: str | None = "remote control is switched off"
        else:
            try:
                reason = bedien_refusal(self.hass, entity_id, service, data)
            except Exception:  # noqa: BLE001 - what cannot be checked is refused; the loop never dies on it
                _LOGGER.exception("Thuiswatts could not check command %s", command_id)
                reason = "could not be checked"
        if reason is not None:
            # Never call a service, and never report the state of a refused entity.
            _LOGGER.warning("Refused Thuiswatts command %s for %s (%s): %s", command_id, entity_id, service, reason)
            await self._report_done(command_id, None, None, refused=True)
            return
        domain = entity_id.split(".", 1)[0]
        reached = confirmation(domain, service, data)
        failed = False
        self._getikt[entity_id] = time.monotonic() + TIK_RECENT
        try:
            async with asyncio.timeout(SERVICE_TIMEOUT):
                await self.hass.services.async_call(domain, service, {**data, "entity_id": entity_id}, blocking=True)
        except Exception as err:  # noqa: BLE001 - any failure is reported as refused
            _LOGGER.warning("Thuiswatts command %s for %s failed: %s", command_id, entity_id, err)
            failed = True
        # DIR-2127: the answer goes as soon as Home Assistant took the command. Until 0.3.5 it waited up to 8 s for the
        # device to show it, and the next command waited behind it (Joost 19-12: a lamp 6 to 18 s). The state only
        # when HA already shows it (or the device is gone); otherwise none, and the report on the change brings it.
        state = self.hass.states.get(entity_id)
        shown = state is not None and (failed or reached is None or reached(state) or state.state == "unavailable")
        await self._report_done(
            command_id,
            state.state if shown else None,
            _number(state.attributes.get("brightness")) if state and domain == COMMAND_DOMAIN else None,
            refused=failed,
            ba=report_fields(state)["ba"] if state else None,
        )

    async def _execute_radio(self, command_id: str, entity_id: Any, url: Any, name: Any) -> None:
        """A radio station on a speaker, at a member's tap (DIR-2248); checked again here (radio.py)."""
        if not self.remote_enabled:
            reason: str | None = "remote control is switched off"
        else:
            try:
                reason = radio_refusal(self.hass, entity_id, url, name)
            except Exception:  # noqa: BLE001 - what cannot be checked is refused; the loop never dies on it
                _LOGGER.exception("Thuiswatts could not check command %s", command_id)
                reason = "could not be checked"
        if reason is not None:
            _LOGGER.warning("Refused Thuiswatts radio %s for %s: %s", command_id, entity_id, reason)
            await self._report_done(command_id, None, None, refused=True)
            return
        failed = False
        self._getikt[entity_id] = time.monotonic() + TIK_RECENT
        try:
            async with asyncio.timeout(SERVICE_TIMEOUT):
                await self.hass.services.async_call(
                    MEDIA_DOMAIN, "play_media", radio_data(self.hass, entity_id, url, name), blocking=True
                )
        except Exception as err:  # noqa: BLE001 - any failure is reported as refused
            _LOGGER.warning("Thuiswatts radio %s for %s failed: %s", command_id, entity_id, err)
            failed = True
        # the speaker needs a moment to fetch the stream: the state only when it already plays, else the report brings it
        state = self.hass.states.get(entity_id)
        shown = state is not None and (failed or state.state in ("playing", "buffering"))
        await self._report_done(command_id, state.state if shown else None, None, refused=failed)

    async def _report_done(
        self,
        command_id: str,
        staat: str | None,
        brightness: Any,
        *,
        refused: bool,
        volume: float | None = None,
        ba: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        """POST the outcome of one command; a failure here is only logged."""
        body = {"id": command_id, "staat": staat, "b": brightness, "geweigerd": refused, **(extra or {})}
        if volume is not None:
            body["volume"] = volume
        if ba is not None:
            body["ba"] = ba
        try:
            async with self._http.post(
                f"{self.server}{PATH_KLAAR}",
                json=body,
                headers=self._headers(),
                timeout=ClientTimeout(total=KLAAR_TIMEOUT),
            ) as resp:
                if resp.status >= 400:
                    _LOGGER.debug("Thuiswatts klaar answered %s", resp.status)
        except (ClientError, TimeoutError) as err:
            _LOGGER.debug("Could not report command %s: %s", command_id, err)
