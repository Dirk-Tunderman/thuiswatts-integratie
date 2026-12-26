"""Gevonden in je huis (DIR-2090): the devices Home Assistant discovered, added with one tap in the Thuiswatts app.

Home Assistant finds devices on the house's network by itself (zeroconf, SSDP, DHCP, Bluetooth, USB and more) and
keeps each as a config flow that waits for someone to open it. This module reports those flows to our server and, on
a member's tap in the app (the tap is the resident's approval), walks the flow exactly as Home Assistant's own screen
does: a backup of the configuration first, then the flow's current step, then the next.

What a resident must do himself (press the button on a bridge, allow the connection on the tv, type the code the tv
shows, log in at the brand) is reported as the step it is; the app shows it as a short instruction and the flow goes
on once it is done. A step that asks for more than that (an address, a password, a key) is left to the installer.

What the house already has, by any integration, is not offered again (DIR-2442, al_gekoppeld.py): the report says of
each find whether it is coupled, maybe coupled, a second one or new, and a tap on a coupled one is refused.

Only integrations that Home Assistant itself ships, never a custom one or a HACS package (P8). Never an integration
whose devices are locks, alarm panels or cameras; a protocol that carries every kind of device (ESPHome, Matter, Zigbee,
Z-Wave, HomeKit) is allowed, and what it later creates is still never reported or operated (api.py, bediening.py).
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
import logging
import re
import time
from typing import Any

from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.data_entry_flow import (
    EVENT_DATA_ENTRY_FLOW_PROGRESSED,
    FlowResultType,
    InvalidData,
    UnknownFlow,
)
from homeassistant.helpers.hassio import is_hassio
from homeassistant.loader import Integration, async_get_integrations

from .al_gekoppeld import NIET_VERGELIJKEN, ding, oordeel, vondst, zelfde
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

COMMAND_TOEVOEGEN = "toevoegen"
TOEVOEGEN_ACTIES = frozenset({"start", "verder", "opnieuw"})

# The sources of a flow Home Assistant started by itself on finding a device. Never "user", "import", "reauth" or
# "ignore": those are not "found".
DISCOVERY_SOURCES = frozenset({
    "zeroconf", "ssdp", "dhcp", "homekit", "bluetooth", "usb", "mqtt", "discovery",
    "integration_discovery", "hardware", "hassio",
})
REFUSED_PLATFORMS = ("lock", "alarm_control_panel", "camera")
# Protocols whose stick, server or board carries every kind of device: allowed although HA ships a lock or camera
# platform for them. HomeKit is checked per accessory (its category) below.
PROTOCOLS = frozenset({"esphome", "matter", "zha", "zwave_js", "homekit_controller", "deconz", "mqtt", "otbr", "thread"})
HOMEKIT_REFUSED = re.compile(r"lock|security|alarm|camera|doorbell|door|garage|gate", re.IGNORECASE)

# Steps where the resident does something at the device itself, recognised by Home Assistant's own step id.
KNOP_STAPPEN = frozenset({"link"})  # press a button on the bridge, then we try again by ourselves
TOESTAAN_STAPPEN = frozenset({"pairing", "encrypted_pairing", "authorize"})  # allow it on the device; one try per tap
CODE_VELD = re.compile(r"pin|code", re.IGNORECASE)  # the one field: the code the device shows
CODE = re.compile(r"^[A-Za-z0-9-]{1,16}$")

MAX_ONTDEKT = 40
KNOP_POGINGEN = 40  # tries, KNOP_PAUZE s apart: two minutes to walk to the bridge
KNOP_PAUZE = 3
MAX_AUTO = 6  # confirm steps walked by ourselves in one tap; a flow never loops on us
KLAAR_HOUDEN = 600  # seconds a finished flow stays in the report, so the app can say Toegevoegd
BACKUP_TIMEOUT = 600


def _tekst(value: Any, n: int) -> str | None:
    return value.strip()[:n] if isinstance(value, str) and value.strip() else None


def velden(schema: Any) -> list[dict[str, Any]]:
    """The fields of a form's schema: [{naam, nodig}], nodig = required without a default."""
    uit: list[dict[str, Any]] = []
    for key in (getattr(schema, "schema", None) or {}) if schema is not None else {}:
        naam = getattr(key, "schema", key)
        if not isinstance(naam, str):
            continue
        soort = type(key).__name__
        verplicht = soort == "Required" or soort == "str"
        default = getattr(key, "default", None)
        heeft_default = callable(default) and type(default).__name__ != "Undefined"
        if soort == "Required" and heeft_default:
            try:
                heeft_default = default() not in (None, "")  # an empty default is still a question (SolarEdge's site id)
            except Exception:  # noqa: BLE001 - a default we cannot read counts as none
                heeft_default = False
        uit.append({"naam": naam, "nodig": verplicht and not heeft_default})
    return uit


def soort_van(step: dict[str, Any] | None) -> tuple[str, str | None]:
    """What a flow's current step asks of the resident: (soort, the code field or None).

    bevestig: nothing but a yes (the tap is the yes); knop: press a button on the device, then it goes on; toestaan:
    allow it on the device; code: type the code the device shows; login: log in at the brand (OAuth); wacht: Home
    Assistant is busy; samen: more than that (an address, a password, a choice), left to the installer.
    """
    if not step:
        return "bevestig", None
    t = step.get("type")
    if t == FlowResultType.EXTERNAL_STEP:
        return "login", None
    if t == FlowResultType.SHOW_PROGRESS:
        return "wacht", None
    if t != FlowResultType.FORM:
        return "samen", None
    alle = velden(step.get("data_schema"))
    nodig = [v for v in alle if v["nodig"]]
    sid = step.get("step_id") or ""
    if not nodig:
        if sid in KNOP_STAPPEN:
            return "knop", None
        if sid in TOESTAAN_STAPPEN:
            return "toestaan", None
        return "bevestig", None
    if len(nodig) == 1 and CODE_VELD.search(nodig[0]["naam"]):
        return "code", nodig[0]["naam"]
    return "samen", None


def toegestaan(integration: Any, flow: dict[str, Any]) -> bool:
    """Only an integration Home Assistant ships, and never one for locks, alarm panels or cameras."""
    if not isinstance(integration, Integration) or not integration.is_built_in or integration.domain == DOMAIN:
        return False
    if integration.domain in PROTOCOLS:
        if integration.domain == "homekit_controller":
            tp = (flow.get("context") or {}).get("title_placeholders") or {}
            return not HOMEKIT_REFUSED.search(str(tp.get("category") or ""))
        return True
    try:
        return not integration.platforms_exists(REFUSED_PLATFORMS)
    except Exception:  # noqa: BLE001 - when we cannot tell, it is not offered
        return False


def _schoon(tekst: str, placeholders: dict[str, Any] | None) -> str:
    """A step's description from Home Assistant, as plain text: placeholders filled, images and markup out."""
    if placeholders:
        tekst = re.sub(r"\{(\w+)\}", lambda m: str(placeholders.get(m.group(1), m.group(0))), tekst)
    tekst = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", tekst)  # images
    tekst = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", tekst)  # links: the words only
    tekst = re.sub(r"[*_`#]+", "", tekst)
    return re.sub(r"\s+", " ", tekst).strip()


class Ontdekker:
    """The discovered devices of one house, and the flows a member started from the app."""

    def __init__(self, hass: HomeAssistant, changed: Callable[[], None]) -> None:
        self.hass = hass
        self._changed = changed  # report now: the app sees a new step within seconds
        self._staat: dict[str, dict[str, Any]] = {}  # flow_id -> what the app shows for a flow it started
        self._klaar: dict[str, dict[str, Any]] = {}  # flow_id -> a finished item, kept KLAAR_HOUDEN s
        self._taken: dict[str, asyncio.Task] = {}
        self._gebackupt: set[str] = set()
        self._namen: dict[str, dict[str, Any]] = {}  # flow_id -> {n, merk}, for a flow that is gone when it ends

    # --- the report -----------------------------------------------------------------------------------------------

    def _flow(self, flow_id: str) -> Any:
        return self.hass.config_entries.flow._progress.get(flow_id)  # noqa: SLF001 - read only, like HA's own screen

    def _cur_step(self, flow_id: str) -> dict[str, Any] | None:
        try:
            return getattr(self._flow(flow_id), "cur_step", None)
        except Exception:  # noqa: BLE001 - an HA without it: decided on the tap
            return None

    async def _kandidaten(self) -> list[tuple[dict[str, Any], Integration]]:
        flows = [
            f for f in self.hass.config_entries.flow.async_progress()
            if (f.get("context") or {}).get("source") in DISCOVERY_SOURCES and f.get("handler") != DOMAIN
        ]
        if not flows:
            return []
        integrations = await async_get_integrations(self.hass, {f["handler"] for f in flows})
        return [(f, integrations.get(f["handler"])) for f in flows if toegestaan(integrations.get(f["handler"]), f)]

    # --- is it already in the house (DIR-2442) ----------------------------------------------------------------------

    def _dingen(self) -> list[dict[str, Any]]:
        """Everything the house has: each device with its entries, and each entry without a device."""
        from homeassistant.helpers import device_registry as dr  # noqa: PLC0415

        entries = {
            e.entry_id: e for e in self.hass.config_entries.async_entries()
            if e.source != "ignore" and e.domain not in NIET_VERGELIJKEN
        }
        uit: list[dict[str, Any]] = []
        met_apparaat: set[str] = set()
        registry = dr.async_get(self.hass)
        for item in registry.devices:  # entries on new HA, ids on old
            device = registry.async_get(item) if isinstance(item, str) else item
            if device is None or str(getattr(device, "entry_type", "") or "").endswith("service"):
                continue
            ids = {getattr(device, "config_entry_id", None), *(getattr(device, "config_entries", None) or ())}
            eigen = [entries[i] for i in ids if i in entries]
            if not eigen:
                continue
            met_apparaat.update(e.entry_id for e in eigen)
            d = ding(device.name_by_user or device.name, [e.domain for e in eigen], device.manufacturer, device.model,
                     {e.domain: e.unique_id for e in eigen if e.unique_id})
            for soort, waarde in getattr(device, "connections", None) or ():
                (d["k"].mac if soort in ("mac", "bluetooth") else d["k"].id)(waarde)
            for identifier in getattr(device, "identifiers", None) or ():
                d["k"].id(identifier[1])
            d["k"].id(getattr(device, "serial_number", None))
            d["k"].host(getattr(device, "configuration_url", None))
            for entry in eigen:
                _uit_entry(d, entry)
            uit.append(d)
        for entry_id, entry in entries.items():
            if entry_id not in met_apparaat:
                d = ding(entry.title, [entry.domain], uniek={entry.domain: entry.unique_id} if entry.unique_id else None)
                _uit_entry(d, entry)
                uit.append(d)
        return uit

    def _vondst(self, flow: dict[str, Any], naam: str) -> dict[str, Any]:
        obj = self._flow(flow["flow_id"])
        return vondst(flow["flow_id"], flow["handler"], (flow.get("context") or {}).get("unique_id"), getattr(obj, "init_data", None), naam)

    def _oordelen(self, flows: list[tuple[dict[str, Any], str]]) -> dict[str, dict[str, Any]]:
        """{flow_id: {gekeken, al, met, zelfde}}, or {} when this HA cannot tell: the server then judges by brand."""
        try:
            dingen = self._dingen()
            vondsten = [self._vondst(flow, naam) for flow, naam in flows]
            dubbel = zelfde(vondsten)
            uit = {}
            for v in vondsten:
                al, met = oordeel(v, dingen)
                uit[v["flow"]] = {k: w for k, w in {"gekeken": True, "al": al, "met": _tekst(met, 80), "zelfde": dubbel.get(v["flow"])}.items() if w}
            return uit
        except Exception as err:  # noqa: BLE001 - a house we cannot check still reports what it found
            _LOGGER.warning("Thuiswatts: could not compare the found devices (%s)", type(err).__name__)
            return {}

    async def report(self) -> list[dict[str, Any]]:
        """The discovered devices for the report: [{f, h, n, merk, st, src, soort, ...what the app shows now}]."""
        nu = time.monotonic()
        for fid in [k for k, v in self._klaar.items() if nu - v["_t"] > KLAAR_HOUDEN]:
            del self._klaar[fid]
        uit: list[dict[str, Any]] = []
        namen: list[tuple[dict[str, Any], str]] = []
        for flow, integration in (await self._kandidaten())[:MAX_ONTDEKT]:
            fid = flow["flow_id"]
            tp = (flow.get("context") or {}).get("title_placeholders") or {}
            soort, veld = soort_van(self._cur_step(fid))
            item = {
                "f": fid,
                "h": flow["handler"],
                "n": _tekst(tp.get("name"), 80) or _tekst(tp.get("device"), 80) or _tekst(tp.get("model"), 80) or _tekst(integration.name, 80),
                "merk": _tekst(integration.name, 60),
                "st": _tekst(flow.get("step_id"), 40),
                "src": flow["context"]["source"],
                "soort": soort,
            }
            if veld:
                item["veld"] = veld
            self._namen[fid] = {"n": item["n"], "merk": item["merk"]}
            namen.append((flow, item["n"] or ""))
            # what the app shows now: the step of a flow a member started, or why it ended (it may be tried again)
            if fid in self._staat:
                item.update({k: v for k, v in self._staat[fid].items() if not k.startswith("_")})
            elif fid in self._klaar:
                item.update({k: v for k, v in self._klaar[fid].items() if not k.startswith("_") and k not in ("f", "h", "n", "merk")})
            uit.append(item)
        oordelen = self._oordelen(namen) if namen else {}
        for item in uit:
            item.update(oordelen.get(item["f"], {}))
        seen = {i["f"] for i in uit}
        uit.extend({k: v for k, v in i.items() if not k.startswith("_")} for fid, i in self._klaar.items() if fid not in seen)
        return uit

    # --- a member's tap ---------------------------------------------------------------------------------------------

    async def refusal(self, flow_id: Any, actie: Any, code: Any) -> str | None:
        """Why this tap is refused here, whatever the server sent, or None."""
        if actie not in TOEVOEGEN_ACTIES:
            return "unknown action"
        if not isinstance(flow_id, str) or self._flow(flow_id) is None:
            return "no such discovered device"
        flow, integration = next(((f, i) for f, i in await self._kandidaten() if f["flow_id"] == flow_id), (None, None))
        if flow is None:
            return "not a discovered device of an allowed integration"
        # the house is asked again at the tap: something coupled since the report is never added twice (DIR-2442)
        if actie != "verder" and self._oordelen([(flow, _tekst(integration.name, 80) or "")]).get(flow_id, {}).get("al") == "ja":
            return "already in the house"
        if actie == "verder" and self._staat.get(flow_id, {}).get("soort") == "code" and not (isinstance(code, str) and CODE.match(code)):
            return "no valid code"
        return None

    def start(self, flow_id: str, actie: str, code: str | None) -> None:
        """Walk the flow in the background; the command is answered at once, the report shows each step."""
        taak = self._taken.get(flow_id)
        if taak is not None and not taak.done():
            if actie == "verder" and self._staat.get(flow_id, {}).get("soort") == "knop":
                return  # already trying again by itself
            taak.cancel()
        self._taken[flow_id] = self.hass.async_create_background_task(
            self._loop(flow_id, actie, code), f"{DOMAIN} toevoegen {flow_id}"
        )

    def _zet(self, flow_id: str, **staat: Any) -> None:
        self._staat[flow_id] = {k: v for k, v in staat.items() if v is not None}
        self._changed()

    async def _loop(self, flow_id: str, actie: str, code: str | None) -> None:
        handler = getattr(self._flow(flow_id), "handler", None)
        vorige = dict(self._staat.get(flow_id, {}))  # the step the resident saw: a code goes into its field
        self._klaar.pop(flow_id, None)  # tried again: the earlier outcome is gone
        try:
            if flow_id not in self._gebackupt:
                self._zet(flow_id, fase="backup")
                await self._backup(handler)
                self._gebackupt.add(flow_id)
            self._zet(flow_id, fase="bezig")
            flow_mgr = self.hass.config_entries.flow
            if actie == "verder" and vorige.get("soort") == "code":
                result = await flow_mgr.async_configure(flow_id, {vorige.get("veld") or "pin": code})
            elif actie == "verder":
                result = await flow_mgr.async_configure(flow_id, {})
            else:  # start or opnieuw: the step as Home Assistant's own screen opens it
                result = await flow_mgr.async_configure(flow_id)
            await self._volg(flow_id, handler, result)
        except asyncio.CancelledError:
            raise
        except UnknownFlow:
            self._af(flow_id, handler, "mislukt", reden="weg")
        except InvalidData:
            await self._toon_stap(flow_id, handler, self._cur_step(flow_id), fout="De code klopt niet.")
        except _GeenBackup as err:
            _LOGGER.warning("Thuiswatts: no backup before adding %s: %s", handler, err)
            self._af(flow_id, handler, "mislukt", reden="backup")
        except Exception as err:  # noqa: BLE001 - the app shows it failed; HA logs the rest
            _LOGGER.warning("Thuiswatts: adding %s failed: %s", handler, err)
            self._af(flow_id, handler, "mislukt", reden="fout")

    def _staat_soort(self, flow_id: str) -> str | None:
        return self._staat.get(flow_id, {}).get("soort")

    async def _volg(self, flow_id: str, handler: str | None, result: dict[str, Any]) -> None:
        """Walk on from a step's result until the resident has to do something, or the flow ends."""
        flow_mgr = self.hass.config_entries.flow
        toegestaan_gevraagd = False
        for _ in range(MAX_AUTO):
            t = result.get("type")
            if t == FlowResultType.CREATE_ENTRY:
                self._af(flow_id, handler, "klaar", klaar=_tekst(result.get("title"), 80) or handler)
                return
            if t == FlowResultType.ABORT:
                reden = result.get("reason") or "fout"
                self._af(flow_id, handler, "mislukt", reden=_tekst(reden, 40), tekst=await self._vertaal(handler, f"abort.{reden}", result.get("description_placeholders")))
                return
            if t in (FlowResultType.EXTERNAL_STEP_DONE, FlowResultType.SHOW_PROGRESS_DONE):
                result = await flow_mgr.async_configure(flow_id)
                continue
            soort, _veld = soort_van(result)
            if soort == "bevestig" and not result.get("errors"):
                result = await flow_mgr.async_configure(flow_id, {})  # the tap was the yes
                continue
            if soort == "knop":
                await self._toon_stap(flow_id, handler, result)
                result = await self._probeer_knop(flow_id, handler, result)
                if result is None:
                    return
                continue
            if soort == "toestaan" and not result.get("errors") and not toegestaan_gevraagd:
                toegestaan_gevraagd = True
                await self._toon_stap(flow_id, handler, result)  # the instruction shows while the device asks
                result = await flow_mgr.async_configure(flow_id, {})
                continue
            await self._toon_stap(flow_id, handler, result)  # code, login, wacht, samen, or a step with an error
            return
        await self._toon_stap(flow_id, handler, result)

    async def _probeer_knop(self, flow_id: str, handler: str | None, result: dict[str, Any]) -> dict[str, Any] | None:
        """Press-the-button steps: try again every few seconds until the resident pressed it, at most two minutes."""
        step_id = result.get("step_id")
        for _ in range(KNOP_POGINGEN):
            nieuw = await self.hass.config_entries.flow.async_configure(flow_id, {})
            if nieuw.get("type") != FlowResultType.FORM or nieuw.get("step_id") != step_id:
                return nieuw
            await asyncio.sleep(KNOP_PAUZE)
        staat = dict(self._staat.get(flow_id, {}))
        staat["verlopen"] = True
        self._zet(flow_id, **staat)
        return None

    async def _toon_stap(self, flow_id: str, handler: str | None, step: dict[str, Any] | None, fout: str | None = None) -> None:
        soort, veld = soort_van(step)
        step = step or {}
        sid = step.get("step_id")
        placeholders = step.get("description_placeholders")
        errors = step.get("errors") or {}
        fout_tekst = fout
        if not fout_tekst and errors:
            key = next(iter(errors.values()))
            fout_tekst = await self._vertaal(handler, f"error.{key}", placeholders) or "Dat lukte nog niet."
        url = step.get("url") if soort == "login" and isinstance(step.get("url"), str) and step["url"].startswith("https://") else None
        self._zet(
            flow_id,
            fase="samen" if soort == "samen" else "stap",
            soort=soort,
            stap=_tekst(sid, 40),
            veld=veld,
            titel=await self._vertaal(handler, f"step.{sid}.title", placeholders) if sid else None,
            tekst=await self._vertaal(handler, f"step.{sid}.description", placeholders) if sid else None,
            fout=_tekst(fout_tekst, 200),
            url=url[:2000] if url else None,
        )

    def _af(self, flow_id: str, handler: str | None, fase: str, **rest: Any) -> None:
        """A flow that ended: kept a while for the app (Toegevoegd, or why not)."""
        self._staat.pop(flow_id, None)
        item = {"f": flow_id, "h": handler, "fase": fase, "_t": time.monotonic(), **self._namen.get(flow_id, {})}
        item.update({k: v for k, v in rest.items() if v is not None})
        self._klaar[flow_id] = item
        self._changed()

    async def _vertaal(self, handler: str | None, sleutel: str, placeholders: dict[str, Any] | None) -> str | None:
        """Home Assistant's own Dutch text for a step, error or abort of this integration, plain; English if none."""
        if not handler:
            return None
        from homeassistant.helpers.translation import async_get_translations  # noqa: PLC0415

        for taal in ("nl", "en"):
            try:
                t = await async_get_translations(self.hass, taal, "config", {handler})
            except Exception:  # noqa: BLE001 - no text is no failure
                return None
            if tekst := t.get(f"component.{handler}.config.{sleutel}"):
                return _tekst(_schoon(tekst, placeholders), 500)
        return None

    async def _backup(self, handler: str | None) -> None:
        """A backup of Home Assistant's configuration before it changes: the Supervisor's partial backup, or core's own."""
        naam = f"Thuiswatts voor {handler or 'een apparaat'}"
        async with asyncio.timeout(BACKUP_TIMEOUT):
            if is_hassio(self.hass) and self.hass.services.has_service("hassio", "backup_partial"):
                await self.hass.services.async_call(
                    "hassio", "backup_partial",
                    {"homeassistant": True, "homeassistant_exclude_database": True, "name": naam},
                    blocking=True,
                )
                return
            if self.hass.services.has_service("backup", "create"):
                await self.hass.services.async_call("backup", "create", {}, blocking=True)
                return
        raise _GeenBackup("no backup service")

    # --- Home Assistant moved a flow on by itself (a login came back, a wait ended) -------------------------------

    @callback
    def on_progressed(self, event: Event) -> None:
        flow_id = event.data.get("flow_id")
        if flow_id not in self._staat or self._staat_soort(flow_id) not in ("login", "wacht"):
            return
        taak = self._taken.get(flow_id)
        if taak is not None and not taak.done():
            return
        self._taken[flow_id] = self.hass.async_create_background_task(
            self._verder_vanzelf(flow_id), f"{DOMAIN} toevoegen {flow_id}"
        )

    async def _verder_vanzelf(self, flow_id: str) -> None:
        handler = getattr(self._flow(flow_id), "handler", None)
        try:
            await self._volg(flow_id, handler, await self.hass.config_entries.flow.async_configure(flow_id))
        except UnknownFlow:
            self._af(flow_id, handler, "mislukt", reden="weg")
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("Thuiswatts: adding %s failed: %s", handler, err)
            self._af(flow_id, handler, "mislukt", reden="fout")

    def listen(self) -> Callable[[], None]:
        return self.hass.bus.async_listen(EVENT_DATA_ENTRY_FLOW_PROGRESSED, self.on_progressed)

    def cancel(self) -> None:
        for taak in self._taken.values():
            taak.cancel()


def _uit_entry(d: dict[str, Any], entry: Any) -> None:
    """The host, MAC address or serial number an entry was set up with. Nothing else of its data is read."""
    data = entry.data or {}
    for key in ("host", "ip_address", "ip", "url"):
        d["k"].host(data.get(key))
    d["k"].mac(data.get("mac"))
    d["k"].id(data.get("serial") or data.get("serial_number"))


class _GeenBackup(Exception):
    """No way to make a backup here: nothing is added."""
