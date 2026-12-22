"""Calex koppelen (DIR-2094): Calex lamps through Home Assistant's own Tuya integration and the Calex app (route A).

Calex runs on Tuya. Home Assistant's built-in Tuya integration logs in with the resident's own app account: he types
the User Code from his Calex app, then scans a QR code with that app and confirms there. No developer account, no
cloud project of ours, no token on our server (decision 896033b8, DIR-2091). This module walks that same flow from the
Thuiswatts app, step by step, the way Home Assistant's own screen does:

    start    a backup of the configuration first, then Tuya's flow (or the re-login flow HA started itself)
    code     the User Code goes into Tuya's own field; Tuya answers with a QR code (or "not recognised")
    gescand  the resident scanned and confirmed in the Calex app; HA finishes the login (or shows a new QR)
    stop     the flow we started is closed

What the app shows comes in the report as `calex`: whether a Tuya coupling is there, how many devices it brings, and
the step of a flow a member started (the QR's content while it waits for the scan, never the User Code itself).

A coupling that is there stays (P10): with a Tuya entry in HA, start is refused, because Tuya's flow sets no unique id
and a second login would make a second entry for the same devices. A Tuya entry that needs a new login is re-logged in
through the flow Home Assistant itself started for it. New devices in the Calex app come in by themselves: Tuya adds
them live (HA 2026.12.2, tuya/coordinator.py add_device), no reload. Locks, alarm panels and cameras that Tuya may bring
are never reported or operated by this integration (REFUSED_DOMAINS, bediening.py); that holds for every integration.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import logging
import re
import time
from typing import Any

from homeassistant.config_entries import SOURCE_REAUTH, SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType, UnknownFlow
from homeassistant.helpers import device_registry as dr

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

COMMAND_CALEX = "calex"
TUYA = "tuya"
CALEX_ACTIES = frozenset({"start", "code", "gescand", "stop"})
USER_CODE_VELD = "user_code"
# Tuya's User Code is a short code the app shows; its exact form is not published, so we only keep out what can never
# be one (spaces, markup, very long). Tuya itself says whether it is right.
USER_CODE = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
QR = re.compile(r"^tuyaSmart--qrLogin\?token=[A-Za-z0-9_.-]{1,300}$")
KLAAR_HOUDEN = 600  # seconds a finished flow stays in the report, so the app can say Gekoppeld or why not

# Our own Dutch words for Tuya's steps and errors: HA has no Dutch text for Tuya, and its English one talks of the
# Smart Life app.
FOUT_CODE = "Deze code werd niet herkend. Typ hem precies over uit de Calex-app: hoofdletters en kleine letters tellen."
FOUT_SCAN = "Nog niet bevestigd in de Calex-app. Scan de nieuwe code hieronder en tik in de Calex-app op Bevestigen."
FOUT_ANDERS = "Dat lukte niet. Probeer het opnieuw."


def qr_van(step: dict[str, Any] | None) -> str | None:
    """The QR's content from Tuya's scan step (a QrCodeSelector in its schema), or None."""
    schema = (step or {}).get("data_schema")
    for waarde in (getattr(schema, "schema", None) or {}).values() if schema is not None else ():
        config = getattr(waarde, "config", None)
        data = config.get("data") if isinstance(config, dict) else None
        if isinstance(data, str) and QR.match(data):
            return data
    return None


def stap_van(step: dict[str, Any] | None) -> str:
    """What Tuya's step asks: code (the User Code), qr (scan it), bevestig (a re-login that only needs a yes), or anders."""
    if not step or step.get("type") != FlowResultType.FORM:
        return "anders"
    sid = step.get("step_id")
    if sid in ("user", "reauth_user_code"):
        return "code"
    if sid == "scan":
        return "qr" if qr_van(step) else "anders"
    if sid == "reauth_confirm":
        return "bevestig"
    return "anders"


class Calex:
    """The Tuya coupling of one house, and the one flow a member started from the app."""

    def __init__(self, hass: HomeAssistant, changed: Callable[[], None], backup: Callable[[str | None], Awaitable[None]]) -> None:
        self.hass = hass
        self._changed = changed
        self._backup = backup  # the same backup as Gevonden in je huis (ontdekt.py)
        self._flow_id: str | None = None
        self._staat: dict[str, Any] = {}
        self._klaar: dict[str, Any] | None = None
        self._taak: asyncio.Task | None = None

    # --- the report -----------------------------------------------------------------------------------------------

    def _entries(self) -> list[Any]:
        return list(self.hass.config_entries.async_entries(TUYA))

    def _reauth_flow(self) -> str | None:
        """The re-login flow Home Assistant started for a Tuya entry, if any."""
        for f in self.hass.config_entries.flow.async_progress_by_handler(TUYA):
            if (f.get("context") or {}).get("source") == SOURCE_REAUTH:
                return f["flow_id"]
        return None

    def _apparaten(self) -> int:
        reg = dr.async_get(self.hass)
        ids: set[str] = set()
        for entry in self._entries():
            ids.update(d.id for d in dr.async_entries_for_config_entry(reg, entry.entry_id) if d.disabled_by is None)
        return len(ids)

    def _lopend(self) -> bool:
        return self._flow_id is not None and self.hass.config_entries.flow._progress.get(self._flow_id) is not None  # noqa: SLF001 - read only

    def report(self) -> dict[str, Any]:
        """{staat, apparaten, stap?}: staat uit (no Tuya coupling), gekoppeld, opnieuw (log in again), weg (not loaded)."""
        entries = self._entries()
        if not entries:
            staat = "uit"
        elif self._reauth_flow() or any(e.state == ConfigEntryState.SETUP_ERROR for e in entries):
            staat = "opnieuw"
        elif any(e.state == ConfigEntryState.LOADED for e in entries):
            staat = "gekoppeld"
        else:
            staat = "weg"
        uit: dict[str, Any] = {"v": 1, "staat": staat, "apparaten": self._apparaten() if entries else 0}
        if self._flow_id and not self._lopend() and self._staat.get("fase") not in ("backup", "bezig"):
            self._flow_id, self._staat = None, {}  # the flow ended in HA (timed out, closed there): nothing to show
        if self._staat:
            uit["stap"] = {k: v for k, v in self._staat.items() if v is not None}
        elif self._klaar and time.monotonic() - self._klaar["_t"] <= KLAAR_HOUDEN:
            uit["stap"] = {k: v for k, v in self._klaar.items() if not k.startswith("_")}
        return uit

    # --- a member's tap ---------------------------------------------------------------------------------------------

    def refusal(self, actie: Any, code: Any) -> str | None:
        """Why this tap is refused here, whatever the server sent, or None."""
        if actie not in CALEX_ACTIES:
            return "unknown action"
        if actie == "start":
            if self._taak is not None and not self._taak.done():
                return "already busy"
            if self._entries() and not self._reauth_flow():
                return "a Tuya coupling is already there (P10)"
            return None
        if actie == "stop":
            return None
        if not self._lopend():
            return "no Calex flow of ours"
        soort = self._staat.get("soort")
        if actie == "code" and (soort != "code" or not (isinstance(code, str) and USER_CODE.match(code))):
            return "no valid user code"
        if actie == "gescand" and soort != "qr":
            return "not at the scan step"
        return None

    def start(self, actie: str, code: str | None) -> None:
        """Walk the flow in the background; the command is answered at once, the report shows each step."""
        if self._taak is not None and not self._taak.done():
            self._taak.cancel()
        self._taak = self.hass.async_create_background_task(self._loop(actie, code), f"{DOMAIN} calex {actie}")

    def _zet(self, **staat: Any) -> None:
        self._staat = {k: v for k, v in staat.items() if v is not None}
        self._changed()

    def _af(self, fase: str, **rest: Any) -> None:
        self._flow_id, self._staat = None, {}
        self._klaar = {"fase": fase, "_t": time.monotonic(), **{k: v for k, v in rest.items() if v is not None}}
        self._changed()

    async def _loop(self, actie: str, code: str | None) -> None:
        flows = self.hass.config_entries.flow
        try:
            if actie == "stop":
                if self._flow_id and self._lopend() and getattr(flows._progress.get(self._flow_id), "source", None) == SOURCE_USER:  # noqa: SLF001
                    flows.async_abort(self._flow_id)
                self._flow_id, self._staat, self._klaar = None, {}, None
                self._changed()
                return
            if actie == "start":
                self._klaar = None
                self._zet(fase="backup")
                await self._backup(TUYA)
                self._zet(fase="bezig")
                self._flow_id = self._reauth_flow()
                if self._flow_id:
                    result = await flows.async_configure(self._flow_id)  # the step as HA's own screen opens it
                else:
                    if self._entries():  # one came meanwhile: never a second coupling
                        self._af("mislukt", reden="al_gekoppeld")
                        return
                    result = await flows.async_init(TUYA, context={"source": SOURCE_USER})
                    self._flow_id = result.get("flow_id")
            elif actie == "code":
                self._zet(fase="bezig", soort="code")
                result = await flows.async_configure(self._flow_id, {USER_CODE_VELD: code})
            else:  # gescand
                self._zet(fase="bezig", soort="qr")
                result = await flows.async_configure(self._flow_id, {})
            await self._volg(result)
        except asyncio.CancelledError:
            raise
        except UnknownFlow:
            self._af("mislukt", reden="weg")
        except Exception as err:  # noqa: BLE001 - the app shows it failed; HA logs the rest
            _LOGGER.warning("Thuiswatts: Calex %s failed: %s", actie, type(err).__name__)
            self._af("mislukt", reden="fout")

    async def _volg(self, result: dict[str, Any]) -> None:
        """Walk on until the resident has to do something (the code, the scan) or the flow ends."""
        for _ in range(3):
            t = result.get("type")
            # the flow id only (no code, no token): HA leaves a user's flows out of its progress list
            _LOGGER.debug("Thuiswatts: Calex flow %s: %s %s", self._flow_id, t, result.get("step_id") or result.get("reason"))
            if t == FlowResultType.CREATE_ENTRY or (t == FlowResultType.ABORT and result.get("reason") == "reauth_successful"):
                self._af("klaar", apparaten=self._apparaten())
                return
            if t == FlowResultType.ABORT:
                self._af("mislukt", reden=str(result.get("reason") or "fout")[:40])
                return
            soort = stap_van(result)
            if soort == "bevestig":  # a re-login: the tap on Opnieuw inloggen was the yes
                result = await self.hass.config_entries.flow.async_configure(self._flow_id, {})
                continue
            fout = None
            if result.get("errors"):
                fout = FOUT_CODE if soort == "code" else FOUT_SCAN if soort == "qr" else FOUT_ANDERS
            if soort == "code":
                self._zet(fase="stap", soort="code", fout=fout)
            elif soort == "qr":
                self._zet(fase="stap", soort="qr", qr=qr_van(result), fout=fout)
            else:
                self._af("mislukt", reden="onbekende_stap", stap=str(result.get("step_id") or "")[:40] or None)
            return
        self._af("mislukt", reden="fout")

    def cancel(self) -> None:
        if self._taak is not None:
            self._taak.cancel()
