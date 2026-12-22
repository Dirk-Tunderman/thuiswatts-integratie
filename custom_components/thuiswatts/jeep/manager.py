"""Jeep in the Thuiswatts integration (DIR-2250): the car of this house, read only, kept in this house.

- The house keeps its own key pair and reports the public half; the app seals the Jeep login with it (../eufy/envelop.py,
  its own label). Our server only carries the sealed bytes; it cannot read them.
- The e-mail and password are kept here, in Home Assistant's own private storage, because Jeep's session ends after about
  an hour and the login is repeated then. They never leave this house except to Jeep's login site.
- Every 10 minutes the last state Jeep stored is read (never asked of the car itself) and goes in the report as `jeep`.
  Our server keeps it in memory only. No Home Assistant entity is made, so it is in no list, history or backup of
  entities.
- A login Jeep refuses is not tried again (an account can be blocked for that): the password is dropped and the app asks
  to log in again. A failure of Jeep's side waits longer each time.

What it never does: send anything to the car. The command type "jeep" knows only inloggen, uitloggen and verversen.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from contextlib import suppress
import logging
import time
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_create_clientsession
from homeassistant.helpers.storage import Store

import aiohttp

from ..eufy import envelop
from .cloud import JeepCloud, JeepFout
from .lees import auto, auto_id, heeft

_LOGGER = logging.getLogger(__name__)

INFO = b"thuiswatts-jeep-v1"
STORAGE_KEY = "thuiswatts_jeep"
STORAGE_VERSION = 1
ACTIES = frozenset({"inloggen", "uitloggen", "verversen"})
ELKE = 10 * 60  # seconds between reads of the state
MAX_WACHT = 2 * 3600  # after failures the wait doubles up to this
VERVERS_RUST = 60  # seconds: a tap on refresh reads again at most this often
MAX_AUTOS = 3

GEEN_AUTO = "Bij dit account staat geen auto. Log in met het account van je Jeep-app."
OPNIEUW = "Jeep liet ons niet meer inloggen. Log opnieuw in."


def maskeer(email: str) -> str:
    naam, _, domein = email.partition("@")
    return f"{naam[:1]}***@{domein}" if domein else "***"


class JeepManager:
    """One Jeep account per house."""

    def __init__(self, hass: HomeAssistant, changed: Callable[[], None], cloud_url: str | None = None) -> None:
        self.hass = hass
        self._changed = changed
        self._cloud_url = cloud_url  # TEST ONLY (configuration.yaml `thuiswatts: jeep_cloud:`): the fake cloud
        self._store: Store = Store(hass, STORAGE_VERSION, STORAGE_KEY, private=True)
        self._data: dict[str, Any] = {}
        self._key = None
        self._loaded = False
        self._enabled = True
        self._cloud: JeepCloud | None = None
        self._sessie: aiohttp.ClientSession | None = None
        self._staat = "uit"
        self._fout: str | None = None
        self._autos: list[dict[str, Any]] = []
        self._sinds: str | None = None
        self._lock = asyncio.Lock()
        self._wek = asyncio.Event()
        self._volgende = 0.0  # monotonic moment of the next read
        self._gelezen = 0.0
        self._mislukt = 0
        self._beurt = 0  # raised by a login or logout: a read of before is thrown away

    # ---- the report ----
    def report(self) -> dict[str, Any] | None:
        if self._key is None:
            return None
        out: dict[str, Any] = {"v": 1, "sleutel": envelop.publiek(self._key), "staat": self._staat,
                               "autos": self._autos if self._staat == "verbonden" else []}
        if self._fout:
            out["fout"] = self._fout
        if self._data.get("account"):
            out["account"] = self._data["account"]
        if self._sinds and self._staat == "verbonden":
            out["sinds"] = self._sinds
        return out

    def set_enabled(self, enabled: bool) -> None:
        """The resident's off-switch: no Jeep traffic while remote is off."""
        self._enabled = enabled
        self._wek.set()

    # ---- load and run ----
    async def async_load(self) -> None:
        if self._loaded:
            return
        self._data = await self._store.async_load() or {}
        try:
            self._key = envelop.sleutel_uit_pem(self._data["sleutel"])
        except (KeyError, ValueError, envelop.EnvelopFout):
            self._key = envelop.nieuwe_sleutel()
            self._data["sleutel"] = envelop.sleutel_pem(self._key)
            await self._store.async_save(self._data)
        if self._data.get("email") and self._data.get("wachtwoord"):
            self._staat = "verbonden"
        self._loaded = True

    def _nieuwe_cloud(self) -> JeepCloud:
        # one session of its own, without a cookie jar: the login's cookies are tracked by the client itself
        if self._sessie is None:
            self._sessie = async_create_clientsession(self.hass, cookie_jar=aiohttp.DummyCookieJar())
        return JeepCloud(self._sessie, self._cloud_url)

    async def async_run(self) -> None:
        """Read the state while logged in. Cancelled on unload."""
        await self.async_load()
        self._changed()
        while True:
            self._wek.clear()
            if self._enabled and self._staat == "verbonden" and time.monotonic() >= self._volgende:
                async with self._lock:
                    await self._ronde()
            wacht = max(5.0, min(ELKE, self._volgende - time.monotonic())) if self._staat == "verbonden" else ELKE
            with suppress(TimeoutError):
                async with asyncio.timeout(wacht):
                    await self._wek.wait()

    async def _ronde(self) -> None:
        """One read of the state; keeps what was known when Jeep's side fails."""
        if self._staat != "verbonden":
            return
        beurt = self._beurt
        try:
            autos = await self._lees()
        except JeepFout as err:
            if beurt != self._beurt:
                return
            _LOGGER.debug("Thuiswatts Jeep read failed (%s)", err)
            if err.soort == "inlog":
                self._data.pop("wachtwoord", None)  # never tried again: Jeep may block an account for that
                await self._store.async_save(self._data)
                self._cloud, self._autos = None, []
                self._zet("opnieuw", OPNIEUW)
            else:
                self._mislukt += 1
                self._volgende = time.monotonic() + min(MAX_WACHT, ELKE * 2 ** min(self._mislukt - 1, 5))
                self._fout = "Jeep geeft nu geen gegevens. We proberen het later opnieuw."
        except Exception as err:  # noqa: BLE001 - the loop never dies; the next round tries again
            _LOGGER.warning("Thuiswatts Jeep round failed (%s)", type(err).__name__)
            self._volgende = time.monotonic() + ELKE
        else:
            if beurt != self._beurt:
                return
            self._neem(autos)
        self._changed()

    def _neem(self, autos: list[dict[str, Any]]) -> None:
        self._autos, self._fout, self._mislukt = autos, None, 0
        self._gelezen = time.monotonic()
        self._volgende = self._gelezen + ELKE
        self._sinds = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    async def _lees(self) -> list[dict[str, Any]]:
        """Log in when the credentials ended, then the cars and their last stored state."""
        if self._cloud is None:
            self._cloud = self._nieuwe_cloud()
        if not self._cloud.ingelogd():
            await self._cloud.login(self._data["email"], self._data["wachtwoord"])
        uit: list[dict[str, Any]] = []
        mislukt: list[JeepFout] = []
        eerder = {a["id"]: a for a in self._autos}
        for v in (await self._cloud.autos())[:MAX_AUTOS]:
            try:
                status = await self._cloud.status(v["vin"], heeft(v, "CPCOOP"))
            except JeepFout as err:
                if err.soort == "inlog" or err.status in (None, 401, 403):
                    raise
                mislukt.append(err)  # this car gives no state now: what was known stays, with its own time
                uit.append(eerder.get(auto_id(v["vin"])) or auto(v, {}))
                continue
            uit.append(auto(v, status))
        if mislukt and len(mislukt) == len(uit) and self._staat == "verbonden":
            raise mislukt[-1]
        return uit

    # ---- a member's step ----
    def refusal(self, actie: Any, geheim: Any) -> str | None:
        if actie not in ACTIES:
            return f"jeep action {actie!r} not allowed"
        if self._key is None:
            return "jeep not loaded yet"
        if actie == "inloggen" and not isinstance(geheim, dict):
            return "no sealed envelope"
        return None

    def start(self, actie: str, geheim: Any) -> None:
        """Answered at once by the caller ("bezig"); the step runs here and the reports carry its outcome."""
        if actie == "verversen":
            if time.monotonic() - self._gelezen >= VERVERS_RUST:
                self._volgende = 0.0
                self._wek.set()
            return
        if actie == "inloggen":
            self._zet("bezig", None)
        self._beurt += 1
        self._changed()
        self.hass.async_create_background_task(self._stap(actie, geheim), "thuiswatts jeep stap")

    async def _stap(self, actie: str, geheim: Any) -> None:
        async with self._lock:
            try:
                if actie == "uitloggen":
                    await self._uitloggen()
                else:
                    await self._inloggen(geheim)
            except Exception as err:  # noqa: BLE001 - a step never crashes the integration
                _LOGGER.warning("Thuiswatts Jeep %s failed: %s", actie, type(err).__name__)
                self._zet("fout", "Er ging iets mis bij het inloggen. Probeer het opnieuw.")
            finally:
                self._changed()

    async def _inloggen(self, geheim: Any) -> None:
        try:
            data = envelop.open_envelop(self._key, geheim, info=INFO)
        except envelop.EnvelopFout:
            self._zet("fout", "De inlog kwam niet goed aan. Probeer het opnieuw.")
            return
        email, wachtwoord = data.get("email"), data.get("wachtwoord")
        if not (isinstance(email, str) and "@" in email and len(email) <= 120 and isinstance(wachtwoord, str)
                and 0 < len(wachtwoord) <= 128):
            self._zet("fout", "Vul je e-mail en wachtwoord in.")
            return
        await self._wis()
        self._data["email"], self._data["wachtwoord"] = email.strip(), wachtwoord
        self._cloud = self._nieuwe_cloud()
        try:
            autos = await self._lees()
        except JeepFout as err:
            await self._wis()
            self._zet("fout", err.zin)
            return
        if not autos:
            await self._wis()
            self._zet("fout", GEEN_AUTO)
            return
        self._data["account"] = maskeer(self._data["email"])
        await self._store.async_save(self._data)
        self._zet("verbonden", None)
        self._neem(autos)

    async def _wis(self) -> None:
        """Forget the login and the cars; the house's own key stays."""
        for veld in ("email", "wachtwoord", "account"):
            self._data.pop(veld, None)
        await self._store.async_save(self._data)
        self._cloud, self._autos, self._sinds, self._mislukt = None, [], None, 0

    async def _uitloggen(self) -> None:
        await self._wis()
        self._zet("uit", None)

    def _zet(self, staat: str, fout: str | None) -> None:
        self._staat, self._fout = staat, fout
