"""Eufy in the Thuiswatts integration (DIR-2207): log in, list the devices, a ring with its photo. Show only.

Our own code (P8): the mega-yfue stack was read as an example, never installed or run. What it does:
- keeps the house's own key pair (envelop.py) and reports its public half, so the app can seal a login for the house;
- on a member's step (a command of type "eufy" from our server) opens the envelope here, logs in to the Eufy cloud,
  and walks a captcha or an e-mailed code with the member; the password lives only in memory during that login and
  is dropped after it, success or not. Only Eufy's token is kept, in Home Assistant's own storage;
- lists the devices (name, kind, battery, online) and reports them as the "eufy" part of the report;
- listens for rings and motion and sends the event's picture to our server in parts.

What it never does: operate a camera, doorbell, lock, alarm or siren. There is no write call to Eufy in this package
(cloud.py has none), and the command type "eufy" knows only the login steps.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import suppress
import hashlib
import logging
import time
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from . import envelop
from .cloud import EufyCloud, EufyFout, LoginStap
from .fcm import FcmPush, gebeurtenis
from .kijken import LIVE_V, Kijken
from .soort import soort_van

_LOGGER = logging.getLogger(__name__)

STORAGE_KEY = "thuiswatts_eufy"
STORAGE_VERSION = 1
ACTIES = frozenset({"inloggen", "captcha", "code", "uitloggen", "verversen", "foto", "live", "live_stop", "live_houd"})
BEELD_ACTIES = frozenset({"foto", "live", "live_stop", "live_houd"})  # DIR-2223: watch only, after a member's tap; live_houd DIR-2226
LIJST_ELKE = 10 * 60  # seconds between device lists (battery and online change slowly; Eufy's own default)
KIJK_ELKE = 30  # seconds between looks at the state while logged in (the list itself only every LIJST_ELKE)
ONLINE_BINNEN = 60 * 60  # seconds: a device whose newest value is younger than this counts as online (Eufy has no flag)
DUBBEL_BINNEN = 30  # seconds: one ring comes as two pushes with the same unique_id
FOTO_WACHT = (0, 2, 4)  # seconds before each try: a 404 right after the push means "not published yet"
MAX_GEBEURTENISSEN = 20
MAX_APPARATEN = 50
LOGIN_GELDIG = 10 * 60  # seconds a half-finished login (captcha, code) keeps the typed password in memory
FOTO_DEEL = 45_000  # base64 characters per part (the server's FOTO_DEEL)
FOTO_MAX = 400_000  # bytes; a larger picture is not sent

UITGELOGD = "Eufy heeft je uitgelogd, bijvoorbeeld omdat met dit account ergens anders is ingelogd. Log opnieuw in."
Uploader = Callable[[str, bytes], Awaitable[bool]]


def maskeer(email: str) -> str:
    """j***@gmail.com: enough for the resident to know which account, nothing more."""
    naam, _, domein = email.partition("@")
    return f"{naam[:1]}***@{domein}" if domein else "***"


def gebeurtenis_id(serial: str, soort: str, t: float) -> str:
    return hashlib.sha256(f"{serial}|{soort}|{int(t)}".encode()).hexdigest()[:24]


class EufyManager:
    """One Eufy account per house, show only."""

    def __init__(self, hass: HomeAssistant, changed: Callable[[], None], cloud_url: str | None = None) -> None:
        self.hass = hass
        self._changed = changed
        self._cloud_url = cloud_url  # TEST ONLY (configuration.yaml `thuiswatts: eufy_cloud:`): the fake cloud
        self._store: Store = Store(hass, STORAGE_VERSION, STORAGE_KEY)
        self._data: dict[str, Any] = {}
        self._key = None
        self._loaded = False
        self._enabled = True
        self._cloud: EufyCloud | None = None
        self._staat = "uit"
        self._fout: str | None = None
        self._captcha: str | None = None
        self._apparaten: list[dict[str, Any]] = []
        self._gebeurtenissen: list[dict[str, Any]] = []
        self._sinds: str | None = None
        self._pending: dict[str, Any] | None = None  # the login in progress: e-mail, password, country, until when
        self._lock = asyncio.Lock()
        self._wek = asyncio.Event()
        self._upload: Uploader | None = None
        self._gezien: set[str] = set()
        self._push: FcmPush | None = None
        self._push_taak: asyncio.Task | None = None
        self._recent: dict[tuple[str, str, str], float] = {}
        self._nu_lijst = False  # a member's "verversen": the next round lists at once (and so sees a session Eufy ended)
        self.kijken = Kijken(hass, changed)
        self._meet_nu = False
        self.bij_lijst: Callable[[], None] | None = None  # camera.py adds an entity for a new camera  # DIR-2223: measurement, fresh picture, live

    # ---- the report ----
    def report(self) -> dict[str, Any] | None:
        if self._key is None:
            return None
        out: dict[str, Any] = {
            "v": 1,
            "sleutel": envelop.publiek(self._key),
            "staat": self._staat,
            "apparaten": [self._met_beeld(a) for a in self._apparaten[:MAX_APPARATEN]],
            "gebeurtenissen": self._gebeurtenissen[:MAX_GEBEURTENISSEN],
        }
        if live := self.kijken.live_rapport():
            out["live"] = live
        if lives := self.kijken.lives_rapport():
            out["lives"] = lives  # DIR-2226: every running live (one per station)
        out["live_v"] = LIVE_V
        if self._fout:
            out["fout"] = self._fout
        if self._captcha and self._staat == "captcha":  # never while "bezig": an old image is no question
            out["captcha"] = self._captcha
        if self._data.get("account"):
            out["account"] = self._data["account"]
        if self._data.get("land"):
            out["land"] = self._data["land"]
        if self._sinds:
            out["sinds"] = self._sinds
        return out

    def _met_beeld(self, a: dict[str, Any]) -> dict[str, Any]:
        """A device with what DIR-2223 measured about watching it: codes only, never a value."""
        meting, proef = self.kijken.meting.get(a["id"]), self.kijken.proef.get(a["id"])
        if not meting and not proef:
            return a
        return {**a, **({"p2p": meting} if meting else {}), **({"beeld": proef} if proef else {})}

    def beeld_apparaten(self) -> list[dict[str, Any]]:
        return [a for a in self._apparaten if a.get("soort") in ("camera", "deurbel")]

    def set_signaal(self, signaal: Callable[[dict[str, Any]], Awaitable[None]]) -> None:
        self.kijken.signaal = signaal

    def set_enabled(self, enabled: bool) -> None:
        """The resident's off-switch: no Eufy traffic while remote is off."""
        self._enabled = enabled
        self._wek.set()

    def set_uploader(self, upload: Uploader) -> None:
        self._upload = upload

    # ---- load and run ----
    async def async_load(self) -> None:
        if self._loaded:
            return
        self._data = await self._store.async_load() or {}
        pem = self._data.get("sleutel")
        try:
            self._key = envelop.sleutel_uit_pem(pem) if pem else None
        except envelop.EnvelopFout:
            self._key = None
        if self._key is None:
            self._key = envelop.nieuwe_sleutel()
            self._data["sleutel"] = envelop.sleutel_pem(self._key)
            await self._store.async_save(self._data)
        self._gebeurtenissen = list(self._data.get("gebeurtenissen") or [])[:MAX_GEBEURTENISSEN]
        self._gezien = {g["id"] for g in self._gebeurtenissen if isinstance(g, dict) and "id" in g}
        if self._data.get("sessie"):
            self._staat = "verbonden"
            self._cloud = self._nieuwe_cloud()
            self._cloud.herstel(self._data["sessie"])
        self._loaded = True

    def _nieuwe_cloud(self) -> EufyCloud:
        return EufyCloud(self.hass, self._data.setdefault("toestel", EufyCloud.nieuw_toestel()), self._cloud_url)

    async def async_run(self) -> None:
        """Keep the device list fresh and the push connection up while logged in. Cancelled on unload."""
        await self.async_load()
        self._changed()
        laatste_lijst = 0.0
        try:
            while True:
                self._wek.clear()
                if self._enabled and self._staat == "verbonden" and self._cloud is not None:
                    try:
                        if self._nu_lijst or time.monotonic() - laatste_lijst > LIJST_ELKE or not self._apparaten:
                            self._nu_lijst = False
                            await self._lijst()
                            laatste_lijst = time.monotonic()
                        meet_nu, self._meet_nu = self._meet_nu, False
                        await self.kijken.meet(self._cloud, self._apparaten, nu=meet_nu)
                        await self._zorg_push()
                    except EufyFout as err:
                        await self._fout_in_sessie(err)
                    except Exception as err:  # noqa: BLE001 - the loop never dies; the next round tries again
                        _LOGGER.debug("Thuiswatts Eufy round failed (%s)", type(err).__name__)
                else:
                    self._stop_push()
                with suppress(TimeoutError):
                    async with asyncio.timeout(KIJK_ELKE):
                        await self._wek.wait()
        finally:
            self._stop_push()

    async def _zorg_push(self) -> None:
        """Register once with Google as the Eufy app's push client, tell Eufy the token once per login, keep it open."""
        if self._push_taak is not None and not self._push_taak.done():
            return
        assert self._cloud is not None
        if self._push is None:
            self._push = FcmPush(self._cloud.http, self._data.get("fcm"), self._bericht, self._cloud_url)
        if not self._push.creds:
            self._data["fcm"] = await self._push.registreer()
            await self._store.async_save(self._data)
        token = self._push.creds["token"]
        if self._data.get("push_gemeld") != token:
            await self._cloud.meld_push(token)
            self._data["push_gemeld"] = token
            await self._store.async_save(self._data)
        self._push_taak = self.hass.async_create_background_task(self._push.run(), "thuiswatts eufy push")

    def _stop_push(self) -> None:
        if self._push_taak is not None and not self._push_taak.done():
            self._push_taak.cancel()
        self._push_taak = None

    # ---- a member's step ----
    def refusal(self, actie: Any, geheim: Any, apparaat: Any = None) -> str | None:
        if actie not in ACTIES:
            return f"eufy action {actie!r} not allowed"
        if self._key is None:
            return "eufy not loaded yet"
        if actie in ("foto", "live"):
            if self._staat != "verbonden" or self._cloud is None:
                return "eufy not logged in"
            if not isinstance(apparaat, str) or not any(a["id"] == apparaat and a.get("soort") in ("camera", "deurbel") for a in self._apparaten):
                return "not a camera of this house"
        if actie in ("inloggen", "captcha", "code") and not isinstance(geheim, dict):
            return "no sealed envelope"
        if actie in ("captcha", "code") and self._pending is None:
            return "no login in progress"
        return None

    def start(self, actie: str, geheim: Any, apparaat: Any = None, sdp: Any = None, sessie: Any = None) -> str | None:
        """Answered at once by the caller ("bezig"); the step runs here and the reports carry its outcome."""
        if actie == "foto":
            self.hass.async_create_background_task(
                self.kijken.foto(self._cloud, self._apparaten, apparaat, self._upload, self._nieuwe_gebeurtenis), "thuiswatts eufy foto")
            return None
        if actie == "live":
            return self.kijken.start_live(self._cloud, self._apparaten, apparaat, sdp, sessie)
        if actie == "live_stop":
            self.kijken.stop_live(sessie if isinstance(sessie, str) else None)
            return None
        if actie == "live_houd":
            return self.kijken.houd_live(sessie)
        if actie in ("inloggen", "captcha", "code"):
            self._zet("bezig", None)
            self._changed()
        self.hass.async_create_background_task(self._stap(actie, geheim), "thuiswatts eufy stap")
        return None

    async def _stap(self, actie: str, geheim: Any) -> None:
        async with self._lock:
            try:
                if actie == "uitloggen":
                    await self._uitloggen()
                elif actie == "verversen":
                    self._nu_lijst = True
                    self._meet_nu = True
                    self._wek.set()
                else:
                    await self._inlogstap(actie, geheim)
            except Exception as err:  # noqa: BLE001 - a step never crashes the integration
                _LOGGER.warning("Thuiswatts Eufy %s failed: %s", actie, type(err).__name__)
                self._zet("fout", "Er ging iets mis bij het inloggen. Probeer het opnieuw.")
            finally:
                self._changed()

    async def _inlogstap(self, actie: str, geheim: Any) -> None:
        try:
            data = envelop.open_envelop(self._key, geheim)
        except envelop.EnvelopFout:
            self._zet("fout", "De inlog kwam niet goed aan. Probeer het opnieuw.")
            return
        if actie == "inloggen":
            email, wachtwoord, land = data.get("email"), data.get("wachtwoord"), data.get("land")
            if not (isinstance(email, str) and "@" in email and isinstance(wachtwoord, str) and wachtwoord
                    and isinstance(land, str) and len(land) == 2 and land.isalpha()):
                self._zet("fout", "Vul je e-mail, wachtwoord en land in.")
                return
            self._pending = {"email": email.strip(), "wachtwoord": wachtwoord, "land": land.upper(), "tot": time.monotonic() + LOGIN_GELDIG}
            self._cloud = self._nieuwe_cloud()
            stap = await self._cloud.login(email.strip(), wachtwoord, land.upper())
        else:
            p = self._pending
            if p is None or time.monotonic() > p["tot"] or self._cloud is None:
                self._pending = None
                self._zet("uit", "Het inloggen duurde te lang. Begin opnieuw.")
                return
            antwoord = data.get("antwoord")
            if not isinstance(antwoord, str) or not antwoord.strip() or len(antwoord) > 20:
                self._zet(actie, "Typ de code zoals je hem ziet.")
                return
            if actie == "captcha":
                stap = await self._cloud.login(p["email"], p["wachtwoord"], p["land"], captcha=antwoord.strip())
            else:
                stap = await self._cloud.verifieer(p["email"], p["wachtwoord"], p["land"], antwoord.strip())
        await self._na_login(stap)

    async def _na_login(self, stap: LoginStap) -> None:
        if stap.soort == "captcha":
            self._captcha = stap.captcha
            self._zet("captcha", None)
            return
        if stap.soort == "code":
            self._zet("code", None)
            return
        if stap.soort != "ok":
            self._pending = None
            self._zet("uit" if stap.soort == "opnieuw" else "fout", stap.fout or "Inloggen lukte niet.")
            return
        p, self._pending = self._pending, None  # the password is gone from here on
        self._data["sessie"] = self._cloud.sessie()
        self._data["account"] = maskeer(p["email"]) if p else self._data.get("account")
        self._data["land"] = p["land"] if p else self._data.get("land")
        await self._store.async_save(self._data)
        self._zet("verbonden", None)
        self._wek.set()

    async def _uitloggen(self) -> None:
        self._pending = None
        if self._cloud is not None:
            with suppress(Exception):
                await self._cloud.uitloggen()
        self._cloud = None
        self._stop_push()
        for veld in ("sessie", "account", "land", "gebeurtenissen", "push_gemeld"):
            self._data.pop(veld, None)
        await self._store.async_save(self._data)
        self._apparaten, self._gebeurtenissen, self._gezien, self._sinds = [], [], set(), None
        self.kijken.stop_live(None)
        self.kijken.meting, self.kijken.proef, self.kijken.laatste_foto = {}, {}, {}
        self._zet("uit", None)

    async def _fout_in_sessie(self, err: EufyFout) -> None:
        """A token Eufy no longer takes (another login took the session, or it expired): ask to log in again."""
        if err.opnieuw:
            self._data.pop("sessie", None)
            self._data.pop("push_gemeld", None)
            await self._store.async_save(self._data)
            self._stop_push()
            self._cloud = None
            # never Eufy's technical reason on the screen: the resident only needs to know what to do
            self._zet("opnieuw", UITGELOGD)
            self._changed()
        else:
            _LOGGER.debug("Thuiswatts Eufy: %s", err.zin)

    def _zet(self, staat: str, fout: str | None) -> None:
        self._staat = staat
        self._fout = fout
        if staat not in ("captcha", "bezig"):
            self._captcha = None

    # ---- devices and events ----
    async def _lijst(self) -> None:
        assert self._cloud is not None
        ruw = await self._cloud.apparaten()
        nu = time.time()
        apparaten = []
        for a in ruw[:MAX_APPARATEN]:
            gezien = a.get("gezien")
            apparaten.append({
                "id": a["serial"], "naam": a.get("naam"), "soort": a.get("soort") or soort_van(a.get("type"), a.get("model")),
                "model": a.get("model"), "type": a.get("type") if isinstance(a.get("type"), int) else None, "batterij": a.get("batterij"),
                "online": True if gezien and nu - gezien < ONLINE_BINNEN else None,
                "gezien": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(gezien)) if gezien else None,
                "station": a.get("station"),
            })
        if apparaten != self._apparaten:
            self._apparaten = apparaten
            self._changed()
            if self.bij_lijst is not None:
                self.bij_lijst()
        self._sinds = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    async def _nieuwe_gebeurtenis(self, serial: str, soort: str) -> dict[str, Any]:
        """An event of our own making (a fresh picture on a tap): shown like a ring, with its photo after."""
        t = time.time()
        gid = gebeurtenis_id(serial, soort, t)
        item = {"id": gid, "apparaat": serial, "soort": soort, "t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)), "foto": False}
        self._gezien.add(gid)
        self._gebeurtenissen = [item, *self._gebeurtenissen][:MAX_GEBEURTENISSEN]
        self._data["gebeurtenissen"] = self._gebeurtenissen
        self.hass.async_create_task(self._store.async_save(self._data))
        self._changed()
        return item

    async def _bericht(self, app_data: dict[str, str]) -> None:
        """One push from Eufy: a ring, motion, a person or a parcel becomes an event; with its picture when it has one."""
        g = gebeurtenis(app_data)
        _LOGGER.debug("Thuiswatts Eufy push: %s", g["soort"] if g else "no event")
        if g is None or self._cloud is None:
            return
        nu = time.monotonic()
        self._recent = {k: t for k, t in self._recent.items() if nu - t < DUBBEL_BINNEN}
        sleutel = (g["serial"], g["soort"], g["uid"] or str(int(g["t"])))
        if sleutel in self._recent:
            return
        self._recent[sleutel] = nu
        gid = gebeurtenis_id(g["serial"], g["soort"], g["t"])
        if gid in self._gezien:
            return
        self._gezien.add(gid)
        item = {"id": gid, "apparaat": g["serial"], "soort": g["soort"], "t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(g["t"])), "foto": False}
        self._gebeurtenissen = [item, *self._gebeurtenissen][:MAX_GEBEURTENISSEN]
        self._changed()  # the text and time first; the photo follows
        # DIR-2223: why a ring has no photo goes in the report (foto_reden) and so in our logbook: v1, v2, none in the
        # push, the download's failure. Never the photo, its address or a key.
        reden = "geen-foto-in-push"
        if g.get("foto") and self._upload is None:
            reden = "geen-uploader"
        elif g.get("foto"):
            data = None
            for wacht in FOTO_WACHT:
                await asyncio.sleep(wacht)
                try:
                    data, reden = await self._cloud.foto_met_reden(g["foto"], g["serial"], g.get("station"))
                    break
                except EufyFout as err:
                    _LOGGER.debug("Thuiswatts Eufy photo: %s", err.status)
                    reden = f"download-{err.status or 'fout'}"
                    if err.status != 404:
                        break
                except Exception as err:  # noqa: BLE001 - no photo, the text stays
                    _LOGGER.debug("Thuiswatts Eufy photo: %s", type(err).__name__)
                    reden = f"download-{type(err).__name__}"[:40]
                    break
            if data and len(data) > FOTO_MAX:
                data, reden = None, "te-groot"
            if data:
                try:
                    item["foto"] = await self._upload(gid, data)
                except Exception as err:  # noqa: BLE001 - no photo, the text stays
                    _LOGGER.debug("Thuiswatts Eufy photo upload: %s", type(err).__name__)
                if not item["foto"]:
                    reden = f"{reden}-upload-mislukt"
            _LOGGER.debug("Thuiswatts Eufy photo: %s bytes, sent %s (%s)", len(data or b""), item["foto"], reden)
        item["foto_reden"] = reden
        self._data["gebeurtenissen"] = self._gebeurtenissen
        await self._store.async_save(self._data)
        self._changed()
