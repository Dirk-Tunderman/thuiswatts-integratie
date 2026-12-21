"""Watching an Eufy camera from our app (DIR-2223): the measurement, a fresh picture on a tap, and live on a tap.

Rules, from Dirk's assignment of 21-12 (show only, nothing set on a camera):
- the measurement reads only the cloud: per device yes or no, never a value (no address, no key, no id);
- P2P opens only after a member's tap, never by itself, never on an event (no pre-warm: a battery camera sleeps);
- one P2P use at a time per house: never several cameras together;
- live stops after LIVE_MAX seconds of picture, and in any case LIVE_HARD seconds after the tap;
- what a try did is reported per device as codes (route, level 2, codec, size, timing), for us to learn which route
  works for which model. Never the picture itself in the report: a fresh picture goes the existing photo route.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import replace
import logging
import re
import secrets
import time
from typing import TYPE_CHECKING, Any

from .beeld import LiveVoeding, ffmpeg_pad, jpeg
from .cloud import EufyFout
from .p2p import HOUD_ELKE, P2PFout, P2PSessie

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant

    from .cloud import EufyCloud

_LOGGER = logging.getLogger(__name__)

BEELD_SOORTEN = frozenset({"camera", "deurbel"})
METEN_SOORTEN = frozenset({"camera", "deurbel", "homebase"})
METING_ELKE = 60 * 60  # seconds: the cloud record changes rarely
FOTO_MAX = 30  # seconds for a fresh picture after the connection (wait for a keyframe ffmpeg can read)
LIVE_MAX = 45  # seconds of picture
LIVE_HARD = 75  # seconds after the tap, whatever happened
LIVE_EERSTE = 25  # seconds to the first keyframe before a live try gives up
RUST = 5  # seconds between two P2P starts of one house
SESSIE_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

Signaal = Callable[[dict[str, Any]], Awaitable[None]]
Uploader = Callable[[str, bytes], Awaitable[bool]]


class Kijken:
    """Owned by the EufyManager; borrows its cloud and its device list."""

    def __init__(self, hass: HomeAssistant, changed: Callable[[], None]) -> None:
        self.hass = hass
        self._changed = changed
        self.meting: dict[str, dict[str, Any]] = {}
        self.proef: dict[str, dict[str, Any]] = {}
        self._gemeten = 0.0
        self._dsk: dict[str, tuple[str, float]] = {}
        self._slot = asyncio.Lock()
        self._laatste_start = 0.0
        self.live: dict[str, Any] | None = None
        self.laatste_foto: dict[str, bytes] = {}
        self.signaal: Signaal | None = None
        self.camera: Callable[[str], Any] | None = None  # serial -> the HA camera entity (camera.py), for WebRTC
        self.ffmpeg: str | None = None

    # ---- step 1: the measurement ----
    async def meet(self, cloud: EufyCloud, apparaten: list[dict[str, Any]], *, nu: bool = False) -> None:
        if not nu and self.meting and time.monotonic() - self._gemeten < METING_ELKE:
            return
        doel = [a for a in apparaten if a.get("soort") in METEN_SOORTEN]
        stations = sorted({a.get("station") or a["id"] for a in doel})
        dsk_ok, dsk = True, {}
        if stations:
            try:
                dsk = await cloud.dsk_sleutels(stations)
                t = time.monotonic()
                self._dsk.update({sn: (k, t) for sn, k in dsk.items()})
            except EufyFout as err:
                if err.opnieuw:
                    raise
                dsk_ok = False
                _LOGGER.debug("Thuiswatts Eufy dsk: %s/%s", err.status, err.code)
        eigen = cloud.eigen_ids()
        meting: dict[str, dict[str, Any]] = {}
        for a in doel:
            st = a.get("station") or a["id"]
            info = cloud.p2p_info.get(st) or {}
            beheerder = info.get("beheerder") or (cloud.p2p_info.get(a["id"]) or {}).get("beheerder")
            meting[a["id"]] = {
                "did": bool(info.get("did")),
                "servers": len(info.get("servers") or []),
                "lan": bool(info.get("lan")),
                "dsk": (st in dsk) if dsk_ok else None,
                "beheerder": bool(beheerder),
                "gedeeld": (beheerder not in eigen) if beheerder and eigen else None,
                "via": "basis" if a.get("station") else "zelf",
            }
        self._gemeten = time.monotonic()
        if meting != self.meting:
            self.meting = meting
            self._changed()

    # ---- the P2P session for one device ----
    def _apparaat(self, apparaten: list[dict[str, Any]], serial: str) -> dict[str, Any]:
        a = next((x for x in apparaten if x.get("id") == serial), None)
        if a is None or a.get("soort") not in BEELD_SOORTEN:
            raise P2PFout("geen-camera")
        return a

    async def _open(self, cloud: EufyCloud, a: dict[str, Any], proef: dict[str, Any]) -> tuple[P2PSessie, int, bool]:
        serial = a["id"]
        station = a.get("station") or serial
        gekoppeld = station != serial
        info = cloud.p2p_info.get(station) or {}
        eigen_info = cloud.p2p_info.get(serial) or {}
        if not info.get("did"):
            raise P2PFout("geen-did")
        dsk = None
        bewaard = self._dsk.get(station)
        if bewaard and time.monotonic() - bewaard[1] < METING_ELKE:
            dsk = bewaard[0]
        else:
            try:
                dsk = (await cloud.dsk_sleutels([station])).get(station)
                if dsk:
                    self._dsk[station] = (dsk, time.monotonic())
            except EufyFout as err:
                if err.opnieuw:
                    raise
        beheerder = info.get("beheerder") or eigen_info.get("beheerder") or next(iter(cloud.eigen_ids()), "")
        proef["cloud"] = "ja" if dsk and info.get("servers") else "nee"

        async def cipher(cid: int) -> dict[str, str] | None:
            try:
                k = await cloud.ciphers(cid, beheerder, station)
                proef["cipher"] = "ja" if k else "leeg"
                return k
            except EufyFout as err:
                proef["cipher"] = f"geweigerd {err.status}/{err.code}"
                return None

        sessie = P2PSessie(station, info["did"], servers=info.get("servers"), dsk=dsk, lan=info.get("lan"),
                           account=beheerder, ciphers=cipher)
        t0 = time.monotonic()
        proef["route"] = await sessie.verbind()
        proef["verbonden_ms"] = int((time.monotonic() - t0) * 1000)
        proef["level2"] = await sessie.level2()
        kanaal = eigen_info.get("kanaal") if gekoppeld else (info.get("kanaal") or 0)
        return sessie, int(kanaal or 0), gekoppeld

    def _begin(self, serial: str, soort: str) -> dict[str, Any]:
        if time.monotonic() - self._laatste_start < RUST:
            raise P2PFout("te-snel")
        self._laatste_start = time.monotonic()
        proef = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "soort": soort, "stap": "verbinden"}
        self.proef[serial] = proef
        self._changed()
        return proef

    @staticmethod
    def _eind(proef: dict[str, Any], sessie: P2PSessie | None, t0: float) -> None:
        proef["ms"] = int((time.monotonic() - t0) * 1000)
        if sessie is not None:
            proef["frames"] = sessie.videoframes
            proef["onleesbaar"] = sessie.onleesbaar
            if sessie.antwoorden:
                proef["antwoord"] = sessie.antwoorden[-1][1]
            proef["start_ack"] = sessie.start_bevestigd.is_set()

    @staticmethod
    def _noteer_beeld(proef: dict[str, Any], b: Any) -> None:
        proef["codec"] = b.codec or proef.get("codec")
        if b.breedte > 0 and b.hoogte > 0:
            proef["breedte"], proef["hoogte"] = int(b.breedte), int(b.hoogte)

    # ---- step 2: a fresh picture ----
    async def foto(self, cloud: EufyCloud, apparaten: list[dict[str, Any]], serial: str, upload: Uploader | None,
                   gebeurtenis: Callable[[str, str], Awaitable[dict[str, Any]]]) -> None:
        if self._slot.locked():
            self.proef.setdefault(serial, {})["stap"] = "bezig"
            self._changed()
            return
        async with self._slot:
            t0 = time.monotonic()
            sessie: P2PSessie | None = None
            try:
                a = self._apparaat(apparaten, serial)
                proef = self._begin(serial, "foto")
            except P2PFout as err:
                self.proef[serial] = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "soort": "foto", "stap": err.reden}
                self._changed()
                return
            try:
                sessie, kanaal, gekoppeld = await self._open(cloud, a, proef)
                proef["stap"] = "beeld-vragen"
                proef["manier"] = sessie.start_live(kanaal, gekoppeld=gekoppeld)
                self._changed()
                self.ffmpeg = self.ffmpeg or ffmpeg_pad(self.hass)
                tot = time.monotonic() + FOTO_MAX
                houd = time.monotonic() + HOUD_ELKE
                data = None
                keyframes = 0
                while time.monotonic() < tot and not sessie.gesloten:
                    if time.monotonic() > houd:
                        houd = time.monotonic() + HOUD_ELKE
                        with suppress(P2PFout):
                            sessie.houd_live(kanaal, gekoppeld=gekoppeld)
                    try:
                        async with asyncio.timeout(1):
                            b = await sessie.beelden.get()
                    except TimeoutError:
                        continue
                    self._noteer_beeld(proef, b)
                    if "eerste_beeld_ms" not in proef:
                        proef["eerste_beeld_ms"] = int((time.monotonic() - t0) * 1000)
                    if not b.keyframe:
                        continue
                    keyframes += 1
                    if not b.codec and proef.get("codec"):
                        b = replace(b, codec=proef["codec"])
                    data = await jpeg(self.ffmpeg, b)
                    if data:
                        break
                proef["keyframes"] = keyframes
                sessie.stop_live(kanaal, gekoppeld=gekoppeld)
                if not data:
                    proef["stap"] = ("geen-ffmpeg" if keyframes and not self.ffmpeg else "onleesbaar" if keyframes
                                     else "geen-beeld" if sessie.videoframes == 0 else "geen-keyframe")
                    return
                self.laatste_foto[serial] = data
                proef["jpeg_kb"] = round(len(data) / 1024)
                item = await gebeurtenis(serial, "foto")
                item["foto_reden"] = "p2p"
                if upload is not None:
                    item["foto"] = await upload(item["id"], data)
                proef["stap"] = "ok" if item.get("foto") else "upload-mislukt"
            except P2PFout as err:
                proef["stap"] = err.reden
            except EufyFout as err:
                proef["stap"] = "uitgelogd" if err.opnieuw else f"cloud {err.status}/{err.code}"
            except Exception as err:  # noqa: BLE001 - a try never crashes the integration
                _LOGGER.warning("Thuiswatts Eufy fresh picture failed: %s", type(err).__name__)
                proef["stap"] = f"fout {type(err).__name__}"
            finally:
                self._eind(proef, sessie, t0)
                if sessie is not None:
                    await sessie.sluit()
                self._changed()

    # ---- step 3: live ----
    def live_rapport(self) -> dict[str, Any] | None:
        lv = self.live
        if not lv:
            return None
        return {"apparaat": lv["serial"], "sessie": lv["sessie_id"], "staat": lv["staat"], "tot": lv.get("tot_iso")}

    def voeding(self, token: str) -> LiveVoeding | None:
        lv = self.live
        if lv and secrets.compare_digest(lv["token"], token) and lv["staat"] in ("beeld", "kijken"):
            return lv["voeding"]
        return None

    def stream_token(self, serial: str) -> str:
        """The secret of the running live for this camera, or a fresh dead one (go2rtc reads nothing then)."""
        lv = self.live
        return lv["token"] if lv and lv["serial"] == serial else secrets.token_urlsafe(24)

    def start_live(self, cloud: EufyCloud, apparaten: list[dict[str, Any]], serial: str, sdp: str, sessie_id: str) -> str | None:
        """A member's tap on live: refused with a reason, or started (the outcome comes through the signal and the report)."""
        if not isinstance(sdp, str) or not sdp.startswith("v=0") or len(sdp) > 20_000:
            return "no offer"
        if not isinstance(sessie_id, str) or not SESSIE_ID.match(sessie_id):
            return "no session id"
        try:
            self._apparaat(apparaten, serial)
        except P2PFout:
            return "not a camera"
        if self.camera is None or self.camera(serial) is None:
            return "no camera entity"
        oud = self.live
        if oud:  # never two at once: the newest tap wins
            oud["stop"].set()
        stop = asyncio.Event()
        self.live = {"serial": serial, "sessie_id": sessie_id, "token": secrets.token_urlsafe(24), "voeding": LiveVoeding(),
                     "staat": "verbinden", "stop": stop}
        self.hass.async_create_background_task(self._live(cloud, apparaten, serial, sdp, sessie_id, stop), "thuiswatts eufy live")
        self._changed()
        return None

    def stop_live(self, sessie_id: Any) -> None:
        lv = self.live
        if lv and (sessie_id is None or sessie_id == lv["sessie_id"]):
            lv["stop"].set()

    async def _stuur(self, bericht: dict[str, Any]) -> None:
        if self.signaal is None:
            return
        try:
            await self.signaal(bericht)
        except Exception as err:  # noqa: BLE001 - the app times out by itself
            _LOGGER.debug("Thuiswatts Eufy live signal: %s", type(err).__name__)

    async def _live(self, cloud: EufyCloud, apparaten: list[dict[str, Any]], serial: str, sdp: str, sessie_id: str,
                    stop: asyncio.Event) -> None:
        with suppress(TimeoutError):  # a previous live or picture ends first (its stop is already set)
            async with asyncio.timeout(10):
                while self._slot.locked():
                    await asyncio.sleep(0.2)
        if self._slot.locked():
            await self._stuur({"sessie": sessie_id, "soort": "fout", "reden": "bezig"})
            return
        async with self._slot:
            lv = self.live
            if lv is None or lv["sessie_id"] != sessie_id:
                return
            t0 = time.monotonic()
            harde_grens = t0 + LIVE_HARD
            sessie: P2PSessie | None = None
            camera = None
            proef: dict[str, Any] = {}
            try:
                self._laatste_start = 0  # a live tap is never refused as too fast
                proef = self._begin(serial, "live")
                a = self._apparaat(apparaten, serial)
                sessie, kanaal, gekoppeld = await self._open(cloud, a, proef)
                proef["stap"] = "beeld-vragen"
                proef["manier"] = sessie.start_live(kanaal, gekoppeld=gekoppeld)
                voeding: LiveVoeding = lv["voeding"]
                eerste = time.monotonic() + LIVE_EERSTE
                houd = time.monotonic() + HOUD_ELKE
                kijk_tot: float | None = None
                aangeboden = False
                while not stop.is_set() and not sessie.gesloten and time.monotonic() < harde_grens:
                    if kijk_tot is None and time.monotonic() > eerste:
                        proef["stap"] = "geen-beeld" if sessie.videoframes == 0 else "geen-keyframe"
                        break
                    if kijk_tot is not None and time.monotonic() > kijk_tot:
                        proef["stap"] = "klaar-45s"
                        break
                    if time.monotonic() > houd:
                        houd = time.monotonic() + HOUD_ELKE
                        with suppress(P2PFout):
                            sessie.houd_live(kanaal, gekoppeld=gekoppeld)
                    try:
                        async with asyncio.timeout(0.5):
                            b = await sessie.beelden.get()
                    except TimeoutError:
                        continue
                    self._noteer_beeld(proef, b)
                    voeding.zet(b)
                    if voeding.laatste_key is not None and not aangeboden:
                        aangeboden = True
                        proef["eerste_beeld_ms"] = int((time.monotonic() - t0) * 1000)
                        lv["staat"] = "beeld"
                        kijk_tot = time.monotonic() + LIVE_MAX
                        lv["tot_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + LIVE_MAX))
                        camera = self.camera(serial) if self.camera else None
                        if camera is None:
                            proef["stap"] = "geen-camera-entiteit"
                            break
                        self._changed()
                        self.hass.async_create_task(self._aanbod(camera, sdp, sessie_id, proef))
                if proef.get("stap") in ("beeld-vragen", "verbinden"):
                    proef["stap"] = "gestopt" if stop.is_set() else "klaar"
                if sessie is not None and not sessie.gesloten:
                    sessie.stop_live(kanaal, gekoppeld=gekoppeld)
            except P2PFout as err:
                proef["stap"] = err.reden
            except EufyFout as err:
                proef["stap"] = "uitgelogd" if err.opnieuw else f"cloud {err.status}/{err.code}"
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("Thuiswatts Eufy live failed: %s", type(err).__name__)
                proef["stap"] = f"fout {type(err).__name__}"
            finally:
                if camera is not None:
                    with suppress(Exception):
                        camera.close_webrtc_session(sessie_id)
                lv["voeding"].stop()
                proef["go2rtc_kb"] = round(getattr(lv["voeding"], "gelezen", 0) / 1024)
                self._eind(proef, sessie, t0)
                proef["codec_browser"] = "h265-meeste-browsers-niet" if proef.get("codec") == "h265" else None
                if sessie is not None:
                    await sessie.sluit()
                if self.live is lv:
                    self.live = None
                await self._stuur({"sessie": sessie_id, "soort": "einde", "reden": proef.get("stap")})
                self._changed()

    async def _aanbod(self, camera: Any, sdp: str, sessie_id: str, proef: dict[str, Any]) -> None:
        """Hand the browser's offer to Home Assistant's camera (go2rtc); send its answer and candidates to our server."""
        from homeassistant.components.camera.webrtc import WebRTCAnswer, WebRTCCandidate, WebRTCError

        lus = asyncio.get_running_loop()

        def bericht(m: Any) -> None:
            if isinstance(m, WebRTCAnswer):
                proef["webrtc"] = "antwoord"
                uit = {"sessie": sessie_id, "soort": "antwoord", "sdp": m.answer}
            elif isinstance(m, WebRTCCandidate):
                c = m.candidate
                uit = {"sessie": sessie_id, "soort": "kandidaat", "kandidaat": getattr(c, "candidate", ""),
                       "mid": getattr(c, "sdp_mid", None), "index": getattr(c, "sdp_m_line_index", None)}
            elif isinstance(m, WebRTCError):
                proef["webrtc"] = f"fout {m.code}"
                uit = {"sessie": sessie_id, "soort": "fout", "reden": "webrtc"}
            else:
                return
            lus.create_task(self._stuur(uit))

        try:
            await camera.async_handle_async_webrtc_offer(sdp, sessie_id, bericht)
            if self.live and self.live["sessie_id"] == sessie_id:
                self.live["staat"] = "kijken"
        except Exception as err:  # noqa: BLE001 - no go2rtc, or it refused
            proef["webrtc"] = f"fout {type(err).__name__}"
            await self._stuur({"sessie": sessie_id, "soort": "fout", "reden": "webrtc"})
            if self.live and self.live["sessie_id"] == sessie_id:
                self.live["stop"].set()
