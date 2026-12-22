"""Offline test of the radio command (DIR-2248). Run with the HA venv python:
~/.local/share/thuiswatts/ha-2026.12.2/venv/bin/python tests/test_radio.py
No Home Assistant instance is started; hass, states, services and the entity registry are stubs.
"""
import asyncio
import os
import sys
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from custom_components.thuiswatts import api, bediening, radio  # noqa: E402

URL = "https://icecast.omroep.nl/radio2-bb-mp3"
CAST_OFF = 152461  # what a Chromecast and a Nest Hub report when off (Huis Dirk, Huis Joost 22-12)


def st(entity_id, state, sf=CAST_OFF):
    return NS(entity_id=entity_id, state=state, attributes={"supported_features": sf})


STATES = {
    "media_player.hub": st("media_player.hub", "off"),
    "media_player.sonos": st("media_player.sonos", "idle", 512),
    "media_player.dlna": st("media_player.dlna", "idle", 512),
    "media_player.tv": st("media_player.tv", "on", 153529),
    "media_player.spotify": st("media_player.spotify", "idle", 512),
    "media_player.weg": st("media_player.weg", "unavailable"),
    "media_player.kaal": st("media_player.kaal", "idle", 4),
    "media_player.deurbel": st("media_player.deurbel", "idle"),
    "media_player.los": st("media_player.los", "idle"),
    "lock.voordeur": st("lock.voordeur", "locked"),
}
PLATFORM = {"hub": "cast", "sonos": "sonos", "dlna": "dlna_dmr", "tv": "androidtv_remote", "spotify": "spotify", "weg": "cast", "kaal": "cast", "deurbel": "cast"}
ENTRIES = {f"media_player.{k}": NS(entity_id=f"media_player.{k}", domain="media_player", device_id=k, platform=v) for k, v in PLATFORM.items()}
ENTRIES["camera.deurbel"] = NS(entity_id="camera.deurbel", domain="camera", device_id="deurbel", platform="x")
bediening.er.async_get = lambda hass: NS(async_get=ENTRIES.get)
bediening.er.async_entries_for_device = lambda reg, dev, include_disabled_entities=False: [e for e in ENTRIES.values() if e.device_id == dev]

CALLS, DONE = [], []
FAIL = False


async def async_call(domain, service, data, blocking=False):
    if FAIL:
        raise RuntimeError("no speaker")
    CALLS.append((domain, service, data))
    STATES[data["entity_id"]] = st(data["entity_id"], "playing")


hass = NS(states=NS(get=STATES.get), services=NS(async_call=async_call))

R = radio.radio_refusal
for ok in ("hub", "sonos", "dlna"):
    assert R(hass, f"media_player.{ok}", URL, "NPO Radio 2") is None, ok
assert R(hass, "media_player.tv", URL, "x") == "this kind of speaker takes no stream"
assert R(hass, "media_player.spotify", URL, "x") == "this kind of speaker takes no stream"
assert R(hass, "media_player.los", URL, "x") == "this kind of speaker takes no stream"
assert R(hass, "media_player.weg", URL, "x") == "speaker is unavailable"
assert R(hass, "media_player.kaal", URL, "x") == "speaker cannot play media"
assert R(hass, "media_player.deurbel", URL, "x") == "part of a lock, alarm or camera"
assert R(hass, "media_player.niets", URL, "x") == "entity does not exist"
for no in ("lock.voordeur", None, ["media_player.hub"], "media_player.hub\n", "all"):
    assert R(hass, no, URL, "x") == "not a media player", no
for name in (None, "", "x" * 61, "a\nb", 3):
    assert R(hass, "media_player.hub", URL, name) == "no valid name", name
print("ok speakers")

for bad in (
    None, 5, "", "http://icecast.omroep.nl/x", "ftp://icecast.omroep.nl/x", "file:///config/secrets.yaml", "media-source://media_source/local/x",
    "https://192.168.1.10/x", "https://127.0.0.1/x", "https://[::1]/x", "https://2130706433/x", "https://0x7f.0.0.1/x", "https://homeassistant.local/x", "https://homeassistant/x",
    "https://nas.lan/x", "https://localhost/x", "https://foo.localhost/x", "https://a.nl:8123/x", "https://u:p@a.nl/x", "https://u@a.nl/x", "https://a.nl:x/y",
    "https://a.nl/x y", "https://a.nl/\nx", "https://a.nl\\@127.0.0.1/x", "https://icecast.omroep.nl./x", "https://a.nl/" + "x" * 300, "https:///x", "/api/x",
):
    assert radio.stream_refusal(bad) is not None, bad
for good in (URL, "https://playerservices.streamtheworld.com/api/livestream-redirect/RADIO538.mp3", "https://a.nl:443/x"):
    assert radio.stream_refusal(good) is None, good
print("ok addresses")


async def report_done(self, command_id, staat, brightness, *, refused, **_):
    DONE.append((command_id, staat, refused))


api.Connection._report_done = report_done
conn = api.Connection.__new__(api.Connection)
conn.hass, conn.remote_enabled, conn._getikt = hass, True, {}


def cmd(i, speaker, url=URL):
    return {"id": i, "type": "radio", "entity_id": f"media_player.{speaker}", "url": url, "naam": "NPO Radio 2"}


async def run():
    global FAIL
    for i, s in (("a1", "hub"), ("a2", "sonos"), ("a3", "dlna"), ("a4", "tv")):
        await conn._execute(cmd(i, s))
    await conn._execute(cmd("a5", "hub", "https://192.168.1.1/x"))
    FAIL = True
    STATES["media_player.hub"] = st("media_player.hub", "off")
    await conn._execute(cmd("a6", "hub"))
    FAIL = False
    conn.remote_enabled = False
    await conn._execute(cmd("a7", "hub"))


asyncio.run(run())
assert CALLS == [
    ("media_player", "play_media", {"entity_id": "media_player.hub", "media_content_id": URL, "media_content_type": "audio/mpeg",
                                    "extra": {"stream_type": "LIVE", "metadata": {"metadataType": 3, "title": "NPO Radio 2", "artist": "Live radio"}}}),
    ("media_player", "play_media", {"entity_id": "media_player.sonos", "media_content_id": URL, "media_content_type": "music"}),
    ("media_player", "play_media", {"entity_id": "media_player.dlna", "media_content_id": URL, "media_content_type": "audio/mpeg", "extra": {"title": "NPO Radio 2"}}),
], CALLS
assert DONE == [("a1", "playing", False), ("a2", "playing", False), ("a3", "playing", False), ("a4", None, True), ("a5", None, True), ("a6", "off", True), ("a7", None, True)], DONE
print("ok commands")
