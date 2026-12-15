"""Offline test of the media player commands (DIR-2082). Run with the HA venv python:
~/.local/share/thuiswatts/ha-2026.12.2/venv/bin/python tests/test_media.py
No Home Assistant instance is started; hass, states, services and the entity registry are stubs. The cast states
follow HA's cast integration: turn_on shows the splash (idle), turn_off quits the app (off).
"""
import asyncio
import os
import sys
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from custom_components.thuiswatts import api, media  # noqa: E402


class States:
    def __init__(self, items):
        self.items = items

    def get(self, entity_id):
        return self.items.get(entity_id)


def st(entity_id, state, **attrs):
    return NS(entity_id=entity_id, state=state, attributes=attrs)


CALLS = []


class Services:
    def __init__(self, hass):
        self.hass = hass

    async def async_call(self, domain, service, data, blocking=False):
        CALLS.append((domain, service, dict(data)))
        eid = data["entity_id"]
        old = self.hass.states.items[eid]
        new = {"turn_on": "idle", "turn_off": "off", "media_pause": "paused", "media_play": "playing"}.get(service, old.state)
        attrs = dict(old.attributes)
        if service == "volume_set":
            attrs["volume_level"] = data["volume_level"]
        self.hass.states.items[eid] = st(eid, new, **attrs)


ENTRIES = {
    "media_player.woonkamer": NS(entity_id="media_player.woonkamer", domain="media_player", device_id="cast1"),
    "media_player.deurbel": NS(entity_id="media_player.deurbel", domain="media_player", device_id="bel1"),
    "camera.deurbel": NS(entity_id="camera.deurbel", domain="camera", device_id="bel1"),
}
registry = NS(async_get=lambda eid: ENTRIES.get(eid))
media.er.async_get = lambda hass: registry
media.er.async_entries_for_device = lambda reg, dev, include_disabled_entities=False: [e for e in ENTRIES.values() if e.device_id == dev]

hass = NS()
hass.states = States({
    "media_player.woonkamer": st("media_player.woonkamer", "off", friendly_name="Woonkamer"),
    "media_player.deurbel": st("media_player.deurbel", "idle"),
    "light.lamp": st("light.lamp", "off"),
    "lock.voordeur": st("lock.voordeur", "locked"),
})
hass.services = Services(hass)

# --- what is refused, whatever the server sends ---
R = api.refusal_reason
assert R(hass, "media_player.woonkamer", "turn_on") is None
assert R(hass, "media_player.woonkamer", "turn_off") is None
assert R(hass, "media_player.woonkamer", "media_pause") is None
assert R(hass, "media_player.woonkamer", "media_play") is None
assert R(hass, "media_player.woonkamer", "volume_set", None, 0.3) is None
assert R(hass, "media_player.woonkamer", "volume_set", None, 1.5) == "no valid volume"
assert R(hass, "media_player.woonkamer", "volume_set", None, None) == "no valid volume"
assert R(hass, "media_player.woonkamer", "volume_set", None, True) == "no valid volume"
assert R(hass, "media_player.woonkamer", "play_media") == "service not allowed"
assert R(hass, "media_player.woonkamer", "select_source") == "service not allowed"
assert R(hass, "media_player.buren", "turn_on") == "entity does not exist"
assert R(hass, "media_player.deurbel", "turn_on") == "part of a lock, alarm or camera"
assert R(hass, "lock.voordeur", "turn_on") == "domain lock is never operated"
assert R(hass, "light.lamp", "turn_on") is None
assert R(hass, "switch.x", "turn_on") == "domain switch is not a light"
print("ok weigeren")

# --- carrying out: the service, then the state HA shows, to the server ---
DONE = []


async def report_done(self, command_id, staat, brightness, *, refused, volume=None):
    DONE.append({"id": command_id, "staat": staat, "geweigerd": refused, "volume": volume})


api.Connection._report_done = report_done
conn = api.Connection.__new__(api.Connection)
conn.hass = hass
conn.remote_enabled = True


async def run():
    await conn._execute({"id": "a1", "entity_id": "media_player.woonkamer", "service": "turn_on"})
    await conn._execute({"id": "a2", "entity_id": "media_player.woonkamer", "service": "volume_set", "volume": 0.3})
    await conn._execute({"id": "a3", "entity_id": "media_player.woonkamer", "service": "turn_off"})
    await conn._execute({"id": "a4", "entity_id": "media_player.woonkamer", "service": "play_media"})
    await conn._execute({"id": "a5", "entity_id": "media_player.deurbel", "service": "turn_off"})
    conn.remote_enabled = False
    await conn._execute({"id": "a6", "entity_id": "media_player.woonkamer", "service": "turn_on"})


asyncio.run(run())
assert CALLS == [
    ("media_player", "turn_on", {"entity_id": "media_player.woonkamer"}),
    ("media_player", "volume_set", {"entity_id": "media_player.woonkamer", "volume_level": 0.3}),
    ("media_player", "turn_off", {"entity_id": "media_player.woonkamer"}),
], CALLS
assert DONE[0] == {"id": "a1", "staat": "idle", "geweigerd": False, "volume": None}, DONE[0]
assert DONE[1] == {"id": "a2", "staat": "idle", "geweigerd": False, "volume": 0.3}, DONE[1]
assert DONE[2]["staat"] == "off" and not DONE[2]["geweigerd"]
assert [d["geweigerd"] for d in DONE[3:]] == [True, True, True], DONE
assert all(d["staat"] is None for d in DONE[3:])
print("ok uitvoeren")
