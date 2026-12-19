"""Offline test of the control of every device (DIR-2082-2, integration 0.3.0). Run with the HA venv python:
~/.local/share/thuiswatts/ha-2026.12.2/venv/bin/python tests/test_bediening.py
No Home Assistant instance is started; hass, states, services, the entity registry and the script component are
stubs. The script checks go through HA's own helpers (entities_in_script and the rest) against the stub component.
"""
import asyncio
from enum import Enum
import json
import os
import sys
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from custom_components.thuiswatts import api, bediening  # noqa: E402


class States:
    def __init__(self, items):
        self.items = items

    def get(self, entity_id):
        return self.items.get(entity_id)


def st(_eid, state="off", **attrs):
    return NS(entity_id=_eid, domain=_eid.split(".")[0], state=state, attributes=attrs)


MP_ALL = 128 | 256 | 16384 | 1 | 4096 | 16 | 32 | 4 | 1024 | 8 | 2048 | 65536 | 32768 | 262144
STATES = {
    "light.kleur": st("light.kleur", "off", supported_features=4, supported_color_modes=["color_temp", "hs"],
                      min_color_temp_kelvin=2000, max_color_temp_kelvin=6500, effect_list=["colorloop"]),
    "light.aanuit": st("light.aanuit", "off", supported_features=0, supported_color_modes=["onoff"]),
    "switch.stekker": st("switch.stekker"),
    "input_boolean.vakantie": st("input_boolean.vakantie"),
    "fan.plafond": st("fan.plafond", "off", supported_features=63, preset_modes=["auto"]),
    "fan.simpel": st("fan.simpel", "off", supported_features=0),
    "fan.alleen_aan": st("fan.alleen_aan", "off", supported_features=32),
    "climate.woonkamer": st("climate.woonkamer", "heat", supported_features=1 | 4 | 8 | 16 | 32 | 128 | 256,
                            hvac_modes=["off", "heat"], min_temp=7, max_temp=30, fan_modes=["auto", "low"],
                            preset_modes=["eco"], swing_modes=["on", "off"], min_humidity=30, max_humidity=60),
    "climate.range": st("climate.range", "heat_cool", supported_features=2, hvac_modes=[], min_temp=7, max_temp=30),
    "cover.zonwering": st("cover.zonwering", "closed", supported_features=255),
    "cover.simpel": st("cover.simpel", "closed", supported_features=3),
    "valve.water": st("valve.water", "closed", supported_features=15),
    "valve.dicht": st("valve.dicht", "closed", supported_features=2),
    "media_player.tv": st("media_player.tv", "off", supported_features=MP_ALL, source_list=["HDMI 1", "TV"],
                          sound_mode_list=["movie"]),
    "media_player.kaal": st("media_player.kaal", "off", supported_features=0),
    "media_player.deurbel": st("media_player.deurbel", "idle", supported_features=MP_ALL),
    "vacuum.robot": st("vacuum.robot", "docked", supported_features=8192 | 4 | 8 | 16 | 512 | 1024 | 32,
                       fan_speed_list=["quiet", "max"]),
    "button.robot_reset": st("button.robot_reset", "unknown"),
    "camera.robot_kaart": st("camera.robot_kaart", "idle"),
    "lawn_mower.maaier": st("lawn_mower.maaier", "docked", supported_features=7),
    "lawn_mower.alleen_start": st("lawn_mower.alleen_start", "docked", supported_features=1),
    "humidifier.bevochtiger": st("humidifier.bevochtiger", "off", supported_features=1, available_modes=["eco"],
                                 min_humidity=30, max_humidity=80),
    "humidifier.zonder": st("humidifier.zonder", "off", supported_features=0),
    "water_heater.boiler": st("water_heater.boiler", "eco", supported_features=15, min_temp=40, max_temp=65,
                              operation_list=["eco", "performance"]),
    "water_heater.basis": st("water_heater.basis", "eco", supported_features=1, min_temp=40, max_temp=65),
    "select.modus": st("select.modus", "a", options=["a", "b"]),
    "input_select.leeg": st("input_select.leeg", "x", options=[]),
    "input_select.kamer": st("input_select.kamer", "x", options=["x", "y"]),
    "number.grens": st("number.grens", "5", min=0, max=10, step=1),
    "number.onbekend": st("number.onbekend", "5", max=10),
    "input_number.dim": st("input_number.dim", "5", min=0, max=100),
    "button.reboot": st("button.reboot", "unknown"),
    "input_button.bel": st("input_button.bel", "unknown"),
    "scene.avond": st("scene.avond", "unknown", entity_id=["light.kleur", "switch.stekker"]),
    "scene.slot": st("scene.slot", "unknown", entity_id=["light.kleur", "lock.voordeur"]),
    "scene.deurbel": st("scene.deurbel", "unknown", entity_id=["media_player.deurbel"]),
    "scene.groep": st("scene.groep", "unknown", entity_id=["group.alles"]),
    "switch.thuiswatts_remote_control": st("switch.thuiswatts_remote_control", "on"),
    "lock.voordeur": st("lock.voordeur", "locked"),
    "alarm_control_panel.alarm": st("alarm_control_panel.alarm", "disarmed"),
    "camera.tuin": st("camera.tuin", "idle"),
    "siren.sirene": st("siren.sirene", "off"),
    "update.core": st("update.core", "off"),
    "sensor.temp": st("sensor.temp", "20"),
    "camera.deurbel": st("camera.deurbel", "idle"),
}
for _eid in ("script.schoon", "script.slot", "script.ander", "script.verstopt", "script.sjabloon", "script.melding",
             "script.kaal", "script.onbekend", "script.gebied", "script.apparaat", "script.scene_slot",
             "script.alles", "script.apparaat_actie"):
    STATES[_eid] = st(_eid, "off")


def ent(entity_id, device_id=None, platform="x"):
    return NS(entity_id=entity_id, domain=entity_id.split(".")[0], device_id=device_id, platform=platform)


ENTRIES = {
    "vacuum.robot": ent("vacuum.robot", "robot1"),
    "button.robot_reset": ent("button.robot_reset", "robot1"),
    "camera.robot_kaart": ent("camera.robot_kaart", "robot1"),
    "media_player.deurbel": ent("media_player.deurbel", "bel1"),
    "camera.deurbel": ent("camera.deurbel", "bel1"),
    "lock.voordeur": ent("lock.voordeur", "slot1"),
    "sensor.slot_batterij": ent("sensor.slot_batterij", "slot1"),
    "light.kleur": ent("light.kleur", "hue1"),
    "switch.thuiswatts_remote_control": ent("switch.thuiswatts_remote_control", None, "thuiswatts"),
}
registry = NS(async_get=lambda eid: ENTRIES.get(eid))
bediening.er.async_get = lambda hass: registry
bediening.er.async_entries_for_device = lambda reg, dev, include_disabled_entities=False: [
    e for e in ENTRIES.values() if e.device_id == dev
]


def script(raw, entities=(), devices=(), areas=(), blueprint=None):
    return NS(raw_config=raw, raw_blueprint_inputs=blueprint, referenced_entities=set(entities),
              referenced_devices=set(devices), referenced_areas=set(areas), referenced_floors=set(),
              referenced_labels=set())


SCRIPTS = {
    "script.schoon": script({"alias": "Avond", "sequence": [{"action": "light.turn_on", "target": {"entity_id": "light.kleur"}}]},
                            ["light.kleur"]),
    "script.slot": script({"sequence": [{"action": "lock.unlock", "target": {"entity_id": "lock.voordeur"}}]},
                          ["lock.voordeur"]),
    "script.ander": script({"sequence": [{"action": "script.turn_on", "target": {"entity_id": "script.schoon"}}]},
                           ["script.schoon"]),
    # the helpers see nothing here; the scan of the raw config still does
    "script.verstopt": script({"sequence": [{"action": "lock.unlock", "data": {"code": "1234"}}]}),
    "script.sjabloon": script({"sequence": [{"action": "homeassistant.turn_on", "target": {"entity_id": "{{ doel }}"}}]}),
    "script.melding": script({"sequence": [{"action": "notify.mobile_app_telefoon",
                                            "data": {"message": "Lamp is {{ states('light.kleur') }}"}}]}),
    "script.kaal": NS(raw_config=None, raw_blueprint_inputs=None, referenced_entities=set(), referenced_devices=set(),
                      referenced_areas=set(), referenced_floors=set(), referenced_labels=set()),
    "script.gebied": script({"sequence": [{"action": "homeassistant.turn_off", "target": {"area_id": "hal"}}]}, areas=["hal"]),
    "script.apparaat": script({"sequence": [{"action": "homeassistant.turn_on", "target": {"device_id": "slot1"}}]}, devices=["slot1"]),
    "script.scene_slot": script({"sequence": [{"action": "scene.turn_on", "target": {"entity_id": "scene.slot"}}]}, ["scene.slot"]),
    "script.alles": script({"sequence": [{"action": "homeassistant.turn_on", "target": {"entity_id": "all"}}]}),
    "script.apparaat_actie": script({"sequence": [{"device_id": "abc", "domain": "lock", "type": "unlock"}]}),
}
component = NS(get_entity=lambda eid: SCRIPTS.get(eid))

CALLS = []


class Services:
    def __init__(self, hass):
        self.hass = hass

    async def async_call(self, domain, service, data, blocking=False):
        CALLS.append((domain, service, dict(data)))
        eid = data["entity_id"]
        if eid == "switch.stuk":
            raise RuntimeError("device offline")
        old = self.hass.states.items[eid]
        attrs = dict(old.attributes)
        new = old.state
        if service == "turn_on":
            new = "on"
        elif service == "turn_off":
            new = "off"
        elif service == "select_option":
            new = data["option"]
        elif service == "set_value":
            new = str(data["value"])
        elif service == "set_hvac_mode":
            new = data["hvac_mode"]
        elif service == "open_cover":
            new = "opening"
        for key, value in data.items():
            if key != "entity_id":
                attrs[{"position": "current_position"}.get(key, key)] = value
        self.hass.states.items[eid] = st(eid, new, **attrs)


hass = NS(states=States(STATES), data={"script": component})
hass.services = Services(hass)

R = bediening.bedien_refusal
OK = None

# --- every domain of the table: one that passes, one that is refused ---
cases = [
    # light
    ("light.kleur", "turn_on", {}, OK),
    ("light.kleur", "turn_on", {"brightness_pct": 40, "color_temp_kelvin": 3000}, OK),
    ("light.kleur", "turn_on", {"rgb_color": [255, 0, 10]}, OK),
    ("light.kleur", "turn_on", {"effect": "colorloop"}, OK),
    ("light.kleur", "toggle", {}, OK),
    ("light.kleur", "turn_on", {"brightness_pct": 0}, "data brightness_pct out of range"),
    ("light.kleur", "turn_on", {"brightness_pct": 101}, "data brightness_pct out of range"),
    ("light.kleur", "turn_on", {"color_temp_kelvin": 9000}, "data color_temp_kelvin out of range"),
    ("light.kleur", "turn_on", {"rgb_color": [256, 0, 0]}, "data rgb_color not a colour"),
    ("light.kleur", "turn_on", {"rgb_color": [1, 2]}, "data rgb_color not a colour"),
    ("light.kleur", "turn_on", {"rgb_color": [True, 0, 0]}, "data rgb_color not a colour"),
    ("light.kleur", "turn_on", {"effect": "disco"}, "data effect not one of the choices"),
    ("light.kleur", "turn_on", {"brightness": 100}, "data brightness not allowed"),
    ("light.kleur", "turn_on", {"entity_id": "lock.voordeur"}, "data entity_id not allowed"),
    ("light.kleur", "turn_off", {"brightness_pct": 40}, "data brightness_pct not allowed"),
    ("light.kleur", "blink", {}, "service not allowed"),
    ("light.aanuit", "turn_on", {}, OK),
    ("light.aanuit", "turn_on", {"brightness_pct": 40}, "data brightness_pct not supported by this device"),
    ("light.aanuit", "turn_on", {"effect": "x"}, "data effect not supported by this device"),
    ("light.aanuit", "turn_on", {"rgb_color": [1, 2, 3]}, "data rgb_color not supported by this device"),
    # switch, input_boolean
    ("switch.stekker", "turn_on", {}, OK),
    ("switch.stekker", "toggle", {}, OK),
    ("switch.stekker", "turn_on", {"x": 1}, "data x not allowed"),
    ("input_boolean.vakantie", "turn_off", {}, OK),
    ("input_boolean.vakantie", "reload", {}, "service not allowed"),
    # fan
    ("fan.plafond", "turn_on", {}, OK),
    ("fan.plafond", "toggle", {}, OK),
    ("fan.plafond", "set_percentage", {"percentage": 50}, OK),
    ("fan.plafond", "oscillate", {"oscillating": True}, OK),
    ("fan.plafond", "set_direction", {"direction": "reverse"}, OK),
    ("fan.plafond", "set_preset_mode", {"preset_mode": "auto"}, OK),
    ("fan.plafond", "set_percentage", {"percentage": 150}, "data percentage out of range"),
    ("fan.plafond", "set_percentage", {}, "data percentage missing"),
    ("fan.plafond", "oscillate", {"oscillating": 1}, "data oscillating not yes or no"),
    ("fan.plafond", "set_direction", {"direction": "up"}, "data direction not one of the choices"),
    ("fan.plafond", "set_preset_mode", {"preset_mode": "turbo"}, "data preset_mode not one of the choices"),
    ("fan.simpel", "turn_on", {}, OK),
    ("fan.simpel", "turn_off", {}, OK),
    ("fan.simpel", "toggle", {}, OK),
    ("fan.simpel", "set_percentage", {"percentage": 50}, "service not supported by this device"),
    ("fan.alleen_aan", "turn_on", {}, OK),
    ("fan.alleen_aan", "turn_off", {}, "service not supported by this device"),
    ("fan.alleen_aan", "toggle", {}, "service not supported by this device"),
    # climate
    ("climate.woonkamer", "turn_on", {}, OK),
    ("climate.woonkamer", "turn_off", {}, OK),
    ("climate.woonkamer", "set_hvac_mode", {"hvac_mode": "off"}, OK),
    ("climate.woonkamer", "set_temperature", {"temperature": 21.5}, OK),
    ("climate.woonkamer", "set_humidity", {"humidity": 45}, OK),
    ("climate.woonkamer", "set_fan_mode", {"fan_mode": "low"}, OK),
    ("climate.woonkamer", "set_preset_mode", {"preset_mode": "eco"}, OK),
    ("climate.woonkamer", "set_swing_mode", {"swing_mode": "on"}, OK),
    ("climate.woonkamer", "set_hvac_mode", {"hvac_mode": "cool"}, "data hvac_mode not one of the choices"),
    ("climate.woonkamer", "set_temperature", {"temperature": 31}, "data temperature out of range"),
    ("climate.woonkamer", "set_temperature", {"temperature": float("nan")}, "data temperature not a number"),
    ("climate.woonkamer", "set_temperature", {"temperature": float("inf")}, "data temperature not a number"),
    ("climate.woonkamer", "set_temperature", {"temperature": True}, "data temperature not a number"),
    ("climate.woonkamer", "set_temperature", {"temperature": "21"}, "data temperature not a number"),
    ("climate.woonkamer", "set_temperature", {"temperature": 20, "hvac_mode": "heat"}, "data hvac_mode not allowed"),
    ("climate.woonkamer", "set_temperature", {"target_temp_low": 18, "target_temp_high": 22}, "data target_temp_low not allowed"),
    ("climate.woonkamer", "set_humidity", {"humidity": 70}, "data humidity out of range"),
    ("climate.range", "set_temperature", {"target_temp_low": 18, "target_temp_high": 22}, OK),
    ("climate.range", "set_temperature", {"target_temp_low": 23, "target_temp_high": 22}, "target_temp_low above target_temp_high"),
    ("climate.range", "set_temperature", {"target_temp_low": 18}, "data target_temp_high missing"),
    ("climate.range", "set_temperature", {"temperature": 20}, "data temperature not allowed"),
    ("climate.range", "set_hvac_mode", {"hvac_mode": "heat"}, "service not supported by this device"),
    ("climate.range", "turn_on", {}, "service not supported by this device"),
    # cover
    ("cover.zonwering", "open_cover", {}, OK),
    ("cover.zonwering", "stop_cover", {}, OK),
    ("cover.zonwering", "set_cover_position", {"position": 30}, OK),
    ("cover.zonwering", "open_cover_tilt", {}, OK),
    ("cover.zonwering", "set_cover_tilt_position", {"tilt_position": 100}, OK),
    ("cover.zonwering", "set_cover_position", {"position": -1}, "data position out of range"),
    ("cover.simpel", "close_cover", {}, OK),
    ("cover.simpel", "set_cover_position", {"position": 30}, "service not supported by this device"),
    ("cover.simpel", "stop_cover", {}, "service not supported by this device"),
    # valve
    ("valve.water", "open_valve", {}, OK),
    ("valve.water", "set_valve_position", {"position": 50}, OK),
    ("valve.dicht", "close_valve", {}, OK),
    ("valve.dicht", "open_valve", {}, "service not supported by this device"),
    # media_player
    ("media_player.tv", "turn_on", {}, OK),
    ("media_player.tv", "media_play", {}, OK),
    ("media_player.tv", "media_next_track", {}, OK),
    ("media_player.tv", "volume_set", {"volume_level": 0.4}, OK),
    ("media_player.tv", "volume_up", {}, OK),
    ("media_player.tv", "volume_mute", {"is_volume_muted": True}, OK),
    ("media_player.tv", "select_source", {"source": "HDMI 1"}, OK),
    ("media_player.tv", "select_sound_mode", {"sound_mode": "movie"}, OK),
    ("media_player.tv", "shuffle_set", {"shuffle": False}, OK),
    ("media_player.tv", "repeat_set", {"repeat": "one"}, OK),
    ("media_player.tv", "volume_set", {"volume_level": 1.2}, "data volume_level out of range"),
    ("media_player.tv", "select_source", {"source": "Netflix"}, "data source not one of the choices"),
    ("media_player.tv", "repeat_set", {"repeat": "twice"}, "data repeat not one of the choices"),
    ("media_player.tv", "play_media", {"media_content_id": "x"}, "service not allowed"),
    ("media_player.kaal", "turn_on", {}, "service not supported by this device"),
    ("media_player.deurbel", "turn_on", {}, "part of a lock, alarm or camera"),
    # vacuum: allowed on its own device with a camera; nothing else of that device is
    ("vacuum.robot", "start", {}, OK),
    ("vacuum.robot", "return_to_base", {}, OK),
    ("vacuum.robot", "locate", {}, OK),
    ("vacuum.robot", "set_fan_speed", {"fan_speed": "max"}, OK),
    ("vacuum.robot", "set_fan_speed", {"fan_speed": "turbo"}, "data fan_speed not one of the choices"),
    ("vacuum.robot", "send_command", {"command": "x"}, "service not allowed"),
    ("button.robot_reset", "press", {}, "part of a lock, alarm or camera"),
    # lawn_mower
    ("lawn_mower.maaier", "start_mowing", {}, OK),
    ("lawn_mower.maaier", "dock", {}, OK),
    ("lawn_mower.alleen_start", "dock", {}, "service not supported by this device"),
    # humidifier
    ("humidifier.bevochtiger", "turn_on", {}, OK),
    ("humidifier.bevochtiger", "set_humidity", {"humidity": 50}, OK),
    ("humidifier.bevochtiger", "set_mode", {"mode": "eco"}, OK),
    ("humidifier.bevochtiger", "set_humidity", {"humidity": 20}, "data humidity out of range"),
    ("humidifier.zonder", "set_humidity", {"humidity": 95}, OK),  # without min/max: 0..100
    ("humidifier.zonder", "set_mode", {"mode": "eco"}, "service not supported by this device"),
    # water_heater
    ("water_heater.boiler", "turn_on", {}, OK),
    ("water_heater.boiler", "set_temperature", {"temperature": 55}, OK),
    ("water_heater.boiler", "set_operation_mode", {"operation_mode": "performance"}, OK),
    ("water_heater.boiler", "set_away_mode", {"away_mode": True}, OK),
    ("water_heater.boiler", "set_temperature", {"temperature": 70}, "data temperature out of range"),
    ("water_heater.basis", "turn_on", {}, "service not supported by this device"),
    ("water_heater.basis", "set_operation_mode", {"operation_mode": "eco"}, "service not supported by this device"),
    # select, input_select
    ("select.modus", "select_option", {"option": "b"}, OK),
    ("select.modus", "select_option", {"option": "c"}, "data option not one of the choices"),
    ("input_select.kamer", "select_option", {"option": "y"}, OK),
    ("input_select.leeg", "select_option", {"option": "x"}, "service not supported by this device"),
    # number, input_number
    ("number.grens", "set_value", {"value": 7}, OK),
    ("number.grens", "set_value", {"value": 11}, "data value out of range"),
    ("number.onbekend", "set_value", {"value": 5}, "service not supported by this device"),
    ("input_number.dim", "set_value", {"value": 99.5}, OK),
    ("input_number.dim", "set_value", {"value": None}, "data value not a number"),
    # button, input_button
    ("button.reboot", "press", {}, OK),
    ("button.reboot", "press", {"x": 1}, "data x not allowed"),
    ("input_button.bel", "press", {}, OK),
    ("input_button.bel", "turn_on", {}, "service not allowed"),
    # scene
    ("scene.avond", "turn_on", {}, OK),
    ("scene.avond", "turn_on", {"transition": 2}, "data transition not allowed"),
    ("scene.slot", "turn_on", {}, "scene names lock"),
    ("scene.deurbel", "turn_on", {}, "scene names a device with a lock, alarm or camera"),
    ("scene.groep", "turn_on", {}, "scene calls a group"),
    # script
    ("script.schoon", "turn_on", {}, OK),
    ("script.melding", "turn_on", {}, OK),  # a template in a message, not in a target
    ("script.slot", "turn_on", {}, "script names lock"),
    ("script.ander", "turn_on", {}, "script calls a script"),
    ("script.verstopt", "turn_on", {}, "script names a refused domain, a script or an automation"),
    ("script.sjabloon", "turn_on", {}, "script picks its target with a template"),
    ("script.kaal", "turn_on", {}, "script cannot be inspected"),
    ("script.onbekend", "turn_on", {}, "script cannot be inspected"),
    ("script.gebied", "turn_on", {}, "script targets an area, floor or label"),
    ("script.apparaat", "turn_on", {}, "script names a device with a lock, alarm, camera or siren"),
    ("script.scene_slot", "turn_on", {}, "script turns on: scene names lock"),
    ("script.alles", "turn_on", {}, "script targets all entities"),
    ("script.apparaat_actie", "turn_on", {}, "script has a device action of a refused domain"),
    ("script.schoon", "turn_off", {}, "service not allowed"),
    # never, whatever the server sends
    ("lock.voordeur", "unlock", {}, "domain lock is never operated"),
    ("alarm_control_panel.alarm", "alarm_disarm", {}, "domain alarm_control_panel is never operated"),
    ("camera.tuin", "turn_off", {}, "domain camera is never operated"),
    ("siren.sirene", "turn_on", {}, "domain siren is never operated"),
    ("update.core", "install", {}, "domain update is never operated"),
    ("sensor.temp", "turn_on", {}, "domain sensor is not in the table"),
    ("automation.x", "trigger", {}, "domain automation is not in the table"),
    ("switch.thuiswatts_remote_control", "turn_off", {}, "our own entities are not operated this way"),
    ("switch.buren", "turn_on", {}, "entity does not exist"),
    ("light.kleur", "turn_on", None, "no valid data"),
    ("light.kleur", "turn_on", [], "no valid data"),
    ("light.kleur,lock.voordeur", "turn_on", {}, "no valid entity_id"),
    (["light.kleur"], "turn_on", {}, "no valid entity_id"),
    ("light.", "turn_on", {}, "no valid entity_id"),
    ("light.kleur", None, {}, "service not allowed"),
]
for entity_id, service, data, want in cases:
    got = R(hass, entity_id, service, data)
    assert got == want, (entity_id, service, data, got, want)
covered = {e.split(".")[0] for e, *_ in cases if isinstance(e, str)}
assert bediening.TABLE_DOMAINS <= covered, bediening.TABLE_DOMAINS - covered
for domain in bediening.TABLE_DOMAINS:
    assert any(isinstance(e, str) and e.startswith(domain + ".") and w is None for e, s, d, w in cases), f"no pass for {domain}"
    assert any(isinstance(e, str) and e.startswith(domain + ".") and w is not None for e, s, d, w in cases), f"no refusal for {domain}"
print("ok weigeren:", len(cases), "gevallen over", len(bediening.TABLE_DOMAINS), "domeinen")

# --- the report: sf and only the whitelisted attributes, cleaned ---


class Mode(str, Enum):
    HS = "hs"
    COLOR_TEMP = "color_temp"


lamp = st("light.x", "on", supported_features=4, supported_color_modes={Mode.HS, Mode.COLOR_TEMP}, color_mode=Mode.HS,
          brightness=128, rgb_color=(255, 10, 0), effect_list=[f"e{i}" for i in range(60)], effect="x" * 150,
          friendly_name="Lamp", entity_picture="/api/x?token=abc", hs_color=(1.0, 2.0), access_token="geheim",
          min_color_temp_kelvin=float("nan"))
f = bediening.report_fields(lamp)
assert f["sf"] == 4
assert set(f["ba"]) <= set(bediening.BA_KEYS)
assert f["ba"]["supported_color_modes"] == ["color_temp", "hs"], f["ba"]
assert f["ba"]["color_mode"] == "hs" and f["ba"]["brightness"] == 128 and f["ba"]["rgb_color"] == [255, 10, 0]
assert len(f["ba"]["effect_list"]) == 40 and len(f["ba"]["effect"]) == 120
assert "min_color_temp_kelvin" not in f["ba"], "NaN is no value"
for gone in ("friendly_name", "entity_picture", "hs_color", "access_token", "supported_features"):
    assert gone not in f["ba"], gone
assert "geheim" not in json.dumps(f) and "token=" not in json.dumps(f)
assert bediening.report_fields(st("switch.x", "on"))["sf"] is None
assert bediening.report_fields(st("fan.x", "on", supported_features=True))["sf"] is None
assert bediening.report_fields(STATES["climate.woonkamer"])["ba"]["hvac_modes"] == ["off", "heat"]
print("ok rapport: sf en ba")

# --- carrying out: the service with its data, the wait, and staat plus ba to the server ---
DONE = []


async def report_done(self, command_id, staat, brightness, *, refused, volume=None, ba=None):
    DONE.append({"id": command_id, "staat": staat, "b": brightness, "geweigerd": refused, "volume": volume, "ba": ba})


api.Connection._report_done = report_done
conn = api.Connection.__new__(api.Connection)
conn.hass = hass
conn.remote_enabled = True
conn._getikt = {}
STATES["switch.stuk"] = st("switch.stuk", "off")


def bedien(cid, entity_id, service, data=None):
    command = {"id": cid, "type": "bedien", "entity_id": entity_id, "service": service}
    if data is not None:
        command["data"] = data
    return command


async def run():
    await conn._execute(bedien("b1", "climate.woonkamer", "set_temperature", {"temperature": 21.5}))
    await conn._execute(bedien("b2", "cover.zonwering", "set_cover_position", {"position": 30}))
    await conn._execute(bedien("b3", "select.modus", "select_option", {"option": "b"}))
    await conn._execute(bedien("b4", "number.grens", "set_value", {"value": 7}))
    await conn._execute(bedien("b5", "light.kleur", "turn_on", {"brightness_pct": 40}))
    await conn._execute(bedien("b6", "script.schoon", "turn_on", {}))
    await conn._execute(bedien("b7", "fan.simpel", "turn_on"))  # no data: none
    # refused: never a service
    await conn._execute(bedien("r1", "lock.voordeur", "unlock", {}))
    await conn._execute(bedien("r2", "climate.woonkamer", "set_temperature", {"temperature": 99}))
    await conn._execute(bedien("r3", "script.slot", "turn_on", {}))
    await conn._execute(bedien("r4", "light.kleur", "turn_on", "veel"))
    await conn._execute(bedien("r5", "media_player.deurbel", "turn_on", {}))
    # a service that fails is reported as refused, with what HA shows
    await conn._execute(bedien("f1", "switch.stuk", "turn_on", {}))
    # the older commands still go their own way
    await conn._execute({"id": "l1", "entity_id": "light.aanuit", "service": "turn_on", "helderheid": 50})
    await conn._execute({"id": "l2", "entity_id": "switch.stekker", "service": "turn_on"})
    # a check that breaks refuses, and the loop goes on
    real = api.bedien_refusal
    api.bedien_refusal = lambda *a: 1 / 0
    await conn._execute(bedien("r7", "switch.stekker", "turn_on", {}))
    api.bedien_refusal = real
    conn.remote_enabled = False
    await conn._execute(bedien("r6", "switch.stekker", "turn_on", {}))


asyncio.run(run())
assert CALLS == [
    ("climate", "set_temperature", {"entity_id": "climate.woonkamer", "temperature": 21.5}),
    ("cover", "set_cover_position", {"entity_id": "cover.zonwering", "position": 30}),
    ("select", "select_option", {"entity_id": "select.modus", "option": "b"}),
    ("number", "set_value", {"entity_id": "number.grens", "value": 7}),
    ("light", "turn_on", {"entity_id": "light.kleur", "brightness_pct": 40}),
    ("script", "turn_on", {"entity_id": "script.schoon"}),
    ("fan", "turn_on", {"entity_id": "fan.simpel"}),
    ("switch", "turn_on", {"entity_id": "switch.stuk"}),
    ("light", "turn_on", {"entity_id": "light.aanuit", "brightness_pct": 50}),
], CALLS
by = {d["id"]: d for d in DONE}
assert by["b1"]["staat"] == "heat" and not by["b1"]["geweigerd"] and by["b1"]["ba"]["temperature"] == 21.5, by["b1"]
assert by["b2"]["ba"]["current_position"] == 30 and by["b2"]["ba"] == bediening.report_fields(STATES["cover.zonwering"])["ba"]
assert by["b3"]["staat"] == "b" and by["b3"]["ba"]["options"] == ["a", "b"]
assert by["b4"]["staat"] == "7"
assert by["b5"]["staat"] == "on" and by["b5"]["ba"]["supported_color_modes"] == ["color_temp", "hs"]
assert by["b6"]["geweigerd"] is False and by["b7"]["staat"] == "on"
for cid in ("r1", "r2", "r3", "r4", "r5", "r6", "r7"):
    assert by[cid] == {"id": cid, "staat": None, "b": None, "geweigerd": True, "volume": None, "ba": None}, by[cid]
assert by["f1"]["geweigerd"] is True and by["f1"]["staat"] == "off" and by["f1"]["ba"] == {}
assert by["l1"]["geweigerd"] is False and by["l1"]["ba"] is None, "the old light command answers as before"
assert by["l2"]["geweigerd"] is True, "the old command path still refuses a switch"
print("ok uitvoeren")

# --- the wait: what counts as done, per service ---
C = bediening.confirmation
assert C("scene", "turn_on", {}) is None and C("script", "turn_on", {}) is None and C("button", "press", {}) is None
assert C("light", "toggle", {}) is None and C("vacuum", "locate", {}) is None and C("cover", "stop_cover", {}) is None
assert C("light", "turn_on", {})(st("light.x", "on")) and not C("light", "turn_on", {})(st("light.x", "unavailable"))
assert C("media_player", "turn_off", {})(st("m.x", "standby"))
assert C("cover", "open_cover", {})(st("c.x", "opening")) and not C("cover", "open_cover", {})(st("c.x", "closed"))
assert C("valve", "close_valve", {})(st("v.x", "closing"))
assert C("number", "set_value", {"value": 7})(st("n.x", "7.0"))
assert C("climate", "set_hvac_mode", {"hvac_mode": "off"})(st("c.x", "off"))
assert C("cover", "set_cover_tilt_position", {"tilt_position": 20})(st("c.x", "open", current_tilt_position=20))
assert not C("media_player", "volume_set", {"volume_level": 0.4})(st("m.x", "on", volume_level=0.3))
assert C("water_heater", "set_away_mode", {"away_mode": True})(st("w.x", "eco", away_mode="on"))
print("ok wachten")

# --- DIR-2127 (Joost 19-12: a lamp 1-4 s, the logbook 6-18 s): no wait for the device, commands beside each other ---
import time as _time  # noqa: E402


class Traag:
    """A device that takes the command but shows its new state only later (as many Zigbee and MQTT lamps do)."""

    def __init__(self, hass, slow=None, delay=0.0):
        self.hass, self.slow, self.delay, self.order = hass, slow or set(), delay, []

    async def async_call(self, domain, service, data, blocking=False):
        eid = data["entity_id"]
        self.order.append(("start", eid, service))
        if eid in self.slow:
            await asyncio.sleep(self.delay)  # HA's own call to the device takes this long
        self.order.append(("klaar", eid, service))


DONE.clear()
STATES["light.traag"] = st("light.traag", "off", supported_color_modes=["onoff"])
STATES["light.snel"] = st("light.snel", "off", supported_color_modes=["onoff"])
STATES["light.weg"] = st("light.weg", "unavailable", supported_color_modes=["onoff"])
conn.remote_enabled = True
conn.hass = hass
traag = Traag(hass, slow={"light.traag"}, delay=0.5)
hass.services = traag


async def run2():
    t0 = _time.monotonic()
    await conn._execute(bedien("t1", "light.snel", "turn_on", {}))  # HA took it, the lamp did not show it yet
    assert _time.monotonic() - t0 < 0.3, "no wait for the device any more (was up to 8 s)"
    await conn._execute(bedien("t2", "light.weg", "turn_on", {}))  # the lamp is offline: that is said at once

    # beside each other: a slow lamp does not hold the next one; the same lamp keeps the order of the taps
    tasks = []
    conn._opdracht_locks = {}
    conn.entry = NS(entry_id="e", async_create_background_task=lambda h, coro, name: tasks.append(asyncio.ensure_future(coro)))
    t0 = _time.monotonic()
    conn._start(bedien("p1", "light.traag", "turn_on", {}))
    conn._start(bedien("p2", "light.snel", "turn_on", {}))
    conn._start(bedien("p3", "light.traag", "turn_off", {}))
    await asyncio.sleep(0.1)
    assert any(d["id"] == "p2" for d in DONE), "the quick lamp answered while the slow one was still busy"
    assert not any(d["id"] in ("p1", "p3") for d in DONE)
    await asyncio.gather(*tasks)
    assert _time.monotonic() - t0 < 1.4, "the slow lamp's two commands took their own time, nothing else waited"
    slow = [o for o in traag.order if o[1] == "light.traag"]
    assert slow == [("start", "light.traag", "turn_on"), ("klaar", "light.traag", "turn_on"), ("start", "light.traag", "turn_off"), ("klaar", "light.traag", "turn_off")], slow


asyncio.run(run2())
by = {d["id"]: d for d in DONE}
assert by["t1"]["staat"] is None and by["t1"]["geweigerd"] is False, by["t1"]
assert by["t2"]["staat"] == "unavailable", by["t2"]
assert set(conn._getikt) >= {"light.snel", "light.traag"}
print("ok snel: geen wachten op het apparaat, opdrachten naast elkaar, per apparaat op volgorde")
