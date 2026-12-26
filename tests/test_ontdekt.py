"""Gevonden in je huis (DIR-2090): what a discovered device's step asks of the resident, on Home Assistant's own schemas.

    ~/.local/share/thuiswatts/ha-2026.12.2/venv/bin/python tests/test_ontdekt.py     (Home Assistant importable)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import probatio  # noqa: E402
from homeassistant.data_entry_flow import FlowResultType  # noqa: E402

from custom_components.thuiswatts import ontdekt  # noqa: E402

form = lambda step_id, schema=None, errors=None: {"type": FlowResultType.FORM, "step_id": step_id, "data_schema": schema, "errors": errors}  # noqa: E731

# dlna_dmr, cast, sonos, shelly: a confirm step without fields
assert ontdekt.soort_van(form("confirm")) == ("bevestig", None)
assert ontdekt.soort_van(form("discovery_confirm", probatio.Schema({}))) == ("bevestig", None)
# hue, nanoleaf, deconz: press the button on the bridge
assert ontdekt.soort_van(form("link")) == ("knop", None)
# samsungtv, webostv: allow it on the tv
assert ontdekt.soort_van(form("pairing")) == ("toestaan", None)
# androidtv_remote (its own schema: probatio.Required("pin"): str), philips_js, homekit_controller: the code on the device
assert ontdekt.soort_van(form("pair", probatio.Schema({probatio.Required("pin"): str}))) == ("code", "pin")
assert ontdekt.soort_van(form("pair", probatio.Schema({probatio.Required("pairing_code"): str, probatio.Optional("x", default=False): bool}))) == ("code", "pairing_code")
# a field with a default is no work for the resident
assert ontdekt.soort_van(form("confirm", probatio.Schema({probatio.Optional("allow_unreachable", default=False): bool}))) == ("bevestig", None)
assert ontdekt.soort_van(form("confirm", probatio.Schema({probatio.Required("host", default="192.168.1.2"): str}))) == ("bevestig", None)
# an address, a password, a key: left to the installer
# an empty default is still a question (SolarEdge's cloud: site id and API key), never a bare yes (DIR-2442)
assert ontdekt.soort_van(form("user", probatio.Schema({probatio.Required("name", default="SolarEdge"): str, probatio.Required("site_id", default=""): str}))) == ("samen", None)
assert ontdekt.soort_van(form("user", probatio.Schema({probatio.Required("host"): str}))) == ("samen", None)
assert ontdekt.soort_van(form("auth", probatio.Schema({probatio.Required("username"): str, probatio.Required("password"): str}))) == ("samen", None)
assert ontdekt.soort_van(form("encryption_key", probatio.Schema({probatio.Required("noise_psk"): str}))) == ("samen", None)
# a brand login (OAuth) and a wait
assert ontdekt.soort_van({"type": FlowResultType.EXTERNAL_STEP, "step_id": "auth", "url": "https://x"}) == ("login", None)
assert ontdekt.soort_van({"type": FlowResultType.SHOW_PROGRESS, "step_id": "wait"}) == ("wacht", None)
assert ontdekt.soort_van({"type": FlowResultType.MENU, "step_id": "kies"}) == ("samen", None)

# plain text from Home Assistant's description: placeholders, no images or markup
assert ontdekt._schoon("Druk op de knop van de **{name}**. ![Knop](/static/x.jpg) Zie [hier](https://x).", {"name": "Hue"}) == "Druk op de knop van de Hue. Zie hier."


class Integratie(ontdekt.Integration):  # noqa: D101
    def __init__(self, domain, built_in=True, platforms=()):  # noqa: D107
        self.domain, self._b, self._p = domain, built_in, set(platforms)

    @property
    def is_built_in(self):  # noqa: D102
        return self._b

    def platforms_exists(self, names):  # noqa: D102
        return [n for n in names if n in self._p]


assert ontdekt.toegestaan(Integratie("dlna_dmr", platforms={"media_player"}), {})
assert not ontdekt.toegestaan(Integratie("hacs_ding", built_in=False), {}), "only what HA ships (P8)"
assert not ontdekt.toegestaan(Integratie("nuki", platforms={"lock", "sensor"}), {}), "never a lock integration"
assert not ontdekt.toegestaan(Integratie("reolink", platforms={"camera", "switch"}), {}), "never a camera integration"
assert not ontdekt.toegestaan(Integratie("risco", platforms={"alarm_control_panel"}), {}), "never an alarm integration"
assert not ontdekt.toegestaan(Integratie("thuiswatts"), {})
assert ontdekt.toegestaan(Integratie("esphome", platforms={"lock", "camera", "light"}), {}), "a protocol for every kind of device"
hk = Integratie("homekit_controller", platforms={"lock", "camera", "light"})
assert ontdekt.toegestaan(hk, {"context": {"title_placeholders": {"name": "Lamp", "category": "Lightbulb"}}})
assert not ontdekt.toegestaan(hk, {"context": {"title_placeholders": {"name": "Slot", "category": "Door Lock"}}})
assert not ontdekt.toegestaan(hk, {"context": {"title_placeholders": {"name": "Bel", "category": "Video Doorbell"}}})
print("ok test_ontdekt")
