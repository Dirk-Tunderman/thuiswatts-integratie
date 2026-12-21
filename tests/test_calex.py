"""Calex koppelen (DIR-2094): what Tuya's steps ask, and the QR's content, on Home Assistant's own Tuya schemas.

    ~/.local/share/thuiswatts/ha-2026.12.2/venv/bin/python tests/test_calex.py     (Home Assistant importable)

The schemas below are built exactly as homeassistant/components/tuya/config_flow.py (2026.12.2) builds them.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import probatio  # noqa: E402
from homeassistant.data_entry_flow import FlowResultType  # noqa: E402
from homeassistant.helpers import selector  # noqa: E402

from custom_components.thuiswatts import calex  # noqa: E402

TOKEN = "AbC123-xyz_9"
form = lambda step_id, schema=None, errors=None: {"type": FlowResultType.FORM, "step_id": step_id, "data_schema": schema, "errors": errors}  # noqa: E731
user = probatio.Schema({probatio.Required("user_code", default=""): str})
scan = probatio.Schema({probatio.Optional("QR"): selector.QrCodeSelector(config=selector.QrCodeSelectorConfig(
    data=f"tuyaSmart--qrLogin?token={TOKEN}", scale=5, error_correction_level=selector.QrErrorCorrectionLevel.QUARTILE))})

assert calex.qr_van(form("scan", scan)) == f"tuyaSmart--qrLogin?token={TOKEN}"
assert calex.stap_van(form("user", user)) == "code"
assert calex.stap_van(form("reauth_user_code", user)) == "code"
assert calex.stap_van(form("scan", scan)) == "qr"
assert calex.stap_van(form("reauth_confirm")) == "bevestig"
assert calex.stap_van(form("iets_anders")) == "anders"
assert calex.stap_van({"type": FlowResultType.CREATE_ENTRY}) == "anders"
# a QR with anything else in it is never passed on
raar = probatio.Schema({probatio.Optional("QR"): selector.QrCodeSelector(config=selector.QrCodeSelectorConfig(data="https://evil.example/x", scale=5, error_correction_level=selector.QrErrorCorrectionLevel.QUARTILE))})
assert calex.qr_van(form("scan", raar)) is None
assert calex.stap_van(form("scan", raar)) == "anders"
# the User Code: a short code without spaces or markup; Tuya says whether it is right
for goed in ("abc", "Ab12Cd34", "a-b_c"):
    assert calex.USER_CODE.match(goed), goed
for fout in ("", "ab", "a b", "<x>", "x" * 65):
    assert not calex.USER_CODE.match(fout), fout


class Flows:  # noqa: D101
    def __init__(self, progress=()):  # noqa: D107
        self._progress = {f["flow_id"]: object() for f in progress}
        self._lijst = list(progress)

    def async_progress_by_handler(self, handler):  # noqa: D102
        return [f for f in self._lijst if f["handler"] == handler]


class Entries:  # noqa: D101
    def __init__(self, entries, flows):  # noqa: D107
        self._e, self.flow = entries, flows

    def async_entries(self, domain):  # noqa: D102
        return [e for e in self._e if e.domain == domain]


class Entry:  # noqa: D101
    def __init__(self, state):  # noqa: D107
        from homeassistant.config_entries import ConfigEntryState  # noqa: PLC0415
        self.domain, self.entry_id, self.state = "tuya", "e1", getattr(ConfigEntryState, state)


class Hass:  # noqa: D101
    def __init__(self, entries=(), progress=()):  # noqa: D107
        self.config_entries = Entries(list(entries), Flows(progress))


def maak(**kw):
    c = calex.Calex(Hass(**kw), lambda: None, None)
    c._apparaten = lambda: 3  # noqa: SLF001 - the device registry is not under test here
    return c


# no Tuya coupling: uit, and start is allowed
c = maak()
assert c.report() == {"v": 1, "staat": "uit", "apparaten": 0}
assert c.refusal("start", None) is None
assert c.refusal("wis", None) == "unknown action"
assert c.refusal("code", "abc") == "no Calex flow of ours", "no code without our own flow"
# a coupling that is there stays (P10): Verbonden, and no second login
c = maak(entries=[Entry("LOADED")])
assert c.report() == {"v": 1, "staat": "gekoppeld", "apparaten": 3}
assert c.refusal("start", None) == "a Tuya coupling is already there (P10)"
# HA asks for a new login: opnieuw, and start walks HA's own re-login flow
reauth = {"flow_id": "r1", "handler": "tuya", "context": {"source": "reauth"}}
c = maak(entries=[Entry("LOADED")], progress=[reauth])
assert c.report()["staat"] == "opnieuw"
assert c.refusal("start", None) is None
assert maak(entries=[Entry("SETUP_ERROR")]).report()["staat"] == "opnieuw"
assert maak(entries=[Entry("SETUP_RETRY")]).report()["staat"] == "weg"
# our flow at the code step: only a code of the right form; at the scan step only gescand
c = maak(progress=[{"flow_id": "u1", "handler": "tuya", "context": {"source": "user"}}])
c._flow_id, c._staat = "u1", {"fase": "stap", "soort": "code"}  # noqa: SLF001
assert c.refusal("code", "Ab12") is None
assert c.refusal("code", "a b") == "no valid user code"
assert c.refusal("gescand", None) == "not at the scan step"
c._staat = {"fase": "stap", "soort": "qr", "qr": "tuyaSmart--qrLogin?token=x"}  # noqa: SLF001
assert c.refusal("gescand", None) is None
assert c.report()["stap"] == {"fase": "stap", "soort": "qr", "qr": "tuyaSmart--qrLogin?token=x"}
assert "user_code" not in str(c.report()), "the User Code is never in the report"
print("ok: calex")
