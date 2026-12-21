"""Bijwerken only when HA and its Supervisor run (DIR-2190), and a failed update told as a reason.

On 21-12 09:25 Joost's update was sent while his Supervisor was still starting; HA's log said
"do_backup_partial blocked from execution, system is not running - startup". The integration now reports the
Supervisor's own state (GET /info, aiohasupervisor RootInfo.state) and refuses with "opstarten" while HA or the
Supervisor starts; "no newer add-on" is a reason, no longer a silent no-op.

    python3 tests/test_bijwerken_running.py     (no Home Assistant needed: the few HA names are stubbed here)
"""
import asyncio
import enum
import os
import sys
import types
from types import SimpleNamespace as NS

ROOT = os.path.join(os.path.dirname(__file__), "..")


# as homeassistant/core.py (dev, read 21-12): lower case names, upper case values; the report sends the name
CoreState = enum.Enum("CoreState", {"not_running": "NOT_RUNNING", "starting": "STARTING", "running": "RUNNING", "stopping": "STOPPING"})
STAND = {"hassio": True, "info": NS(state=NS(value="running")), "fout": None, "addons": []}


class Client:
    async def info(self):
        if STAND["fout"]:
            raise STAND["fout"]
        return STAND["info"]


def stub(name, **attrs):
    mod = types.ModuleType(name)
    mod.__dict__.update(attrs)
    sys.modules[name] = mod
    return mod


stub("homeassistant")
stub("homeassistant.core", CoreState=CoreState, HomeAssistant=object)
stub("homeassistant.helpers")
stub("homeassistant.helpers.hassio", is_hassio=lambda hass: STAND["hassio"])
stub("homeassistant.components")
stub("homeassistant.components.hassio", get_supervisor_client=lambda hass: Client())
pkg = types.ModuleType("thuiswatts")
pkg.__path__ = [os.path.join(ROOT, "custom_components", "thuiswatts")]  # __init__ never runs
sys.modules["thuiswatts"] = pkg

import importlib  # noqa: E402

bijwerken = importlib.import_module("thuiswatts.bijwerken")


def run(c):
    return asyncio.run(c)


def test_supervisor_state():
    hass = NS(state=CoreState.running)
    STAND.update(hassio=True, info=NS(state=NS(value="startup")), fout=None)
    assert run(bijwerken.supervisor_state(hass)) == "startup"
    STAND["info"] = NS(state=NS(value="running"))
    assert run(bijwerken.supervisor_state(hass)) == "running"
    STAND["fout"] = ConnectionError("Supervisor not reachable")
    assert run(bijwerken.supervisor_state(hass)) == "weg"
    STAND.update(fout=None, hassio=False)
    assert run(bijwerken.supervisor_state(hass)) == "geen"
    STAND["hassio"] = True


def test_startup_refusal():
    STAND.update(info=NS(state=NS(value="startup")), fout=None)
    assert run(bijwerken.startup_refusal(NS(state=CoreState.running))) is True, "Supervisor startup: niets beginnen"
    STAND["info"] = NS(state=NS(value="running"))
    assert run(bijwerken.startup_refusal(NS(state=CoreState.starting))) is True, "HA starting: niets beginnen"
    assert run(bijwerken.startup_refusal(NS(state=CoreState.running))) is False
    # unreachable or absent: not "opstarten"; the old answer (geen add-on) keeps its own reason at our server
    STAND["fout"] = ConnectionError("x")
    assert run(bijwerken.startup_refusal(NS(state=CoreState.running))) is False
    STAND["fout"] = None
    assert bijwerken.core_state(NS(state=CoreState.running)) == "running"


if __name__ == "__main__":
    test_supervisor_state()
    test_startup_refusal()
    print("ok: bijwerken running (2 tests)")
