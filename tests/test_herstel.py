"""Herstel (DIR-2231): the Supervisor's unit restarted over D-Bus, and every refusal checked in the house.

systemd is a stand-in here, shaped as measured on the gate's HA OS (DIR-2218): ListUnitsByPatterns gives
haos-supervisor.service; a restart gives a new ActiveEnterTimestamp; after its start limit the unit stays `failed`
until ResetFailedUnit. The real route runs on the gate's HA OS: smart-home tests/e2e/route-herstel.mjs.

    python3 tests/test_herstel.py     (no Home Assistant needed: the few HA names are stubbed here)
"""
import asyncio
import os
import re
import sys
import time
import types
from types import SimpleNamespace as NS

ROOT = os.path.join(os.path.dirname(__file__), "..")
STAND = {"hassio": True, "info": "running", "fout": None, "addons": ["abcd1234_thuiswatts_installatie"]}


class Client:
    async def info(self):
        if STAND["fout"]:
            raise STAND["fout"]
        return NS(state=NS(value=STAND["info"]))

    @property
    def addons(self):
        async def lijst():
            if STAND["fout"]:
                raise STAND["fout"]
            return [NS(slug=s) for s in STAND["addons"]]
        return NS(list=lijst)


def stub(name, **attrs):
    mod = types.ModuleType(name)
    mod.__dict__.update(attrs)
    sys.modules[name] = mod
    return mod


stub("homeassistant")
stub("homeassistant.core", CoreState=None, HomeAssistant=object)
stub("homeassistant.helpers")
stub("homeassistant.helpers.hassio", is_hassio=lambda hass: STAND["hassio"])
stub("homeassistant.components")
stub("homeassistant.components.hassio", get_supervisor_client=lambda hass: Client())
pkg = types.ModuleType("thuiswatts")
pkg.__path__ = [os.path.join(ROOT, "custom_components", "thuiswatts")]  # __init__ never runs
sys.modules["thuiswatts"] = pkg

import importlib  # noqa: E402

herstel = importlib.import_module("thuiswatts.herstel")
herstel.HERSTEL_KIJK = 0
herstel.HERSTEL_WACHT = 2


class Systemd:
    """The host's systemd as seen over D-Bus. `na`: what a restart does: 'start' (a new start, after `looks` looks),
    'nooit' (stays as it is), or 'failed' (systemd gives up, start limit)."""

    def __init__(self, units=("haos-supervisor.service",), active="active", sub="running", start=None, na="start", looks=2):
        self.units, self.active, self.sub, self.result = list(units), active, sub, "success"
        self.start = time.time() - 3600 if start is None else start
        self.na, self.looks, self.calls, self.te_gaan = na, looks, [], None

    async def roep(self, bus, doel, lid, signatuur="", body=None):
        self.calls.append(lid)
        if lid == "ListUnitsByPatterns":
            return [[(u, "", "loaded", "active", "running", "", "/", 0, "", "/") for u in self.units]]
        if lid == "LoadUnit":
            return ["/org/freedesktop/systemd1/unit/haos_2dsupervisor_2eservice"]
        if lid == "Get":
            if self.te_gaan is not None:
                self.te_gaan -= 1
                if self.te_gaan == 0:
                    self.active, self.sub, self.start = "active", "running", time.time()
                    STAND["info"] = "running"
            return [NS(value={"ActiveState": self.active, "SubState": self.sub, "Result": self.result,
                              "ActiveEnterTimestamp": int(self.start * 1_000_000)}[body[1]])]
        if lid == "ResetFailedUnit":
            self.active, self.sub, self.result = "inactive", "dead", "success"
            return []
        if lid == "RestartUnit":
            if self.active == "failed":
                raise herstel.DbusFout("RestartUnit: org.freedesktop.systemd1.UnitStartLimitHit")  # not reset first
            if self.na == "start":
                self.active, self.sub, self.te_gaan = "deactivating", "stop-sigterm", self.looks * 4  # 4 Gets per look
            elif self.na == "failed":
                self.active, self.sub, self.result = "failed", "failed", "start-limit-hit"
            return ["/org/freedesktop/systemd1/job/1"]
        raise AssertionError(f"unexpected D-Bus call {lid}")


class Bus:
    def __init__(self):
        self.dicht = False

    def disconnect(self):
        self.dicht = True


def met(sd, bus_fout=None):
    async def _bus():
        if bus_fout:
            raise bus_fout
        return Bus()
    herstel._bus = _bus
    herstel._roep = sd.roep


def run(c):
    return asyncio.run(c)


HASS = NS()


def nieuw():
    STAND.update(hassio=True, info="setup", fout=None, addons=["abcd1234_thuiswatts_installatie"])
    return herstel.Herstel()


def test_herstart_vastgelopen():
    h = nieuw()
    sd = Systemd()
    met(sd)
    reden, bus, naam = run(h.weigering(HASS, "supervisor", True))
    assert reden is None and naam == "haos-supervisor.service", reden
    STAND["fout"] = Exception("System is not ready with state: setup")
    voor = run(h.voor(HASS, bus, naam))
    assert voor == {"api": "setup", "unit": "active/running"}, voor  # the hang is named, not "weg"
    STAND["fout"] = None
    uit = run(h.voer_uit(HASS, bus, naam))
    assert uit["staat"] == "klaar" and uit["na"]["api"] == "running" and uit["bijwerken"] == "ja", uit
    # always reset first: past systemd's start limit a restart stops the Supervisor and leaves it off (gate HA 21-12)
    assert sd.calls.index("ResetFailedUnit") < sd.calls.index("RestartUnit") and sd.calls.count("RestartUnit") == 1, sd.calls
    assert bus.dicht and not h.bezig and len(h.pogingen) == 1


def test_failed_eerst_reset():
    h = nieuw()
    sd = Systemd(active="failed", sub="failed")
    sd.result = "start-limit-hit"
    met(sd)
    reden, bus, naam = run(h.weigering(HASS, "supervisor", True))
    assert reden is None, reden
    uit = run(h.voer_uit(HASS, bus, naam))
    assert sd.calls.index("ResetFailedUnit") < sd.calls.index("RestartUnit"), sd.calls
    assert uit["staat"] == "klaar", uit


def test_systemd_geeft_op():
    h = nieuw()
    sd = Systemd(na="failed")
    met(sd)
    _, bus, naam = run(h.weigering(HASS, "supervisor", True))
    uit = run(h.voer_uit(HASS, bus, naam))
    assert uit["staat"] == "mislukt" and "start-limit-hit" in uit["fout"], uit
    assert "bijwerken" not in uit


def test_komt_niet_terug():
    h = nieuw()
    sd = Systemd(na="nooit")
    met(sd)
    _, bus, naam = run(h.weigering(HASS, "supervisor", True))
    uit = run(h.voer_uit(HASS, bus, naam))
    assert uit["staat"] == "mislukt" and "niet running" in uit["fout"], uit
    assert not h.bezig and bus.dicht


def test_aangenomen_is_geen_succes():
    # D-Bus accepts, the unit starts again, but the API keeps refusing: not klaar
    h = nieuw()
    sd = Systemd()
    met(sd)
    _, bus, naam = run(h.weigering(HASS, "supervisor", True))
    orig = sd.roep

    async def blijft_setup(*a, **k):
        r = await orig(*a, **k)
        STAND["info"] = "setup"
        return r
    herstel._roep = blijft_setup
    uit = run(h.voer_uit(HASS, bus, naam))
    assert uit["staat"] == "mislukt", uit


def test_weigeringen():
    h = nieuw()
    met(Systemd())
    assert run(h.weigering(HASS, "host", True))[0] == "onbekende actie"
    assert run(h.weigering(HASS, "reboot", True))[0] == "onbekende actie"
    assert run(h.weigering(HASS, None, True))[0] == "onbekende actie"
    assert run(h.weigering(HASS, "supervisor", False))[0] == "op afstand uit"
    STAND["hassio"] = False
    assert run(h.weigering(HASS, "supervisor", True))[0] == "geen HA OS"
    STAND["hassio"] = True
    met(Systemd(units=("hassio-supervisor.service",)))  # Supervised on Debian: not HA OS
    assert run(h.weigering(HASS, "supervisor", True))[0] == "geen HA OS"
    met(Systemd(units=()))
    assert run(h.weigering(HASS, "supervisor", True))[0] == "geen HA OS"
    met(Systemd(units=("hassos-supervisor.service",)))  # the older name counts
    assert run(h.weigering(HASS, "supervisor", True))[0] is None
    met(Systemd(), bus_fout=FileNotFoundError("/run/dbus/system_bus_socket"))
    assert run(h.weigering(HASS, "supervisor", True))[0] == "geen D-Bus"
    met(Systemd(start=time.time() - 60))
    assert run(h.weigering(HASS, "supervisor", True))[0].startswith("net gestart"), "binnen 5 min na een start"
    met(Systemd(active="deactivating", sub="stop-sigterm"))
    assert run(h.weigering(HASS, "supervisor", True))[0] == "start of stopt al"
    h.bezig = True
    met(Systemd())
    assert run(h.weigering(HASS, "supervisor", True))[0] == "al bezig"


def test_hooguit_drie_per_uur():
    h = nieuw()
    for _ in range(herstel.HERSTEL_MAX_PER_UUR):
        sd = Systemd()
        met(sd)
        reden, bus, naam = run(h.weigering(HASS, "supervisor", True))
        assert reden is None, reden
        assert run(h.voer_uit(HASS, bus, naam))["staat"] == "klaar"
    met(Systemd())
    assert run(h.weigering(HASS, "supervisor", True))[0] == "al 3 keer dit uur"
    h.pogingen = [time.monotonic() - 3601] * 3  # an hour later it may again
    assert run(h.weigering(HASS, "supervisor", True))[0] is None


def test_bijwerken_daarna():
    h = nieuw()
    STAND["addons"] = []
    sd = Systemd()
    met(sd)
    _, bus, naam = run(h.weigering(HASS, "supervisor", True))
    assert run(h.voer_uit(HASS, bus, naam))["bijwerken"] == "geen add-on"


def test_api_stand():
    STAND.update(fout=None, info="running")
    assert run(herstel.api_stand(HASS)) == "running"
    STAND["fout"] = Exception("System is not ready with state: setup")
    assert run(herstel.api_stand(HASS)) == "setup"
    STAND["fout"] = ConnectionError("Cannot connect to host supervisor:80")
    assert run(herstel.api_stand(HASS)) == "weg"
    STAND["fout"] = None


def test_nooit_de_host():
    bron = open(os.path.join(ROOT, "custom_components", "thuiswatts", "herstel.py")).read()
    code = re.sub(r'""".*?"""', "", bron, flags=re.S)
    for verboden in ("login1", "Reboot", "PowerOff", "Halt", "StopUnit", "KillUnit", "subprocess", "os.system"):
        assert verboden not in code, f"{verboden} hoort niet in herstel.py"
    assert herstel.HERSTEL_ACTIES == frozenset({"supervisor"})


def test_api_kent_de_opdracht():
    api = open(os.path.join(ROOT, "custom_components", "thuiswatts", "api.py")).read()
    i = api.index("COMMAND_HERSTEL:")
    assert i < api.index("if service == SERVICE_UPDATE and entity_id is None"), "herstel komt vóór de andere toetsen"
    assert 'body["herstel"] = self._herstel' in api
    # na de herstart gaat de verse stand van de Supervisor in hetzelfde rapport mee, niet pas na SUPERVISOR_KIJK s
    run = api[api.index("uit = await herstel.voer_uit("):]
    run = run[: run.index("self._schedule_push()")]
    assert "self._supervisor = await supervisor_state(self.hass)" in run


if __name__ == "__main__":
    n = 0
    for naam, f in list(globals().items()):
        if naam.startswith("test_") and callable(f):
            f()
            n += 1
    print(f"test_herstel: {n} ok")
