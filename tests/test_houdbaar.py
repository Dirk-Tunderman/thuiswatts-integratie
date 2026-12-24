"""A command that was fetched before the machine slept never runs after it (DIR-2351).

The house asks the server right before running a command with "vraag"; no yes, no action. A command without it (an
older server) runs as before.

    python3 tests/test_houdbaar.py     (with Home Assistant importable, e.g. the venv of HA 2026.12.2)
"""
import asyncio
import os
import sys
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from custom_components.thuiswatts import api  # noqa: E402


def verbinding(antwoord):
    """A connection whose server answers `ha/mag` with `antwoord` (a dict, a status or an exception)."""
    c = object.__new__(api.Connection)
    gedaan, gevraagd = [], []

    class Resp:
        status = antwoord if isinstance(antwoord, int) else 200

        async def __aenter__(self):
            if isinstance(antwoord, BaseException):
                raise antwoord
            return self

        async def __aexit__(self, *a):
            return False

        async def json(self, content_type=None):
            return antwoord

    def post(url, json=None, **k):
        gevraagd.append((url, json))
        return Resp()

    async def call(domain, service, data, blocking=False):
        gedaan.append(f"{domain}.{service} {data['entity_id']}")

    async def klaar(*a, **k):
        return None

    c._http = NS(post=post)
    c._headers = lambda: {}
    c.server = "http://server"
    c.remote_enabled, c._getikt = True, {}
    c.hass = NS(states=NS(get=lambda e: NS(state="on", attributes={})), services=NS(async_call=call))
    c._report_done = klaar
    return c, gedaan, gevraagd


async def main():
    api.bedien_refusal = lambda *a: None
    api.report_fields = lambda s: {"ba": None}
    opdracht = {"id": "a1b2c3d4e5f6", "type": "bedien", "entity_id": "light.proef", "service": "turn_off", "data": {}, "vraag": True}
    for antwoord, loopt in (({"mag": True}, True), ({"mag": False}, False), ({}, False), (404, False), (TimeoutError(), False)):
        c, gedaan, gevraagd = verbinding(antwoord)
        await c._execute(dict(opdracht))
        assert bool(gedaan) is loopt, (antwoord, gedaan)
        assert gevraagd == [("http://server/api/assistent/ha/mag", {"id": opdracht["id"]})], gevraagd
    c, gedaan, gevraagd = verbinding({"mag": False})
    await c._execute({k: v for k, v in opdracht.items() if k != "vraag"})
    assert gedaan and not gevraagd, (gedaan, gevraagd)
    print("ok houdbaar")


asyncio.run(main())
