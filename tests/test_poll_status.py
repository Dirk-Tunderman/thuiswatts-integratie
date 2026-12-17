"""A poll that gets an error status is never a refused login (DIR-2067-6).

Joost, 15-12: after updating to 0.3.2 his full report (87-110 KB) got a 413 from our proxy (64 KB). The plain 4xx was
taken for a refused login: polling stopped and HA asked to log in again, so his house went dark until he acted. Now
only 401 (the server) and a refused token refresh stop the loop; 413, 422, 5xx try again later.

    python3 tests/test_poll_status.py     (with Home Assistant importable, e.g. the venv of HA 2026.12.2)
"""
import asyncio
import os
import sys
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from custom_components.thuiswatts import api  # noqa: E402


class Resp:
    def __init__(self, status):
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def json(self, content_type=None):
        return {"opdrachten": []}


def verbinding(statussen):
    c = object.__new__(api.Connection)
    gezien = []

    async def geldig():
        return None

    c.session = NS(async_ensure_token_valid=geldig, token={"access_token": "x"})
    c._http = NS(post=lambda *a, **k: (gezien.append(1), Resp(statussen.pop(0)))[1])
    c.server, c.version, c.hass = "http://server", "0.3.3", None
    c.samsung = NS(report=lambda: None)

    async def niets():
        return []

    c.ontdekt = NS(report=niets, listen=lambda: (lambda: None), cancel=lambda: None)
    c.statistiek = NS(async_refresh=niets, report=lambda: None, verstuurd=lambda: None)  # DIR-2102-2
    return c, gezien


async def main():
    api.build_report = lambda *a, **k: {}

    async def iconen(hass):
        return {}

    api.report_icons = iconen

    # _poll: 413 and 500 are a server status, 401 is a log-out
    for status, fout in ((413, api._ServerStatus), (500, api._ServerStatus), (422, api._ServerStatus), (401, api._LoggedOut)):
        c, _ = verbinding([status])
        try:
            await c._poll()
            raise AssertionError(f"{status}: no error")
        except fout:
            pass
    c, _ = verbinding([200])
    assert await c._poll() == []
    print("ok poll-status")

    # the loop: a 413 retries (no reauth), then a 401 stops with reauth
    c, gezien = verbinding([413, 413, 200, 401])
    reauth, wachten = [], []
    c.hass = NS(bus=NS(async_listen=lambda *a: (lambda: None)))
    c.entry = NS(async_on_unload=lambda f: None, async_create_background_task=lambda h, coro, n: coro.close(), async_start_reauth=lambda h: reauth.append(1), entry_id="e")
    c.samsung = NS(report=lambda: None, async_run=lambda: asyncio.sleep(0))
    c.ontdekt = NS(report=c.ontdekt.report, listen=lambda: (lambda: None), cancel=lambda: None)
    c.switch_ready = asyncio.Event()
    c.switch_ready.set()
    c.remote_enabled, c._lezen, c._failing = True, False, False

    async def later(why):
        wachten.append(why)

    c._retry_later = later
    await asyncio.wait_for(c.async_run(), 5)
    assert wachten == ["status 413", "status 413"], wachten
    assert reauth == [1] and len(gezien) == 4, (reauth, gezien)
    print("ok lus: 413 probeert opnieuw, 401 vraagt opnieuw inloggen")


asyncio.run(main())
