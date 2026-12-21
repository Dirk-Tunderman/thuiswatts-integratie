"""Serve one stand-in Samsung washer on this machine's own address (for smart-home tests/ha/samsung-wegwerp.mjs).

Not production code. Runs inside a throwaway container next to a throwaway Home Assistant (DIR-2207): the washer
binds 0.0.0.0 on a localthings port and stays silent on multicast, the way Joost's machines behaved (21-12: 0 OCF
answers). Run with this repository at /repo:  python3 /repo/tests/samsung_fake_serve.py [port]
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import types

ROOT = Path(__file__).resolve().parent.parent
# the thuiswatts package without its HA __init__ (the same trick as the unit-test runner)
pkg = types.ModuleType("thuiswatts")
pkg.__path__ = [str(ROOT / "custom_components" / "thuiswatts")]
sys.modules["thuiswatts"] = pkg
sys.path.insert(0, str(ROOT / "tests"))

from samsung_fake import FakeWasher  # noqa: E402


async def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 49154
    w = FakeWasher(kind="wasmachine", model="WW90T554AAE", name="Wasmachine", power=True)
    await w.start(host="0.0.0.0", port=port)
    print(f"fake washer on 0.0.0.0:{w.port}", flush=True)
    await asyncio.Event().wait()


asyncio.run(main())
