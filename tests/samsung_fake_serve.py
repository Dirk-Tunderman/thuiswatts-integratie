"""Serve one stand-in Samsung washer on this machine's own address (for smart-home tests/ha/samsung-wegwerp.mjs).

Not production code. Runs inside a throwaway container next to a throwaway Home Assistant (DIR-2207): the washer
binds 0.0.0.0 on a localthings port and stays silent on multicast, the way Joost's machines behaved (21-12: 0 OCF
answers). Run with this repository at /repo:  python3 /repo/tests/samsung_fake_serve.py [port] [kind] [ciphers|-] [modes]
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
    kind = sys.argv[2] if len(sys.argv) > 2 else "wasmachine"
    ciphers = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] != "-" else None  # DIR-2207: other ciphers than the appliances
    # DIR-2207: modes, comma separated: tizen (drop a datagram with more than one record, as TizenRT does),
    # handdruk (silent after its first flight), lezen (the handshake, then no CoAP answer);
    # DIR-2207-2: cookie, blocks, separate, stray, reset, ping (see FakeWasher)
    modes = set(sys.argv[4].split(",")) if len(sys.argv) > 4 else set()
    quiet = "handdruk" if "handdruk" in modes else ("lezen" if "lezen" in modes else None)
    model, name = {"droger": ("DV90T", "Droger")}.get(kind, ("WW90T554AAE", "Wasmachine"))
    # DIR-2284: refuse (the appliance says no to a write), remoteuit (Smart Control off)
    w = FakeWasher(kind=kind, model=model, name=name, power=True, ciphers=ciphers, tizen="tizen" in modes, quiet=quiet,
                   remote="remoteuit" not in modes,
                   **{m: True for m in ("cookie", "blocks", "separate", "stray", "reset", "ping", "refuse") if m in modes})
    w.uuid = f"11111111-2222-3333-4444-{port:012d}"  # one device id per fake, else the reader keeps one of them
    await w.start(host="0.0.0.0", port=port)
    print(f"fake washer on 0.0.0.0:{w.port}", flush=True)
    await asyncio.Event().wait()


asyncio.run(main())
