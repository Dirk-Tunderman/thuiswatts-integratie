"""The sealed envelope for an Eufy login (DIR-2207): typed in our app, opened only in the house.

The house keeps its own P-384 key pair in Home Assistant's storage and reports only the public half
(`eufy.sleutel` in the report). The app seals the e-mail, password and country (or a captcha answer or a
code) with a fresh key of its own: ECDH with the house's public key, HKDF-SHA256 to an AES-256-GCM key, a
random 12-byte nonce. Our server only carries the sealed bytes in the house's queue; it can never read the
password, and nothing here writes it anywhere. The same steps run in the browser (WebCrypto), see
app/src/home/eufy.js in the smart-home repository.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"thuiswatts-eufy-v1"
MAX_LEEFTIJD = 15 * 60  # seconds: an envelope older than this is refused (a replayed queue file opens nothing)
MAX_GROOTTE = 4000  # bytes of sealed text; a login is a few hundred


class EnvelopFout(Exception):
    """The envelope cannot be opened: wrong key, changed bytes, too old, or not ours."""


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: Any, limit: int = MAX_GROOTTE * 2) -> bytes:
    if not isinstance(text, str) or len(text) > limit:
        raise EnvelopFout("not base64")
    try:
        return base64.b64decode(text, validate=True)
    except ValueError as err:
        raise EnvelopFout("not base64") from err


def nieuwe_sleutel() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP384R1())


def sleutel_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("ascii")


def sleutel_uit_pem(pem: str) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP384R1):
        raise EnvelopFout("not a P-384 key")
    return key


def publiek(key: ec.EllipticCurvePrivateKey) -> str:
    """The public half as the app imports it: base64 of the uncompressed point (97 bytes, WebCrypto 'raw')."""
    return b64(key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))


def _aes_sleutel(gedeeld: bytes, info: bytes = INFO) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(gedeeld)


def open_envelop(key: ec.EllipticCurvePrivateKey, envelop: Any, nu: float | None = None, info: bytes = INFO) -> dict[str, Any]:
    """Open {epk, iv, ct}; returns the JSON object inside. Raises EnvelopFout on anything wrong."""
    if not isinstance(envelop, dict):
        raise EnvelopFout("no envelope")
    epk = unb64(envelop.get("epk"), 200)
    iv = unb64(envelop.get("iv"), 40)
    ct = unb64(envelop.get("ct"))
    if len(epk) != 97 or len(iv) != 12 or not 16 < len(ct) <= MAX_GROOTTE:
        raise EnvelopFout("wrong sizes")
    try:
        theirs = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), epk)
        gedeeld = key.exchange(ec.ECDH(), theirs)
        plain = AESGCM(_aes_sleutel(gedeeld, info)).decrypt(iv, ct, info)
        data = json.loads(plain.decode("utf-8"))
    except EnvelopFout:
        raise
    except Exception as err:  # noqa: BLE001 - every failure is the same answer: not ours
        raise EnvelopFout(type(err).__name__) from err
    if not isinstance(data, dict):
        raise EnvelopFout("not an object")
    t = data.get("t")
    now = time.time() if nu is None else nu
    if not isinstance(t, (int, float)) or abs(now - t / 1000) > MAX_LEEFTIJD:
        raise EnvelopFout("too old")
    return data


def sluit_envelop(publiek_b64: str, data: dict[str, Any], info: bytes = INFO) -> dict[str, str]:
    """What the app does, in Python: only for the tests and the fake route."""
    import os  # noqa: PLC0415

    house = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), base64.b64decode(publiek_b64))
    eigen = ec.generate_private_key(ec.SECP384R1())
    gedeeld = eigen.exchange(ec.ECDH(), house)
    iv = os.urandom(12)
    ct = AESGCM(_aes_sleutel(gedeeld, info)).encrypt(iv, json.dumps(data).encode("utf-8"), info)
    epk = eigen.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return {"epk": b64(epk), "iv": b64(iv), "ct": b64(ct)}
