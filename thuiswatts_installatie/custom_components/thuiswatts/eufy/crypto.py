"""The crypto of Eufy's v6 ("eufy_mega") cloud, rebuilt in our own code (DIR-2207, P8).

Read from the mega-yfue eufy-sdk (Apache-2.0, src/core/crypto.ts and decodeImageV1.ts) as an example only; nothing of
it is installed or run. The constants are the Eufy app's own (the SDK's authors took them from the app); using them
means our integration presents itself to Eufy as its app (Dirk's choice 20-12, decision b1ac771c).

A. Key exchange per host family: a fresh P-256 pair, its public key (hex text) AES-128-CBC under the app's local key,
   signed with HMAC-SHA256; the server answers its public key the same way; ECDH gives the share key (32 hex chars).
B. Every request body: base64(IV || AES-128-CBC-PKCS7(JSON)) under the first 16 bytes of the share key.
C. x-signature: HMAC-SHA256 with the share key's 32 hex chars as text, over "ts+once[+body]".
The login password: a one-shot ECDH against the app's static server key, AES-256-CBC with the secret as key.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from typing import Any

from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MEGA_LOCAL_KEY_HEX = "2500a7d5617812f9d52515b2c8f20a3d"  # *.eufy.com
EUFYLIFE_LOCAL_KEY_HEX = "118c12c81e211149304bd70a0c071d01"  # security-app*.eufylife.com
SERVER_STATIC_PUBLIC_KEY_HEX = (
    "04c5c00c4f8d1197cc7c3167c52bf7acb054d722f0ef08dcd7e0883236e0d72a3868d9750cb47fa4619248f3d83f0f662671dadc6e2d31c2f41db0161651c7c076"
)


def gen_id() -> str:
    return os.urandom(16).hex()


def now_sec() -> str:
    return str(int(time.time()))


def _pad(data: bytes) -> bytes:
    p = padding.PKCS7(128).padder()
    return p.update(data) + p.finalize()


def _unpad(data: bytes) -> bytes:
    u = padding.PKCS7(128).unpadder()
    return u.update(data) + u.finalize()


def aes_cbc_enc(key: bytes, iv: bytes, plain: bytes) -> bytes:
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(_pad(plain)) + e.finalize()


def aes_cbc_dec(key: bytes, iv: bytes, ct: bytes) -> bytes:
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return _unpad(d.update(ct) + d.finalize())


def wrap(key: bytes, plain: bytes) -> str:
    """base64(IV || AES-128-CBC(plain)) with a fresh IV."""
    iv = os.urandom(16)
    return base64.b64encode(iv + aes_cbc_enc(key, iv, plain)).decode("ascii")


def unwrap(key: bytes, text: str) -> bytes:
    raw = base64.b64decode(text)
    if len(raw) < 32:
        raise ValueError("too short")
    return aes_cbc_dec(key, raw[:16], raw[16:])


def pub_hex(priv: ec.EllipticCurvePrivateKey) -> str:
    return priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()


def ecdh_secret(priv: ec.EllipticCurvePrivateKey, peer_hex: str) -> bytes:
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(peer_hex))
    return priv.exchange(ec.ECDH(), peer)


def sign(share_key_hex: str, ts: str, once: str, enc_body: str | None = None) -> str:
    msg = "+".join([ts, once] + ([enc_body] if enc_body else []))
    return hmac.new(share_key_hex[:32].encode("ascii"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


class KeyExchange:
    """Step A for one host family: the request parts now, the share key when the answer comes."""

    def __init__(self, local_key_hex: str) -> None:
        self.local_key_hex = local_key_hex
        self.priv = ec.generate_private_key(ec.SECP256R1())
        self.key_ident = gen_id()
        enc = wrap(bytes.fromhex(local_key_hex), pub_hex(self.priv).encode("utf-8"))
        ts, once = now_sec(), gen_id()
        self.body = {"client_public_key": enc}
        self.headers = {
            "x-encryption-info": "algo_ecdh", "x-replay-info": "replay", "x-key-ident": self.key_ident,
            "x-request-ts": ts, "x-request-once": once,
            "x-signature": hmac.new(local_key_hex.encode("ascii"), f"{ts}+{once}+{enc}".encode(), hashlib.sha256).hexdigest(),
        }

    def finish(self, server_public_key_b64: str) -> str:
        server_hex = unwrap(bytes.fromhex(self.local_key_hex), server_public_key_b64).decode("utf-8")
        return ecdh_secret(self.priv, server_hex).hex().rjust(64, "0")[:32]


def enc_body(share_key_hex: str, body: Any) -> str:
    return wrap(bytes.fromhex(share_key_hex)[:16], json.dumps(body if body is not None else {}, separators=(",", ":")).encode("utf-8"))


def dec_body(share_key_hex: str, text: str) -> Any:
    return json.loads(unwrap(bytes.fromhex(share_key_hex)[:16], text).decode("utf-8"))


def signed_headers(share_key_hex: str, key_ident: str, enc: str | None) -> dict[str, str]:
    ts, once = now_sec(), gen_id()
    return {
        "x-encryption-info": "algo_ecdh", "x-key-ident": key_ident, "x-request-ts": ts, "x-request-once": once,
        "x-signature": sign(share_key_hex, ts, once, enc), "x-replay-info": "replay",
    }


def enc_password(password: str, server_key_hex: str = SERVER_STATIC_PUBLIC_KEY_HEX) -> tuple[str, str]:
    """(client public key hex, base64 password) with a one-shot pair; never kept."""
    priv = ec.generate_private_key(ec.SECP256R1())
    secret = ecdh_secret(priv, server_key_hex)
    return pub_hex(priv), base64.b64encode(aes_cbc_enc(secret, secret[:16], password.encode("utf-8"))).decode("ascii")


def gtoken(user_id: str) -> str:
    return hashlib.md5(user_id.encode("utf-8")).hexdigest()  # noqa: S324 - Eufy's own header, not a security choice of ours


# ---- the picture of an event: plain JPEG, or the "eufysecurity:" v1 wrapper (decodeImageV1.ts) ----
def _id_suffix(p2p_did: str) -> int:
    m = re.match(r"^[A-Z]+-(\d+)-[A-Z]+$", p2p_did or "")
    if not m or len(m.group(1)) < 6:
        return 0
    d = m.group(1)
    n1, n2, n3, n4 = int(d[0]), int(d[1]), int(d[3]), int(d[5])
    result = n1 + n2 + n3
    if n3 < 5:
        result += n3
    return result + n4


def _leading_int(text: str) -> int:
    m = re.match(r"\s*([+-]?\d+)", text)
    return int(m.group(1)) if m else 0


def image_key(serial: str, p2p_did: str, code: str) -> bytes:
    """The AES-128 key of a v1 picture: the first 16 ASCII characters of the uppercase hex string (JS semantics kept)."""
    nr = (int(serial[-1], 16) + 10) % 10
    base_code = f"{serial[nr:]}{_id_suffix(p2p_did)}"
    seed = hashlib.md5(f"{1000 - _id_suffix(p2p_did)}{_leading_int(code[2:])}".encode()).hexdigest().upper()  # noqa: S324
    b = list(hashlib.sha256(f"01{base_code}{seed}".encode()).digest())
    start = b[10]
    for i in range(32):
        byte = b[i]
        fixed = b[i + 1] if i < 31 else start
        if i == 31 or (i & 1) != 0:
            b[10] = fixed
            if byte > 126 or b[10] > 126:
                b[i] = b[10] - byte if (byte < b[10] or byte - b[10] == 0) else byte - b[10]
        elif byte < 125 or fixed < 125:
            b[i] = fixed + byte
    return bytes(x % 256 for x in b[16:]).hex().upper().encode("ascii")[:16]


def is_v1_image(data: bytes) -> bool:
    return len(data) >= 41 and data[:12] == b"eufysecurity" and data[:3] != b"v2_"


def decode_v1(data: bytes, p2p_did: str) -> bytes | None:
    try:
        serial = data[13:29].decode("latin1")
        code = data[30:40].decode("latin1")
        rest = data[41:]
        key = image_key(serial, p2p_did, code)
        head = rest[:256]
        if len(head) < 256:
            return None
        d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()  # noqa: S305 - Eufy's own wrapper
        return d.update(head) + d.finalize() + rest[256:]
    except (ValueError, IndexError):
        return None


def picture(data: bytes, p2p_did: str | None) -> bytes | None:
    """A real JPEG out of what the media host gave, or None."""
    return picture_met_reden(data, p2p_did)[0]


def picture_met_reden(data: bytes, p2p_did: str | None) -> tuple[bytes | None, str]:
    """(JPEG, how it came: jpeg, v1, v2) or (None, why not), for the house's logbook (DIR-2223). Never a key."""
    if data[:3] == b"v2_":
        from .v2foto import open_v2  # noqa: PLC0415

        jpg, reden = open_v2(data)
        return (jpg, "v2") if jpg else (None, f"v2-{reden}")
    vorm = "jpeg"
    if is_v1_image(data):
        vorm = "v1"
        data = decode_v1(data, p2p_did or "") or b""
        if not data:
            return None, "v1-onleesbaar"
    if len(data) >= 5 and data[:3] == b"\xff\xd8\xff" and data[-2:] == b"\xff\xd9":
        return data, vorm
    return None, f"{vorm}-onbekend-formaat"
