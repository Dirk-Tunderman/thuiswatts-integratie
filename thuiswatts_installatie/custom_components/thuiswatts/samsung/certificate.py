"""Our own client identity for talking to a Samsung appliance over DTLS.

Our own code (P8). The appliance speaks OCF, whose security profile is ECDSA on
the NIST P-256 curve with SHA-256 — so that is the curve and hash here; a larger
curve would not be accepted by the device. We make one self-signed certificate
with a stable UUID in its Subject (the identity localthings describes), keep it
in Home Assistant's own storage, and reuse it every session so the appliance
keeps seeing the same client. We never check the appliance's own certificate:
on the units these projects tested the signer is not verified, so there is no
chain to trust. This reads an identity; it never changes anything on the device.
"""

from __future__ import annotations

import datetime
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from OpenSSL import SSL, crypto

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

STORAGE_KEY = "thuiswatts_samsung_identity"
STORAGE_VERSION = 1


def generate_identity(device_uuid: str | None = None) -> tuple[str, bytes, bytes]:
    """A fresh (uuid, cert_pem, key_pem). The uuid is the Subject CN, as OCF expects."""
    device_uuid = device_uuid or str(uuid.uuid4())
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_uuid)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    return (
        device_uuid,
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )


def build_context(cert_pem: bytes, key_pem: bytes) -> SSL.Context:
    """A DTLS 1.2 client context with our certificate, verifying nothing.

    OCF appliances request a client certificate in the handshake; we present
    ours. We do not verify theirs (no accepted signer exists for these units),
    so VERIFY_NONE — this is the device's own choice, not a check we bypass.
    """
    context = SSL.Context(SSL.DTLS_METHOD)  # DTLS 1.2 is what this negotiates
    context.set_verify(SSL.VERIFY_NONE, lambda *_: True)
    context.use_certificate(crypto.load_certificate(crypto.FILETYPE_PEM, cert_pem))
    context.use_privatekey(crypto.load_privatekey(crypto.FILETYPE_PEM, key_pem))
    context.check_privatekey()
    return context


class Identity:
    """The persistent client identity, loaded once and kept for the run."""

    def __init__(self, hass: HomeAssistant) -> None:
        self._store: Store = Store(hass, STORAGE_VERSION, STORAGE_KEY)
        self.uuid: str | None = None
        self._cert_pem: bytes | None = None
        self._key_pem: bytes | None = None
        self._context: SSL.Context | None = None

    async def async_load(self) -> None:
        """Load the stored identity, or make and store one the first time."""
        data = await self._store.async_load()
        if not data or not all(k in data for k in ("uuid", "cert", "key")):
            self.uuid, cert_pem, key_pem = generate_identity()
            await self._store.async_save(
                {"uuid": self.uuid, "cert": cert_pem.decode(), "key": key_pem.decode()}
            )
            self._cert_pem, self._key_pem = cert_pem, key_pem
        else:
            self.uuid = data["uuid"]
            self._cert_pem = data["cert"].encode()
            self._key_pem = data["key"].encode()

    def context(self) -> SSL.Context:
        """A fresh DTLS context from the loaded identity (one SSL.Connection reuses it)."""
        if self._cert_pem is None or self._key_pem is None:
            raise RuntimeError("Samsung identity not loaded")
        return build_context(self._cert_pem, self._key_pem)
