"""Our own client identity for talking to a Samsung appliance over DTLS.

Our own code (P8), the identity localthings and SmartThings-Local (both MIT) describe;
no foreign code runs. HA-free except the stored-identity helper at the bottom, so the
certificate and context can be built and tested on their own.

What the appliance actually checks (VERIFIED from setup_cert.py and _dtls_cert.py of
SmartThings-Local, read 20-12-2026):

  - The DTLS cipher is TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B) on P-256 only,
    so we offer exactly that and keep our key on P-256.
  - The appliance's CertificateRequest accepts an ECDSA+SHA256 **or** an RSA+SHA256
    client certificate; ours is ECDSA P-256 + SHA256, which is accepted.
  - The one field the appliance's factory ACL matches on is a Samsung cloud UUID in the
    Subject, found by TizenRT's iotivity with memmem(subject, "uuid:"). That UUID is a
    pinned cloud identity that does not rotate (setup_cert.py), the same for every unit;
    we put it in OU=uuid:<uuid> and CN=urn:uuid:<uuid> and in the SANs. A random UUID,
    which this module used before, matches no ACL — the fix of DIR-2206.
  - The signer is not checked, so the certificate is self-signed and we verify nothing
    of the appliance's own (there is no chain to trust): the device's own choice.

We make the certificate once, keep it in Home Assistant's storage, and reuse it so the
appliance keeps seeing the same client. This reads an identity; it changes nothing on
the device. We never read a backup, a key or a PSK.
"""

from __future__ import annotations

import datetime
import logging
import re
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from OpenSSL import SSL, crypto

_LOGGER = logging.getLogger(__name__)

STORAGE_KEY = "thuiswatts_samsung_identity"
STORAGE_VERSION = 1

# The Samsung cloud UUID the appliances' factory ACL authorizes, pinned by the installed
# base so it does not rotate (SmartThings-Local setup_cert.py CLIENT_UUID). This is the
# default; fetch_cloud_uuid() can read the live value, but the constant needs no network.
SAMSUNG_CLIENT_UUID = "ab0b0ac4-aae9-4958-a04d-8ec36fe1b2f9"

SAMSUNG_CLOUD_HOST = "connect-v2.samsungiotcloud.com"

# The one cipher the appliances offer. Set explicitly so a future OpenSSL default that
# drops it cannot silently break the handshake.
CIPHER = b"ECDHE-ECDSA-AES128-GCM-SHA256"


def _subject(device_uuid: str) -> x509.Name:
    """The Subject the appliance authenticates by: the uuid: token must appear in an RDN
    (TizenRT finds it with memmem), so it goes in both OU and CN."""
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "KR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Samsung Electronics"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"uuid:{device_uuid}"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"urn:uuid:{device_uuid}"),
        ]
    )


def generate_identity(device_uuid: str | None = None) -> tuple[str, bytes, bytes]:
    """A fresh (uuid, cert_pem, key_pem), self-signed, keyed to the Samsung cloud UUID.

    device_uuid defaults to the pinned SAMSUNG_CLIENT_UUID — the identity the appliance's
    ACL grants on. The key is ECDSA P-256 (accepted by the CertificateRequest) and the
    uuid: token sits in the Subject and the SANs.
    """
    device_uuid = device_uuid or SAMSUNG_CLIENT_UUID
    key = ec.generate_private_key(ec.SECP256R1())
    subject = _subject(device_uuid)
    now = datetime.datetime.now(datetime.timezone.utc)
    san = x509.SubjectAlternativeName(
        [
            x509.UniformResourceIdentifier(f"urn:uuid:{device_uuid}"),
            x509.UniformResourceIdentifier(f"uri:uuid:{device_uuid}"),
            x509.UniformResourceIdentifier(f"uuid:{device_uuid}"),
            x509.DNSName(device_uuid),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(san, critical=False)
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


def fetch_cloud_uuid(timeout: float = 15.0) -> str | None:
    """Read the current cloud UUID from Samsung's public gateway certificate subject.

    One TLS connection, no account and no login — only the UUID in the server cert's
    subject is read, exactly as localthings does. Verification is off because we read a
    field, not trust a chain. Returns None on any failure; the caller keeps the constant.
    Blocking: call it off the event loop. Not used by default (the constant needs no net).
    """
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with (
            socket.create_connection((SAMSUNG_CLOUD_HOST, 443), timeout=timeout) as raw,
            ctx.wrap_socket(raw, server_hostname=SAMSUNG_CLOUD_HOST) as tls,
        ):
            der = tls.getpeercert(binary_form=True)
        if not der:
            return None
        cert = x509.load_der_x509_certificate(der)
        for attr in cert.subject:
            if attr.oid == NameOID.ORGANIZATIONAL_UNIT_NAME and isinstance(attr.value, str):
                m = re.search(r"uuid:([0-9a-f-]+)", attr.value, re.IGNORECASE)
                if m:
                    return m.group(1).lower()
    except Exception as err:  # noqa: BLE001 - the constant is the fallback
        _LOGGER.debug("Samsung cloud UUID fetch failed (%s)", type(err).__name__)
    return None


DTLS1_2 = 0xFEFD  # DTLS1_2_VERSION; pyOpenSSL has no name for it
CURVES = b"prime256v1"
SIGALGS = b"RSA+SHA256:ECDSA+SHA256:RSA+SHA1:ECDSA+SHA1"


def classic_profile(context: SSL.Context) -> None:
    """The DTLS 1.2 profile the appliances accept, as SmartThings-Local sets it (auth.py, read 21-12-2026).

    DIR-2207: Home Assistant's OpenSSL (4.x) also offers DTLS 1.3, and then the ClientHello
    carries a 1.3 key share: 1637 bytes in seven records on OpenSSL 4.1.1, where a Samsung
    fridge failed (their #137). Capped at 1.2, with P-256 only, their order of signature
    algorithms and no session ticket, it is one record of about 200 bytes. Each setting is
    best effort: a pyOpenSSL that lacks one still offers what the appliance takes.
    """
    try:
        context.set_max_proto_version(DTLS1_2)
    except (AttributeError, SSL.Error):
        context.set_options(getattr(SSL, "OP_NO_TLSv1_3", 0))  # the same bit as SSL_OP_NO_DTLSv1_3
    context.set_options(SSL.OP_NO_TICKET)
    try:
        from OpenSSL._util import lib  # noqa: PLC0415 - the raw setters pyOpenSSL does not wrap

        for name, value in (("SSL_CTX_set1_curves_list", CURVES), ("SSL_CTX_set1_sigalgs_list", SIGALGS)):
            setter = getattr(lib, name, None)
            if setter is None or setter(context._context, value) != 1:  # noqa: SLF001
                _LOGGER.debug("Samsung: %s not set", name)
    except Exception as err:  # noqa: BLE001 - the profile helps; without it the handshake may still work
        _LOGGER.debug("Samsung: profile setters unavailable (%s)", type(err).__name__)


def build_context(cert_pem: bytes, key_pem: bytes, *, pin_cipher: bool = True) -> SSL.Context:
    """A DTLS 1.2 client context with our certificate, offering only the appliance's cipher.

    pin_cipher=False offers OpenSSL's default list instead, with the same certificate: the
    one retry after a device refused the handshake (DIR-2207), to tell a cipher refusal
    from a certificate refusal.

    OCF appliances request a client certificate in the handshake; we present ours. We do
    not verify theirs (no accepted signer exists for these units), so VERIFY_NONE — the
    device's own choice, not a check we bypass.
    """
    context = SSL.Context(SSL.DTLS_METHOD)
    classic_profile(context)
    context.set_verify(SSL.VERIFY_NONE, lambda *_: True)
    if pin_cipher:
        with _suppress_openssl():
            context.set_cipher_list(CIPHER)
    context.use_certificate(crypto.load_certificate(crypto.FILETYPE_PEM, cert_pem))
    context.use_privatekey(crypto.load_privatekey(crypto.FILETYPE_PEM, key_pem))
    context.check_privatekey()
    return context


class _suppress_openssl:
    """Setting a cipher list can raise on an OpenSSL build that spells it differently;
    the default list still contains the cipher, so a failure here is not fatal."""

    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type, *_: object) -> bool:
        if exc_type is not None and issubclass(exc_type, SSL.Error):
            _LOGGER.debug("Samsung: could not pin cipher list, using the default")
            return True
        return False


def has_acl_uuid(cert_pem: str | bytes | None) -> bool:
    """True when a stored certificate carries the ACL token 'uuid:' in its subject.

    Read from the parsed subject (DIR-2207): the PEM text is base64, so 'uuid:' never shows
    in it, and a check on the text made a new key at every start of HA.
    """
    if not cert_pem:
        return False
    try:
        cert = crypto.load_certificate(crypto.FILETYPE_PEM, cert_pem.encode() if isinstance(cert_pem, str) else cert_pem)
    except (crypto.Error, ValueError):
        return False
    return any(b"uuid:" in value for _, value in cert.get_subject().get_components())


class Identity:
    """The persistent client identity, loaded once and kept for the run.

    An identity stored before DIR-2206 carried a random UUID in a bare CN; it is replaced
    the first time it loads (its subject has no 'uuid:' token), so an upgraded house gets
    the ACL identity without the resident doing anything.
    """

    def __init__(self, hass) -> None:  # hass: HomeAssistant, kept untyped so this stays HA-free to import
        from homeassistant.helpers.storage import Store  # noqa: PLC0415 - only inside HA

        self._store = Store(hass, STORAGE_VERSION, STORAGE_KEY)
        self.uuid: str | None = None
        self._cert_pem: bytes | None = None
        self._key_pem: bytes | None = None

    async def async_load(self) -> None:
        """Load the stored identity, making and storing one keyed to the cloud UUID the
        first time, or when the stored one predates the ACL-UUID fix."""
        data = await self._store.async_load()
        if data and all(k in data for k in ("uuid", "cert", "key")) and has_acl_uuid(data.get("cert")):
            self.uuid = data["uuid"]
            self._cert_pem = data["cert"].encode()
            self._key_pem = data["key"].encode()
            return
        self.uuid, cert_pem, key_pem = generate_identity()
        await self._store.async_save(
            {"uuid": self.uuid, "cert": cert_pem.decode(), "key": key_pem.decode()}
        )
        self._cert_pem, self._key_pem = cert_pem, key_pem

    def context(self, *, pin_cipher: bool = True) -> SSL.Context:
        """A fresh DTLS context from the loaded identity (one SSL.Connection reuses it)."""
        if self._cert_pem is None or self._key_pem is None:
            raise RuntimeError("Samsung identity not loaded")
        return build_context(self._cert_pem, self._key_pem, pin_cipher=pin_cipher)
