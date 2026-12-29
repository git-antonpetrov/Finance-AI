"""???????? mTLS-?????? ?? user-edge."""
from __future__ import annotations
import base64
import hmac
from collections.abc import Mapping

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
except ImportError:  # pragma: no cover - the edge image must include cryptography
    x509 = None


def _verify_device_certificate(der: bytes) -> None:
    """Проверяет DER-сертификат user_device до передачи во внутренний сервер."""
    if not der or len(der) > 32 * 1024 or x509 is None:
        raise ValueError("invalid verified device certificate")
    try:
        certificate = x509.load_der_x509_certificate(der, default_backend())
        certificate.fingerprint(hashes.SHA256())
        attrs = {attribute.oid: attribute.value for attribute in certificate.subject}
        if attrs.get(x509.NameOID.ORGANIZATIONAL_UNIT_NAME) != "user_device":
            raise ValueError("invalid device certificate profile")
        x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH
        usages = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH not in usages:
            raise ValueError("client authentication usage is required")
    except Exception as exc:
        raise ValueError("invalid verified device certificate") from exc

def verify_edge_request(secret: str | None, expected: str) -> bool:
    """?????????? Caddy-secret ? ?????????? ????? ? fail-closed ??? ?????? ????????."""
    return bool(expected) and bool(secret) and hmac.compare_digest(secret, expected)

def extract_device_der(headers: Mapping[str, str]) -> bytes:
    """?????????? ?????? Caddy-?????????? verified DER header."""
    value = headers.get("x-client-cert-der") or headers.get("X-Client-Cert-DER")
    if not value:
        raise ValueError("missing verified device certificate")
    try:
        der = base64.b64decode(value, validate=True)
        _verify_device_certificate(der)
    except Exception as exc:
        raise ValueError("invalid verified device certificate") from exc
    return der
