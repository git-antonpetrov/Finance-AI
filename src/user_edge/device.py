"""Проверяет устройство и доверенный секрет user-edge."""
from __future__ import annotations
import base64
import hmac
from collections.abc import Mapping
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _verify_device_certificate(der: bytes) -> None:
    """Проверяет DER-представление клиентского сертификата и его профиль."""
    if not 1 <= len(der) <= 32768:
        raise ValueError("invalid device certificate")
    try:
        cert = x509.load_der_x509_certificate(der)
        values = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        if len(values) != 1 or values[0].value != "user_device":
            raise ValueError
        usages = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if list(usages) != [ExtendedKeyUsageOID.CLIENT_AUTH]:
            raise ValueError
        cert.fingerprint(hashes.SHA256())
    except Exception as exc:
        raise ValueError("invalid device certificate") from exc


def verify_edge_request(secret: str | None, expected: str) -> bool:
    """Проверяет внутренний секрет прокси в закрытом режиме."""
    if not expected or not expected.isascii() or not secret or not secret.isascii():
        return False
    return hmac.compare_digest(secret, expected)


def extract_device_der(headers: Mapping[str, str]) -> bytes:
    """Извлекает ровно один стандартный Base64 заголовок проверенного DER."""
    values = [value for name, value in headers.items() if name.lower() == "x-client-cert-der"]
    if len(values) != 1 or not values[0] or len(values[0]) > 44000:
        raise ValueError("missing verified device certificate")
    try:
        der = base64.b64decode(values[0], validate=True)
        _verify_device_certificate(der)
        return der
    except Exception as exc:
        raise ValueError("invalid verified device certificate") from exc
