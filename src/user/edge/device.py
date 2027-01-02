"""Проверяет устройство и доверенный секрет user-edge."""

from __future__ import annotations

import base64
import hmac
from collections.abc import Mapping, Sequence
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Проверяет прямую подпись листа одним доверенным издателем."""
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except Exception:
        return False


def _verify_device_certificate(der: bytes, trusted_issuers: Sequence[x509.Certificate] = ()) -> None:
    """Проверяет DER-представление клиентского сертификата, профиль и издателя."""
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
        if trusted_issuers and not any(_issued_by(cert, issuer) for issuer in trusted_issuers):
            raise ValueError
    except Exception as exc:
        raise ValueError("invalid device certificate") from exc


def load_trusted_issuers(paths: Sequence[str]) -> tuple[x509.Certificate, ...]:
    """Читает открытые сертификаты платформенного и пользовательского CA.

    Аргументы:
        paths: Пути к PEM-файлам доверенных издателей.

    Возвращает:
        Кортеж сертификатов в порядке переданных путей.

    Вызывает:
        ValueError: Файл отсутствует, пуст или содержит не один сертификат.
    """
    issuers: list[x509.Certificate] = []
    for path in paths:
        try:
            data = Path(path).read_bytes()
            certificates = x509.load_pem_x509_certificates(data)
        except (OSError, ValueError) as exc:
            raise ValueError("invalid trusted issuer") from exc
        if len(certificates) != 1:
            raise ValueError("invalid trusted issuer")
        issuers.append(certificates[0])
    return tuple(issuers)


def verify_edge_request(secret: str | None, expected: str) -> bool:
    """Проверяет внутренний секрет прокси в закрытом режиме."""
    if not expected or not expected.isascii() or not secret or not secret.isascii():
        return False
    return hmac.compare_digest(secret, expected)


def extract_device_der(
    headers: Mapping[str, str], trusted_issuers: Sequence[x509.Certificate] = (),
) -> bytes:
    """Извлекает ровно один стандартный Base64 заголовок проверенного DER."""
    values = [value for name, value in headers.items() if name.lower() == "x-client-cert-der"]
    if len(values) != 1 or not values[0] or len(values[0]) > 44000:
        raise ValueError("missing verified device certificate")
    try:
        der = base64.b64decode(values[0], validate=True)
        _verify_device_certificate(der, trusted_issuers)
        return der
    except Exception as exc:
        raise ValueError("invalid verified device certificate") from exc
