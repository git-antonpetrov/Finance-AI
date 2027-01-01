"""Проверяет сертификат устройства независимо от пограничного сервиса."""

from datetime import UTC, datetime, timedelta
import hashlib
import re
from collections.abc import Sequence
from uuid import UUID

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class IdentityError(ValueError):
    """Обозначает отказ в проверке учётных данных."""


def trusted_device_issuers(
    platform_ca: x509.Certificate, device_ca: x509.Certificate | None = None,
) -> tuple[x509.Certificate, ...]:
    """Собирает явный список издателей: корневой CA платформы и выделенный user-ca при наличии."""
    if device_ca is None or device_ca.fingerprint(hashes.SHA256()) == platform_ca.fingerprint(hashes.SHA256()):
        return (platform_ca,)
    return (platform_ca, device_ca)


def verify_device_certificate(
    der: bytes, root: x509.Certificate | Sequence[x509.Certificate], *, now: datetime | None = None,
) -> bytes:
    """Сверяет подпись, профиль и срок действия листа и возвращает его SHA-256."""
    current = now or datetime.now(UTC)
    if not 0 < len(der) <= 32768:
        raise IdentityError("invalid device")
    try:
        leaf = x509.load_der_x509_certificate(der)
        issuers = root if isinstance(root, Sequence) else (root,)
        issuer = next((candidate for candidate in issuers if _directly_issued(leaf, candidate)), None)
        if issuer is None:
            raise IdentityError("untrusted issuer")
        cn, = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        name = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Finance AI Platform"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "user_device"),
            cn,
        ])
        key = leaf.public_key()
        expected_usage = x509.KeyUsage(True, False, False, False, False, False, False, False, False)
        extensions = leaf.extensions
        if (
            not issuer.not_valid_before_utc <= current < issuer.not_valid_after_utc
            or not leaf.not_valid_before_utc <= current < leaf.not_valid_after_utc <= issuer.not_valid_after_utc
            or leaf.not_valid_after_utc - leaf.not_valid_before_utc > timedelta(days=90)
            or leaf.subject != name
            or not re.fullmatch(r"user-[0-9a-f-]{36}", cn.value)
            or UUID(cn.value[5:]).version != 4
            or str(UUID(cn.value[5:])) != cn.value[5:]
            or not isinstance(key, rsa.RSAPublicKey)
            or not 2048 <= key.key_size <= 4096
            or key.public_numbers().e != 65537
            or not isinstance(leaf.signature_hash_algorithm, hashes.SHA256)
            or extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or extensions.get_extension_for_class(x509.KeyUsage).value != expected_usage
            or list(extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
            != [ExtendedKeyUsageOID.CLIENT_AUTH]
            or any(ext.critical and not isinstance(ext.value, (x509.BasicConstraints, x509.KeyUsage))
                   for ext in extensions)
        ):
            raise IdentityError("invalid profile")
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound,
            x509.DuplicateExtension) as exc:
        raise IdentityError("invalid device") from exc
    return leaf.fingerprint(hashes.SHA256())


def _directly_issued(leaf: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Проверяет прямую подпись листа указанным издателем."""
    try:
        leaf.verify_directly_issued_by(issuer)
    except (ValueError, InvalidSignature, UnsupportedAlgorithm):
        return False
    return True


def login_identifier(value: str) -> bytes:
    """Нормализует логин перед вычислением поискового хеша."""
    normalized = value.strip().casefold()
    if not 1 <= len(normalized) <= 320 or not normalized.isprintable():
        raise IdentityError("invalid login")
    return hashlib.sha256(normalized.encode()).digest()
