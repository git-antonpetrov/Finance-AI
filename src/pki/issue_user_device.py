"""Выпускает клиентский сертификат пользователя по одобренному оператором CSR."""

import argparse
from contextlib import closing
from datetime import UTC, datetime
import hashlib
import hmac
import os
from pathlib import Path
import sqlite3
import sys

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

if __package__:
    from . import issue_admin_device as devices
    from .core import CertificateIssuer, RootCAEngine
else:
    import issue_admin_device as devices
    from core import CertificateIssuer, RootCAEngine


def _approved_key(csr_bytes: bytes, approved_sha256: str) -> rsa.RSAPublicKey:
    """Проверяет подпись CSR и одобренный отпечаток DER, игнорируя запрошенный профиль."""
    request = devices.load_device_request(csr_bytes)
    digest = hashlib.sha256(request.public_bytes(serialization.Encoding.DER)).hexdigest()
    if not devices.SHA256_HEX_PATTERN.fullmatch(approved_sha256) or not hmac.compare_digest(
        digest, approved_sha256.lower()
    ):
        raise devices.DeviceIssuanceError("Отпечаток CSR не совпадает с одобренным.")
    key = request.public_key()
    if (
        not isinstance(key, rsa.RSAPublicKey)
        or not 2048 <= key.key_size <= 4096
        or key.public_numbers().e != 65537
        or not isinstance(request.signature_hash_algorithm, (hashes.SHA256, hashes.SHA384, hashes.SHA512))
        or not request.is_signature_valid
    ):
        raise devices.DeviceIssuanceError("Ключ или подпись CSR не соответствует профилю устройства.")
    return key


def issue_user_device(
    csr_bytes: bytes,
    approved_sha256: str,
    ca_dir: Path,
    *,
    now: datetime | None = None,
) -> bytes:
    """Возвращает PEM для одобренного CSR, сохраняя один выпуск на пару издателя и запроса.

    При повторе проверяет срок и отзыв. Не заменяет отозванный или истёкший сертификат.
    """
    key = _approved_key(csr_bytes, approved_sha256)
    moment = now if now is not None else datetime.now(UTC)
    engine = RootCAEngine(ca_dir)
    ca = devices._load_signing_ca(engine, moment)
    identity = (ca.fingerprint(hashes.SHA256()), bytes.fromhex(approved_sha256))
    with closing(sqlite3.connect(ca_dir / "user_device_issuance.sqlite3")) as records, records:
        records.execute(
            "CREATE TABLE IF NOT EXISTS user_certificates (issuer BLOB NOT NULL, csr BLOB NOT NULL,"
            " pem BLOB NOT NULL, PRIMARY KEY (issuer, csr))"
        )
        records.execute("BEGIN IMMEDIATE")
        saved = records.execute("SELECT pem FROM user_certificates WHERE issuer=? AND csr=?", identity).fetchone()
        if saved is not None:
            revoked = {serial for serial, _ in engine.load_revoked_serials()}
            devices._check_existing_certificate(saved[0], ca, key, revoked, moment)
            return saved[0]
        certificate = CertificateIssuer(engine).issue_user_device_certificate(key, moment)
        pem = certificate.public_bytes(serialization.Encoding.PEM)
        records.execute("INSERT INTO user_certificates (issuer, csr, pem) VALUES (?, ?, ?)", (*identity, pem))
        return pem


def main() -> int:
    """Читает одобренный CSR из stdin и выводит только публичный сертификат."""
    parser = argparse.ArgumentParser(description="Выпускает сертификат пользовательского устройства.")
    parser.add_argument("--approved-sha256", required=True, help="Одобренный SHA-256 от DER CSR.")
    args = parser.parse_args()
    try:
        pem = issue_user_device(
            sys.stdin.buffer.read(devices.MAX_CSR_BYTES + 1),
            args.approved_sha256,
            Path(os.getenv("ROOT_CA_DATA_DIR", "/data/ca")),
        )
        sys.stdout.buffer.write(pem)
    except (InvalidSignature, OSError, RuntimeError, UnsupportedAlgorithm, ValueError, x509.ExtensionNotFound,
            x509.DuplicateExtension, sqlite3.Error) as error:
        print(f"Выпуск отклонён. Проверь CSR и Root CA ({type(error).__name__}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
