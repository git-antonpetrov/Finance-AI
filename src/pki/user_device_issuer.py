"""Изолированный издатель пользовательских сертификатов через Unix-сокет."""

from __future__ import annotations

import base64
from contextlib import closing
from datetime import UTC, datetime, timedelta
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import sqlite3
from typing import Any
from uuid import UUID, uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


MAX_CSR_BYTES = 16 * 1024
MAX_BODY_BYTES = 512 * 1024
MAX_VALIDITY = timedelta(days=90)
DEFAULT_UID = 10001
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SCHEMA = """
CREATE TABLE IF NOT EXISTS issuance (
    attempt_id TEXT PRIMARY KEY,
    csr_sha256 TEXT NOT NULL UNIQUE,
    public_key_sha256 TEXT NOT NULL UNIQUE,
    certificate BLOB NOT NULL,
    fingerprint TEXT NOT NULL,
    not_after TEXT NOT NULL,
    expires_at TEXT NOT NULL
)
"""


class IssuanceError(ValueError):
    """Передаёт безопасную категорию отказа издателя."""


def _decode_csr(value: str) -> bytes:
    """Декодирует DER CSR из base64url без доверия к профилю клиента."""
    if not isinstance(value, str) or not value or len(value) > MAX_CSR_BYTES * 2:
        raise IssuanceError("invalid_csr")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, UnicodeError):
        raise IssuanceError("invalid_csr") from None
    if len(raw) > MAX_CSR_BYTES:
        raise IssuanceError("invalid_csr")
    return raw


def _parse_time(value: str) -> datetime:
    """Читает RFC 3339 время и возвращает UTC."""
    if not isinstance(value, str):
        raise IssuanceError("invalid_expiry")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise IssuanceError("invalid_expiry") from None
    if parsed.tzinfo is None:
        raise IssuanceError("invalid_expiry")
    return parsed.astimezone(UTC)


def _validate_attempt(attempt_id: str) -> None:
    """Проверяет, что идентификатор попытки является UUIDv4 в каноническом виде."""
    try:
        parsed = UUID(attempt_id)
    except (ValueError, AttributeError, TypeError):
        raise IssuanceError("invalid_attempt") from None
    if parsed.version != 4 or str(parsed) != attempt_id:
        raise IssuanceError("invalid_attempt")


def _validate_csr(raw: bytes, expected_sha256: str) -> tuple[x509.CertificateSigningRequest, rsa.RSAPublicKey]:
    """Проверяет подпись CSR и фиксированные ограничения ключа."""
    if not SHA256_RE.fullmatch(expected_sha256 or ""):
        raise IssuanceError("invalid_csr")
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256):
        raise IssuanceError("csr_hash_mismatch")
    try:
        csr = x509.load_der_x509_csr(raw)
    except ValueError:
        raise IssuanceError("invalid_csr") from None
    key = csr.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or not 2048 <= key.key_size <= 4096:
        raise IssuanceError("invalid_key")
    if key.public_numbers().e != 65537 or not csr.is_signature_valid:
        raise IssuanceError("invalid_signature")
    return csr, key


class UserDeviceIssuer:
    """Хранит отдельный CA и выпускает ровно один сертификат на CSR."""

    def __init__(self, data_dir: Path | str, public_dir: Path | str | None = None) -> None:
        """Инициализирует пути постоянного состояния издателя."""
        self.data_dir = Path(data_dir)
        self.public_dir = Path(public_dir) if public_dir else self.data_dir / "public"
        self.ca_key_path = self.data_dir / "user-ca.key"
        self.ca_cert_path = self.data_dir / "user-ca.crt"
        self.database_path = self.data_dir / "user_device_issuance.sqlite3"

    def ensure_ca(self, now: datetime | None = None) -> x509.Certificate:
        """Создаёт или загружает отдельный пользовательский CA без доступа к Root CA."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.public_dir.mkdir(parents=True, exist_ok=True)
        if self.ca_key_path.exists() and self.ca_cert_path.exists():
            cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
            self._publish_ca(cert)
            return cert
        moment = now or datetime.now(UTC)
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        name = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Finance AI Platform"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "user_device_ca"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Finance AI User Device Authority"),
        ])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(moment - timedelta(minutes=5))
                .not_valid_after(moment + timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(
                    x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
                )
                .sign(key, hashes.SHA256()))
        self.ca_key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        try:
            os.chmod(self.ca_key_path, 0o600)
        except OSError:
            pass
        self._publish_ca(cert)
        return cert

    def _publish_ca(self, cert: x509.Certificate) -> None:
        """Публикует только открытый сертификат в отдельный том."""
        target = self.public_dir / "ca.crt"
        target.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        try:
            os.chmod(target, 0o644)
        except OSError:
            pass

    def issue(self, request: dict[str, Any], now: datetime | None = None) -> dict[str, str]:
        """Проверяет допуск, атомарно выпускает сертификат и возвращает квитанцию."""
        if set(request) != {"attempt_id", "csr", "csr_sha256", "expires_at"}:
            raise IssuanceError("invalid_request")
        attempt_id = request["attempt_id"]
        _validate_attempt(attempt_id)
        raw = _decode_csr(request["csr"])
        csr_sha = request["csr_sha256"]
        _csr, key = _validate_csr(raw, csr_sha)
        moment = now or datetime.now(UTC)
        expiry = _parse_time(request["expires_at"])
        ca = self.ensure_ca(moment)
        if expiry <= moment or expiry > moment + MAX_VALIDITY or expiry > ca.not_valid_after_utc:
            raise IssuanceError("invalid_expiry")
        key_hash = hashlib.sha256(key.public_bytes(serialization.Encoding.DER,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        with closing(sqlite3.connect(self.database_path)) as db:
            db.execute(SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            attempt_existing = db.execute(
                "SELECT csr_sha256, expires_at FROM issuance WHERE attempt_id=?", (attempt_id,)
            ).fetchone()
            if attempt_existing is not None:
                if attempt_existing[0] != csr_sha or attempt_existing[1] != request["expires_at"]:
                    raise IssuanceError("request_conflict")
            existing = db.execute(
                "SELECT attempt_id, certificate, fingerprint, not_after FROM issuance WHERE csr_sha256=?",
                (csr_sha,),
            ).fetchone()
            if existing:
                if existing[0] != attempt_id:
                    raise IssuanceError("csr_replay")
                return self._receipt(attempt_id, csr_sha, existing[1], existing[2], existing[3])
            if db.execute("SELECT 1 FROM issuance WHERE public_key_sha256=?", (key_hash,)).fetchone():
                raise IssuanceError("key_replay")
            subject = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Finance AI Platform"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "user_device"),
                x509.NameAttribute(NameOID.COMMON_NAME, f"user-{uuid4()}"),
            ])
            cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject).public_key(key)
                    .serial_number(x509.random_serial_number()).not_valid_before(moment - timedelta(minutes=1))
                    .not_valid_after(expiry)
                    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                    .add_extension(
                        x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True
                    )
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                    .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), critical=False)
                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
                    .sign(self._load_key(), hashes.SHA256()))
            pem = cert.public_bytes(serialization.Encoding.PEM)
            fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            not_after = cert.not_valid_after_utc.isoformat().replace("+00:00", "Z")
            db.execute("INSERT INTO issuance VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (attempt_id, csr_sha, key_hash, pem, fingerprint, not_after, request["expires_at"]))
            db.commit()
        return self._receipt(attempt_id, csr_sha, pem, fingerprint, not_after)

    def _load_key(self) -> rsa.RSAPrivateKey:
        """Загружает приватный ключ только внутри процесса издателя."""
        return serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)

    @staticmethod
    def _receipt(attempt_id: str, csr_sha: str, pem: bytes, fingerprint: str, not_after: str) -> dict[str, str]:
        """Формирует публичную квитанцию без закрытых материалов."""
        return {"attempt_id": attempt_id, "csr_sha256": csr_sha,
                "certificate": base64.urlsafe_b64encode(pem).decode().rstrip("="),
                "fingerprint": fingerprint, "not_after": not_after}

    def status(self, request: dict[str, Any]) -> dict[str, str]:
        """Возвращает ранее сохранённую квитанцию или состояние pending."""
        if set(request) != {"attempt_id", "csr_sha256"}:
            raise IssuanceError("invalid_request")
        _validate_attempt(request["attempt_id"])
        if not SHA256_RE.fullmatch(request["csr_sha256"] or ""):
            raise IssuanceError("invalid_csr")
        with closing(sqlite3.connect(self.database_path)) as db:
            db.execute(SCHEMA)
            row = db.execute(
                "SELECT certificate, fingerprint, not_after FROM issuance WHERE attempt_id=? AND csr_sha256=?",
                (request["attempt_id"], request["csr_sha256"]),
            ).fetchone()
        if row is None:
            raise IssuanceError("not_found")
        return self._receipt(request["attempt_id"], request["csr_sha256"], row[0], row[1], row[2])


class _Handler(socketserver.StreamRequestHandler):
    """Обслуживает один HTTP/1.1 запрос на закрытом Unix-сокете."""

    def handle(self) -> None:
        """Проверяет UID peer и обрабатывает только два POST маршрута."""
        peer = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED)
        uid = int.from_bytes(peer[4:8], "little")
        if uid != self.server.allowed_uid:  # type: ignore[attr-defined]
            self._reply(403, {"detail": "forbidden"})
            return
        line = self.rfile.readline(4096).decode("ascii", "replace").strip().split()
        if len(line) != 3 or line[0] != "POST" or line[2] != "HTTP/1.1":
            self._reply(400, {"detail": "invalid_request"})
            return
        headers: dict[str, str] = {}
        while True:
            raw = self.rfile.readline(8192)
            if raw in (b"\r\n", b"\n", b""):
                break
            key, _, value = raw.decode("ascii", "replace").partition(":")
            headers[key.lower()] = value.strip()
        try:
            size = int(headers.get("content-length", "-1"))
            if size < 0 or size > MAX_BODY_BYTES:
                raise IssuanceError("invalid_request")
            request = json.loads(self.rfile.read(size))
            if not isinstance(request, dict):
                raise IssuanceError("invalid_request")
            if line[1] == "/v1/issue":
                result = self.server.issuer.issue(request)  # type: ignore[attr-defined]
            elif line[1] == "/v1/status":
                result = self.server.issuer.status(request)  # type: ignore[attr-defined]
            else:
                self._reply(404, {"detail": "not_found"})
                return
            self._reply(200, result)
        except IssuanceError as error:
            status = {"not_found": 404, "csr_replay": 409, "key_replay": 409, "request_conflict": 409}.get(
                str(error), 422
            )
            self._reply(status, {"detail": str(error)})
        except (OSError, sqlite3.Error, ValueError, TypeError):
            self._reply(503, {"detail": "issuer_unavailable"})

    def _reply(self, status: int, body: dict[str, Any]) -> None:
        """Отправляет минимальный JSON ответ без диагностических секретов."""
        payload = json.dumps(body, separators=(",", ":")).encode()
        header = (
            f"HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
        )
        self.wfile.write(header.encode() + payload)


class IssuerServer(socketserver.TCPServer):
    """Ограничивает UDS издателя одним UID и networkless процессом."""

    def __init__(self, path: Path, issuer: UserDeviceIssuer, allowed_uid: int = DEFAULT_UID) -> None:
        """Создаёт сервер сокета с фиксированным владельцем."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        self.address_family = socket.AF_UNIX
        super().__init__(str(path), _Handler)
        self.issuer = issuer
        self.allowed_uid = allowed_uid
        os.chmod(path, 0o600)


def main() -> int:
    """Запускает networkless UDS издатель."""
    issuer = UserDeviceIssuer(os.getenv("USER_SIGNER_DATA", "/var/lib/user-signer"),
                              os.getenv("USER_CA_PUBLIC_DIR", "/export/user-ca"))
    issuer.ensure_ca()
    server = IssuerServer(Path(os.getenv("USER_SIGNER_SOCKET", "/run/user-signer/signer.sock")), issuer,
                          int(os.getenv("USER_SIGNER_ALLOWED_UID", str(DEFAULT_UID))))
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
