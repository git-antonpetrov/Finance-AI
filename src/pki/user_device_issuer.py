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
from http import HTTPStatus
import sqlite3
import struct
from typing import Any
from uuid import UUID

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


if __package__:
    from .core.cert_issuer import user_device_key_usage, user_device_subject
else:
    from core.cert_issuer import user_device_key_usage, user_device_subject


MAX_CSR_BYTES = 16 * 1024
MAX_BODY_BYTES = 64 * 1024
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
    if len(raw) > MAX_CSR_BYTES or base64.urlsafe_b64encode(raw).decode().rstrip("=") != value:
        raise IssuanceError("invalid_csr")
    return raw


def _parse_time(value: str) -> datetime:
    """Читает RFC 3339 время и возвращает UTC."""
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value):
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
    if not isinstance(expected_sha256, str) or not SHA256_RE.fullmatch(expected_sha256):
        raise IssuanceError("invalid_csr")
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256):
        raise IssuanceError("csr_hash_mismatch")
    try:
        csr = x509.load_der_x509_csr(raw)
        key = csr.public_key()
        if csr.extensions or not isinstance(csr.signature_hash_algorithm, hashes.SHA256):
            raise IssuanceError("invalid_csr")
    except (ValueError, UnsupportedAlgorithm, x509.DuplicateExtension):
        raise IssuanceError("invalid_csr") from None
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
        moment = now or datetime.now(UTC)
        if self.ca_key_path.exists() != self.ca_cert_path.exists():
            raise IssuanceError("issuer_unavailable")
        if self.ca_key_path.exists():
            cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
            if not self.database_path.is_file():
                raise IssuanceError("issuer_unavailable")
            with closing(self._journal()) as db:
                db.execute("SELECT attempt_id FROM issuance LIMIT 1")
            if (
                cert.public_key() != self._load_key().public_key()
                or not cert.not_valid_before_utc <= moment < cert.not_valid_after_utc
            ):
                raise IssuanceError("issuer_unavailable")
            self._publish_ca(cert)
            return cert
        if self.database_path.exists() or (self.public_dir / "ca.crt").exists():
            raise IssuanceError("issuer_unavailable")
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        name = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Finance AI Platform"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "user_device_ca"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Finance AI User Device Authority"),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(moment - timedelta(minutes=5))
            .not_valid_after(moment + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        with self.ca_key_path.open("xb") as stream:
            os.chmod(self.ca_key_path, 0o600)
            stream.write(
                key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                )
            )
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        with closing(sqlite3.connect(self.database_path)) as db:
            db.execute(SCHEMA)
        self._publish_ca(cert)
        return cert

    def _journal(self) -> sqlite3.Connection:
        """Открывает существующий журнал без создания пустой замены при потере тома."""
        if not self.database_path.is_file():
            raise IssuanceError("issuer_unavailable")
        return sqlite3.connect(self.database_path.resolve().as_uri() + "?mode=rw", uri=True)

    def bind_request(self, request_id: str, path: str, body: bytes) -> None:
        """Закрепляет метод и точные байты запроса до первого возможного выпуска."""
        _validate_attempt(request_id)
        digest = hashlib.sha256(path.encode() + b"\n" + body).hexdigest()
        with closing(self._journal()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, digest TEXT NOT NULL)")
            db.execute("INSERT OR IGNORE INTO requests VALUES (?, ?)", (request_id, digest))
            if db.execute("SELECT digest FROM requests WHERE id=?", (request_id,)).fetchone() != (digest,):
                raise IssuanceError("request_conflict")
            db.commit()

    def _publish_ca(self, cert: x509.Certificate) -> None:
        """Публикует только открытый сертификат в отдельный том."""
        target = self.public_dir / "ca.crt"
        data = cert.public_bytes(serialization.Encoding.PEM)
        if target.exists():
            if target.read_bytes() != data:
                raise IssuanceError("issuer_unavailable")
            return
        temporary = target.with_suffix(".tmp")
        temporary.write_bytes(data)
        os.chmod(temporary, 0o644)
        temporary.replace(target)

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
        if expiry <= moment or expiry > moment + timedelta(minutes=15):
            raise IssuanceError("invalid_expiry")
        ca = self.ensure_ca(moment)
        key_hash = hashlib.sha256(
            key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        ).hexdigest()
        with closing(self._journal()) as db:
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
            cert = (
                x509.CertificateBuilder()
                .subject_name(user_device_subject())
                .issuer_name(ca.subject)
                .public_key(key)
                .serial_number(x509.random_serial_number())
                .not_valid_before(moment)
                .not_valid_after(min(moment + MAX_VALIDITY, ca.not_valid_after_utc))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(user_device_key_usage(), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
                .sign(self._load_key(), hashes.SHA256())
            )
            pem = cert.public_bytes(serialization.Encoding.PEM)
            fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            not_after = cert.not_valid_after_utc.isoformat().replace("+00:00", "Z")
            db.execute(
                "INSERT INTO issuance VALUES (?, ?, ?, ?, ?, ?, ?)",
                (attempt_id, csr_sha, key_hash, pem, fingerprint, not_after, request["expires_at"]),
            )
            db.commit()
        return self._receipt(attempt_id, csr_sha, pem, fingerprint, not_after)

    def _load_key(self) -> rsa.RSAPrivateKey:
        """Загружает приватный ключ только внутри процесса издателя."""
        return serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)

    def _receipt(self, attempt_id: str, csr_sha: str, pem: bytes, fingerprint: str, not_after: str) -> dict[str, str]:
        """Формирует публичную квитанцию без закрытых материалов."""
        certificate = x509.load_pem_x509_certificate(pem)
        ca = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        try:
            certificate.verify_directly_issued_by(ca)
        except (ValueError, InvalidSignature):
            raise IssuanceError("issuer_unavailable") from None
        if certificate.fingerprint(
            hashes.SHA256()
        ).hex() != fingerprint or certificate.not_valid_after_utc != _parse_time(not_after):
            raise IssuanceError("issuer_unavailable")
        der = certificate.public_bytes(serialization.Encoding.DER)
        return {
            "attempt_id": attempt_id,
            "csr_sha256": csr_sha,
            "certificate": base64.urlsafe_b64encode(der).decode().rstrip("="),
            "fingerprint": fingerprint,
            "not_after": not_after,
        }

    def status(self, request: dict[str, Any]) -> dict[str, str]:
        """Возвращает ранее сохранённую квитанцию или состояние pending."""
        if set(request) != {"attempt_id", "csr_sha256"}:
            raise IssuanceError("invalid_request")
        _validate_attempt(request["attempt_id"])
        if not isinstance(request["csr_sha256"], str) or not SHA256_RE.fullmatch(request["csr_sha256"]):
            raise IssuanceError("invalid_csr")
        if (not self.database_path.exists() and not self.ca_cert_path.exists()
                and not (self.public_dir / "ca.crt").exists()):
            raise IssuanceError("not_found")
        with closing(self._journal()) as db:
            row = db.execute(
                "SELECT certificate, fingerprint, not_after FROM issuance WHERE attempt_id=? AND csr_sha256=?",
                (request["attempt_id"], request["csr_sha256"]),
            ).fetchone()
        if row is None:
            raise IssuanceError("not_found")
        return self._receipt(request["attempt_id"], request["csr_sha256"], row[0], row[1], row[2])


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Отклоняет повторяющиеся поля JSON."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise IssuanceError("invalid_request")
    return result


class _Handler(socketserver.StreamRequestHandler):
    """Обслуживает один HTTP/1.1 запрос на закрытом Unix-сокете."""

    def handle(self) -> None:
        """Проверяет UID peer и обрабатывает только два POST маршрута."""
        self.request.settimeout(5)
        try:
            self._dispatch()
        except OSError:
            return

    def _dispatch(self) -> None:
        """Проверяет учётные данные до чтения тела и ограничивает заголовки."""
        peer = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _, uid, _ = struct.unpack("3i", peer)
        if uid != self.server.allowed_uid:
            self._reply(403, {"detail": "forbidden"})
            return
        line = self.rfile.readline(4096).decode("ascii", "replace").strip().split()
        if not line:
            return
        if len(line) != 3 or line[0] != "POST" or line[2] != "HTTP/1.1":
            self._reply(400, {"detail": "invalid_request"})
            return
        try:
            headers: dict[str, str] = {}
            for _ in range(32):
                raw = self.rfile.readline(4096)
                if raw == b"\r\n":
                    break
                key, sep, value = raw.decode("ascii", "replace").partition(":")
                if not sep or not raw.endswith(b"\r\n") or key.lower() in headers:
                    raise IssuanceError("invalid_request")
                headers[key.lower()] = value.strip()
            else:
                raise IssuanceError("invalid_request")
            if not hmac.compare_digest(headers.get("authorization", "").encode(), self.server.authorization):
                self._reply(403, {"detail": "forbidden"})
                return
            _validate_attempt(headers.get("x-request-id", ""))
            length = headers.get("content-length", "")
            if (
                "transfer-encoding" in headers
                or not length.isdecimal()
                or not 0 < int(length) <= MAX_BODY_BYTES
                or headers.get("content-type", "").split(";")[0].lower() != "application/json"
            ):
                raise IssuanceError("invalid_request")
            body = self.rfile.read(int(length))
            if len(body) != int(length):
                raise IssuanceError("invalid_request")
            try:
                request = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_fields)
            except (ValueError, RecursionError):
                raise IssuanceError("invalid_request") from None
            if not isinstance(request, dict):
                raise IssuanceError("invalid_request")
            if line[1] not in ("/v1/issue", "/v1/status"):
                self._reply(404, {"detail": "not_found"})
                return
            self.server.issuer.bind_request(headers["x-request-id"], line[1], body)
            if line[1] == "/v1/issue":
                result = self.server.issuer.issue(request)  # type: ignore[attr-defined]
            else:
                result = self.server.issuer.status(request)  # type: ignore[attr-defined]
            self._reply(200, result)
        except IssuanceError as error:
            status = {
                "issuer_unavailable": 503,
                "not_found": 404,
                "csr_replay": 409,
                "key_replay": 409,
                "request_conflict": 409,
            }.get(str(error), 422)
            self._reply(status, {"detail": str(error)})
        except (OSError, sqlite3.Error, ValueError, TypeError):
            self._reply(503, {"detail": "issuer_unavailable"})

    def _reply(self, status: int, body: dict[str, Any]) -> None:
        """Отправляет минимальный JSON ответ без диагностических секретов."""
        payload = json.dumps(body, separators=(",", ":")).encode()
        header = (
            f"HTTP/1.1 {status} {HTTPStatus(status).phrase}\r\nContent-Type: application/json\r\n"
            "Cache-Control: no-store\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
        )
        self.wfile.write(header.encode() + payload)


def _signer_authorization() -> bytes:
    """Проверяет секрет внутреннего сокета до инициализации CA и запуска сервера."""
    token = os.environ.get("USER_SIGNER_SECRET", "")
    if not token.isascii() or not token.isprintable() or len(token) < 32 or len(set(token)) < 16:
        raise IssuanceError("invalid_signer_secret")
    return f"Bearer {token}".encode()


class IssuerServer(socketserver.TCPServer):
    """Ограничивает UDS издателя одним UID и networkless процессом."""

    def __init__(self, path: Path, issuer: UserDeviceIssuer, allowed_uid: int = DEFAULT_UID) -> None:
        """Создаёт сервер сокета с фиксированным владельцем."""
        self.authorization = _signer_authorization()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        self.address_family = socket.AF_UNIX
        super().__init__(str(path), _Handler)
        self.issuer = issuer
        self.allowed_uid = allowed_uid
        os.chmod(path, 0o600)


def main() -> int:
    """Запускает networkless UDS издатель."""
    os.umask(0o077)
    _signer_authorization()
    issuer = UserDeviceIssuer(
        os.getenv("USER_SIGNER_DATA", "/var/lib/user-signer"), os.getenv("USER_CA_PUBLIC_DIR", "/export/user-ca")
    )
    issuer.ensure_ca()
    server = IssuerServer(
        Path(os.getenv("USER_SIGNER_SOCKET", "/run/user-signer/signer.sock")),
        issuer,
        int(os.getenv("USER_SIGNER_ALLOWED_UID", str(DEFAULT_UID))),
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
