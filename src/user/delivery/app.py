"""Изолированная HTTP/1.1 служба доставки через Unix-сокет."""

from __future__ import annotations

import base64
from contextlib import closing
from datetime import UTC, datetime
import hashlib
import hmac
from http import HTTPStatus
import json
import logging
import os
from pathlib import Path
import re
import socket
import socketserver
import sqlite3
import struct
from typing import Any
from uuid import UUID

from cryptography.fernet import Fernet, InvalidToken

from src.user.delivery.providers import (
    AmbiguousTransport,
    CloudflareEmailAdapter,
    DeliveryError,
    SmsRuAdapter,
    Transport,
    normalize_email,
    normalize_phone,
)


MAX_BODY_BYTES = 64 * 1024
DEFAULT_UID = 10001
LOGGER = logging.getLogger("user_delivery")
TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z")
CODE_RE = re.compile(r"^[A-Za-z0-9]{4,12}$")
SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deliveries (
    delivery_id TEXT PRIMARY KEY,
    payload_digest TEXT NOT NULL,
    state TEXT NOT NULL,
    channel TEXT NOT NULL,
    purpose TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    payload BLOB,
    provider_id TEXT
)
"""
FINAL_STATES = {"accepted", "rejected"}
OPEN_STATES = {"pending", "unknown"}
_MISSING = object()


def _validate_secret(token: str) -> bytes:
    """Проверяет секрет сокета до создания журнала и Unix-сокета."""
    if not token.isascii() or not token.isprintable() or len(token) < 32 or len(set(token)) < 16:
        raise DeliveryError("invalid_delivery_secret")
    return f"Bearer {token}".encode()


def _fernet(secret: str) -> Fernet:
    """Выводит ключ Fernet из секрета доставки без отдельного файла."""
    digest = hashlib.sha256(b"user-delivery-payload:" + secret.encode("ascii")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _parse_time(value: str) -> datetime:
    """Читает RFC 3339 время UTC."""
    if not isinstance(value, str) or not TIME_RE.fullmatch(value):
        raise DeliveryError("invalid_request")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise DeliveryError("invalid_request") from None
    if parsed.tzinfo is None:
        raise DeliveryError("invalid_request")
    return parsed.astimezone(UTC)


def _validate_uuid(value: str) -> None:
    """Проверяет канонический UUIDv4."""
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError, TypeError):
        raise DeliveryError("invalid_request") from None
    if parsed.version != 4 or str(parsed) != value:
        raise DeliveryError("invalid_request")


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Отклоняет повторяющиеся поля JSON."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise DeliveryError("invalid_request")
    return result


def _http_status(state: str) -> int:
    """Возвращает код ответа по сохранённому состоянию доставки."""
    if state in FINAL_STATES:
        return 200
    if state in OPEN_STATES:
        return 202
    raise DeliveryError("delivery_unavailable")


class DeliveryService:
    """Хранит квитанции доставки и вызывает фиксированные адаптеры."""

    def __init__(
        self,
        data_dir: Path | str,
        secret: str,
        email: CloudflareEmailAdapter | None | object = _MISSING,
        sms: SmsRuAdapter | None | object = _MISSING,
        transport: Transport | None = None,
    ) -> None:
        """Открывает журнал после проверки секрета."""
        _validate_secret(secret)
        self.data_dir = Path(data_dir)
        self.secret = secret
        self.fernet = _fernet(secret)
        self.database_path = self.data_dir / "user_delivery.sqlite3"
        self.email = CloudflareEmailAdapter.from_environ(transport) if email is _MISSING else email
        self.sms = SmsRuAdapter.from_environ(transport) if sms is _MISSING else sms
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.database_path.exists():
            with closing(sqlite3.connect(self.database_path)) as db:
                db.executescript(SCHEMA)
                db.commit()
            os.chmod(self.database_path, 0o600)

    def _journal(self) -> sqlite3.Connection:
        """Открывает существующий журнал без пустой замены при потере тома."""
        if not self.database_path.is_file():
            raise DeliveryError("delivery_unavailable")
        connection = sqlite3.connect(self.database_path.resolve().as_uri() + "?mode=rw", uri=True)
        connection.isolation_level = None
        return connection

    def bind_request(self, request_id: str, path: str, body: bytes) -> None:
        """Закрепляет путь и точные байты запроса за X-Request-ID."""
        _validate_uuid(request_id)
        digest = hashlib.sha256(path.encode() + b"\n" + body).hexdigest()
        with closing(self._journal()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO requests VALUES (?, ?)", (request_id, digest))
            if db.execute("SELECT digest FROM requests WHERE id=?", (request_id,)).fetchone() != (digest,):
                db.execute("ROLLBACK")
                raise DeliveryError("request_conflict")
            db.execute("COMMIT")

    def send(self, request: dict[str, Any], now: datetime | None = None) -> tuple[int, dict[str, str]]:
        """Записывает попытку до вызова провайдера и возвращает состояние."""
        if set(request) != {"delivery_id", "channel", "value", "code", "purpose", "expires_at"}:
            raise DeliveryError("invalid_request")
        delivery_id = request["delivery_id"]
        _validate_uuid(delivery_id)
        channel = request["channel"]
        purpose = request["purpose"]
        if channel not in {"email", "sms"} or purpose not in {"register", "recover", "contact"}:
            raise DeliveryError("invalid_request")
        if not isinstance(request["code"], str) or not CODE_RE.fullmatch(request["code"]):
            raise DeliveryError("invalid_request")
        if channel == "email":
            normalize_email(request["value"])
        else:
            normalize_phone(request["value"])
        moment = now or datetime.now(UTC)
        expiry = _parse_time(request["expires_at"])
        digest = hashlib.sha256(
            json.dumps(request, separators=(",", ":"), sort_keys=True).encode()
        ).hexdigest()
        existing = self._load(delivery_id, moment)
        if existing is not None:
            if existing["payload_digest"] != digest:
                raise DeliveryError("request_conflict")
            return _http_status(existing["state"]), {"delivery_id": delivery_id, "state": existing["state"]}
        if expiry <= moment:
            raise DeliveryError("invalid_request")
        adapter = self.email if channel == "email" else self.sms
        if adapter is None:
            raise DeliveryError("delivery_unavailable")
        payload = self.fernet.encrypt(
            json.dumps({"value": request["value"], "code": request["code"]}, separators=(",", ":")).encode()
        )
        with closing(self._journal()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT payload_digest, state FROM deliveries WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
            if row is not None:
                db.execute("COMMIT")
                if row[0] != digest:
                    raise DeliveryError("request_conflict")
                return _http_status(row[1]), {"delivery_id": delivery_id, "state": row[1]}
            db.execute(
                "INSERT INTO deliveries VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (delivery_id, digest, "pending", channel, purpose, request["expires_at"], payload, None),
            )
            db.execute("COMMIT")
        LOGGER.info("delivery_attempt delivery_id=%s channel=%s", delivery_id, channel)
        try:
            outcome = adapter.send(request["value"], request["code"], purpose)
            state, provider_id = outcome.state, outcome.provider_id
        except AmbiguousTransport:
            state, provider_id = "unknown", None
        except DeliveryError:
            state, provider_id = "rejected", None
        if state not in FINAL_STATES | OPEN_STATES:
            state, provider_id = "unknown", None
        self._store_result(delivery_id, state, provider_id, moment)
        LOGGER.info("delivery_result delivery_id=%s state=%s", delivery_id, state)
        return _http_status(state), {"delivery_id": delivery_id, "state": state}

    def status(self, request: dict[str, Any], now: datetime | None = None) -> tuple[int, dict[str, str]]:
        """Возвращает сохранённое состояние без повторной отправки."""
        if set(request) != {"delivery_id"}:
            raise DeliveryError("invalid_request")
        delivery_id = request["delivery_id"]
        _validate_uuid(delivery_id)
        row = self._load(delivery_id, now or datetime.now(UTC))
        if row is None:
            raise DeliveryError("not_found")
        return _http_status(row["state"]), {"delivery_id": delivery_id, "state": row["state"]}

    def _load(self, delivery_id: str, moment: datetime) -> dict[str, Any] | None:
        """Читает квитанцию и стирает нагрузку после завершения или истечения."""
        with closing(self._journal()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT payload_digest, state, expires_at, payload, provider_id FROM deliveries WHERE delivery_id=?",
                (delivery_id,),
            ).fetchone()
            if row is None:
                db.execute("COMMIT")
                return None
            digest, state, expires_at, payload, provider_id = row
            expired = _parse_time(expires_at) <= moment
            if payload is not None and (state in FINAL_STATES or expired):
                db.execute("UPDATE deliveries SET payload=NULL WHERE delivery_id=?", (delivery_id,))
                payload = None
            db.execute("COMMIT")
        return {
            "payload_digest": digest,
            "state": state,
            "expires_at": expires_at,
            "payload": payload,
            "provider_id": provider_id,
        }

    def _store_result(self, delivery_id: str, state: str, provider_id: str | None, moment: datetime) -> None:
        """Сохраняет итог провайдера и удаляет открытую нагрузку завершённой попытки."""
        with closing(self._journal()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT expires_at FROM deliveries WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
            if row is None:
                db.execute("ROLLBACK")
                raise DeliveryError("delivery_unavailable")
            wipe = state in FINAL_STATES or _parse_time(row[0]) <= moment
            db.execute(
                "UPDATE deliveries SET state=?, provider_id=?, payload=CASE WHEN ? THEN NULL ELSE payload END "
                "WHERE delivery_id=?",
                (state, provider_id, int(wipe), delivery_id),
            )
            db.execute("COMMIT")

    def journal_contains(self, needle: str) -> bool:
        """Проверяет отсутствие открытого секрета в журнале для тестов."""
        raw = self.database_path.read_bytes()
        return needle.encode() in raw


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
        if not hasattr(socket, "SO_PEERCRED"):
            self._reply(403, {"detail": "forbidden"})
            return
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
                    raise DeliveryError("invalid_request")
                headers[key.lower()] = value.strip()
            else:
                raise DeliveryError("invalid_request")
            if not hmac.compare_digest(headers.get("authorization", "").encode(), self.server.authorization):
                self._reply(403, {"detail": "forbidden"})
                return
            _validate_uuid(headers.get("x-request-id", ""))
            length = headers.get("content-length", "")
            if (
                "transfer-encoding" in headers
                or not length.isdecimal()
                or not 0 < int(length) <= MAX_BODY_BYTES
                or headers.get("content-type", "").split(";")[0].lower() != "application/json"
            ):
                raise DeliveryError("invalid_request")
            body = self.rfile.read(int(length))
            if len(body) != int(length):
                raise DeliveryError("invalid_request")
            try:
                request = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_fields)
            except (ValueError, RecursionError, UnicodeError):
                raise DeliveryError("invalid_request") from None
            if not isinstance(request, dict):
                raise DeliveryError("invalid_request")
            if line[1] not in ("/v1/send", "/v1/status"):
                self._reply(404, {"detail": "not_found"})
                return
            self.server.service.bind_request(headers["x-request-id"], line[1], body)
            if line[1] == "/v1/send":
                status, result = self.server.service.send(request)
            else:
                status, result = self.server.service.status(request)
            self._reply(status, result)
        except DeliveryError as error:
            status = {
                "delivery_unavailable": 503,
                "not_found": 404,
                "request_conflict": 409,
            }.get(str(error), 422)
            self._reply(status, {"detail": str(error)})
        except (OSError, sqlite3.Error, ValueError, TypeError, InvalidToken):
            self._reply(503, {"detail": "delivery_unavailable"})

    def _reply(self, status: int, body: dict[str, Any]) -> None:
        """Отправляет минимальный JSON ответ без диагностических секретов."""
        payload = json.dumps(body, separators=(",", ":")).encode()
        header = (
            f"HTTP/1.1 {status} {HTTPStatus(status).phrase}\r\nContent-Type: application/json\r\n"
            "Cache-Control: no-store\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
        )
        self.wfile.write(header.encode() + payload)


class DeliveryServer(socketserver.TCPServer):
    """Ограничивает UDS доставки одним UID и отдельным секретом."""

    def __init__(self, path: Path, service: DeliveryService, allowed_uid: int = DEFAULT_UID) -> None:
        """Создаёт сервер сокета с фиксированным владельцем."""
        self.authorization = _validate_secret(service.secret)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        self.address_family = socket.AF_UNIX
        super().__init__(str(path), _Handler)
        self.service = service
        self.allowed_uid = allowed_uid
        os.chmod(path, 0o600)


def main() -> int:
    """Запускает UDS службу доставки после проверки секрета."""
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    secret = os.environ.get("USER_DELIVERY_SECRET", "")
    _validate_secret(secret)
    if not hasattr(socket, "SO_PEERCRED"):
        raise DeliveryError("delivery_unavailable")
    service = DeliveryService(os.getenv("USER_DELIVERY_DATA", "/var/lib/user-delivery"), secret)
    server = DeliveryServer(
        Path(os.getenv("USER_DELIVERY_SOCKET", "/app/user-delivery/delivery.sock")),
        service,
        int(os.getenv("USER_DELIVERY_ALLOWED_UID", str(DEFAULT_UID))),
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
