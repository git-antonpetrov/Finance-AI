"""Подписывает ограниченный набор запросов владельца и передаёт их через Unix-сокет."""

import asyncio
from dataclasses import dataclass, field
import hashlib
import time
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx
import jwt

_MAX_RESPONSE = 4 * 1024 * 1024
_NO_BODY = {"dialogs:create", "tasks:read", "tasks:cancel"}

OWNER_ROUTES = {
    ("POST", "/v1/dialogs/list"): "dialogs:read",
    ("POST", "/v1/dialogs/{thread_id:uuid}/history"): "history:read",
    ("POST", "/v1/decisions/unresolved"): "decisions:read",
    ("POST", "/v1/analytics/list"): "analytics:read",
    ("POST", "/v1/dialogs"): "dialogs:create",
    ("POST", "/v1/dialogs/{thread_id:uuid}/messages"): "messages:send",
    ("POST", "/v1/dialogs/{thread_id:uuid}/decisions"): "operations:decide",
    ("GET", "/v1/tasks/{task_id:uuid}"): "tasks:read",
    ("POST", "/v1/tasks/{task_id:uuid}/cancel"): "tasks:cancel",
    ("POST", "/v1/schedules/list"): "schedules:read",
    ("POST", "/v1/schedules/cancel"): "schedules:cancel",
    ("POST", "/v1/authority/grants"): "authority:grant",
    ("POST", "/v1/authority/revoke"): "authority:revoke",
    ("POST", "/v1/authority/stop"): "authority:stop",
    ("POST", "/v1/authority/list"): "authority:read",
    ("POST", "/v1/activity/list"): "activity:read",
    ("POST", "/v1/goals/list"): "goals:read",
    ("POST", "/v1/goals/upsert"): "goals:write",
    ("POST", "/v1/goals/archive"): "goals:archive",
    ("POST", "/v1/memory/list"): "memory:read",
    ("POST", "/v1/memory/upsert"): "memory:write",
    ("POST", "/v1/memory/delete"): "memory:delete",
}


class RuntimeProtocolError(ValueError):
    """Описывает нарушение контракта подписанного запроса."""


def validate_request_id(value: str) -> str:
    """Проверяет каноническую запись UUIDv4 до подписания."""
    try:
        parsed = UUID(value)
    except (ValueError, TypeError, AttributeError) as exc:
        raise RuntimeProtocolError("invalid request identifier") from exc
    if parsed.version != 4 or str(parsed) != value:
        raise RuntimeProtocolError("invalid request identifier")
    return value


def _route(path: str) -> str:
    """Приводит путь отдельной задачи или диалога к разрешённому шаблону."""
    if path in {"/v1/dialogs/list", "/v1/decisions/unresolved", "/v1/analytics/list"}:
        return path
    parts = path.split("/")
    if len(parts) in (4, 5) and parts[2] in {"dialogs", "tasks"}:
        validate_request_id(parts[3])
        parts[3] = "{thread_id:uuid}" if parts[2] == "dialogs" else "{task_id:uuid}"
    return "/".join(parts)


@dataclass(frozen=True)
class RuntimeRequest:
    """Хранит контекст одной попытки без вывода тела и JWT в журнал."""

    method: str
    path: str
    body: bytes = field(repr=False)
    subject: UUID
    jti: str
    issued_at: int
    scope: str
    request_id: str
    token: str = field(repr=False)


class RuntimeClient:
    """Выполняет подписанные HTTP-запросы к ядру по Unix-сокету."""

    def __init__(self, socket_path: str, key: Ed25519PrivateKey, *, ttl_seconds: int = 60) -> None:
        """Сохраняет путь сокета, ключ Ed25519 и срок действия подписи в секундах."""
        self.socket_path = socket_path
        self.key = key
        self.ttl_seconds = ttl_seconds

    def build(
        self, method: str, path: str, body: bytes, subject: UUID, scope: str, request_id: str | None = None,
    ) -> RuntimeRequest:
        """Создаёт одноразовый JWT над точными байтами запроса с ключом логической операции."""
        expected = OWNER_ROUTES.get((method, _route(path)))
        if expected is None or expected != scope or len(body) > 65536:
            raise RuntimeProtocolError("unsupported request")
        if bool(body) == (scope in _NO_BODY):
            raise RuntimeProtocolError("unexpected body")
        return self._sign(method, path, body, subject, scope, request_id)

    def trusted(self, kind: str, body: bytes, subject: UUID, request_id: UUID) -> RuntimeRequest:
        """Подписывает только два служебных сообщения из закрытой очереди сервера."""
        routes = {
            "entitlements": ("/v1/entitlements/sync", "entitlements:sync"),
            "event": ("/v1/events/ingest", "events:ingest"),
        }
        if kind not in routes or not 0 < len(body) <= 65536:
            raise RuntimeProtocolError("unsupported trusted request")
        path, scope = routes[kind]
        return self._sign("POST", path, body, subject, scope, str(request_id))

    def _sign(
        self, method: str, path: str, body: bytes, subject: UUID, scope: str, request_id: str | None,
    ) -> RuntimeRequest:
        """Создаёт новую подпись после проверки маршрута."""
        if (
            not isinstance(self.key, Ed25519PrivateKey) or type(self.ttl_seconds) is not int
            or not 0 < self.ttl_seconds <= 60
        ):
            raise RuntimeProtocolError("invalid signing configuration")
        issued = int(time.time())
        jti = str(uuid4())
        rid = validate_request_id(request_id) if request_id is not None else str(uuid4())
        claims = {
            "iss": "user-server", "aud": "agent-runtime", "sub": str(subject), "iat": issued,
            "exp": issued + self.ttl_seconds, "jti": jti, "request_id": rid,
            "scope": scope, "method": method, "path": path, "body_sha256": hashlib.sha256(body).hexdigest(),
        }
        token = jwt.encode(claims, self.key, algorithm="EdDSA")
        return RuntimeRequest(method, path, body, subject, jti, issued, scope, rid, token)

    async def send(self, request: RuntimeRequest) -> httpx.Response:
        """Читает ограниченный ответ ядра, включая ответы с фрагментированной передачей."""
        headers = {"Authorization": "Bearer " + request.token, "Accept-Encoding": "identity"}
        if request.body:
            headers["Content-Type"] = "application/json"
        transport = httpx.AsyncHTTPTransport(uds=self.socket_path, trust_env=False)
        async with asyncio.timeout(10), httpx.AsyncClient(transport=transport, trust_env=False) as client:
            async with client.stream(
                request.method, "http://agent-runtime" + request.path, headers=headers, content=request.body,
            ) as response:
                if "content-encoding" in response.headers:
                    raise RuntimeProtocolError("unexpected encoding")
                data = bytearray()
                async for chunk in response.aiter_raw():
                    if len(data) + len(chunk) > _MAX_RESPONSE:
                        raise RuntimeProtocolError("response too large")
                    data.extend(chunk)
                return httpx.Response(response.status_code, content=bytes(data))
