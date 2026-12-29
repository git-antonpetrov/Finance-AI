"""Ограничивает публичный мобильный API перед передачей в закрытый сокет."""

import asyncio
from dataclasses import dataclass, field
import os
from uuid import UUID

from fastapi import FastAPI, Request, Response

from .device import extract_device_der, verify_edge_request
from .transport import forward_request

_MOBILE_SOCKET = "/app/user-mobile/mobile.sock"
_SESSION_PATHS = {"/register", "/login", "/refresh", "/profile", "/logout"}
_OWNER_PATHS = {
    "/dialogs", "/dialogs/{thread_id:uuid}/messages", "/dialogs/{thread_id:uuid}/decisions",
    "/tasks/{task_id:uuid}", "/tasks/{task_id:uuid}/cancel",
    "/schedules/list", "/schedules/cancel",
    "/authority/grants", "/authority/revoke", "/authority/stop", "/authority/list",
    "/activity/list", "/goals/list", "/goals/upsert", "/goals/archive",
    "/memory/list", "/memory/upsert", "/memory/delete",
}
_FORBIDDEN = {
    "x-owner", "x-owner-id", "x-subject", "x-scope", "x-user-id", "x-client-id", "x-enclave-signature",
    "content-encoding", "x-http-method-override",
}


@dataclass(frozen=True)
class EdgeSettings:
    """Хранит секрет прокси, путь сокета и лимит тела в байтах."""

    caddy_secret: str = field(repr=False)
    socket_path: str = _MOBILE_SOCKET
    max_body_bytes: int = 64 * 1024

    @classmethod
    def from_env(cls) -> "EdgeSettings":
        """Загружает настройки из окружения."""
        return cls(
            os.getenv("PROXY_USER_SECRET", ""),
            os.getenv("USER_SERVER_SOCKET", _MOBILE_SOCKET),
            int(os.getenv("USER_MAX_BODY", "65536")),
        )


async def _body(request: Request, limit: int) -> bytes:
    """Проверяет размер до выделения памяти и ограничивает поток без Content-Length."""
    lengths = request.headers.getlist("content-length")
    if lengths:
        if len(lengths) != 1 or "transfer-encoding" in request.headers:
            raise ValueError
        if not lengths[0].isascii() or not lengths[0].isdigit():
            raise ValueError
        if int(lengths[0]) > limit:
            raise OverflowError
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise OverflowError
        body.extend(chunk)
    if lengths and int(lengths[0]) != len(body):
        raise ValueError
    return bytes(body)


def _validate_request(request: Request) -> None:
    """Отсекает неоднозначные пути, подмену контекста и неверный ключ повтора."""
    path = request.scope["path"]
    if request.scope["query_string"] or request.scope.get("raw_path") != path.encode():
        raise ValueError
    if _FORBIDDEN.intersection(request.headers):
        raise ValueError
    for name in ("authorization", "content-type", "x-request-id"):
        values = request.headers.getlist(name)
        if len(values) > 1 or (values and not values[0].isascii()):
            raise ValueError
    if any(str(value) not in path or value.version != 4 for value in request.path_params.values()):
        raise ValueError
    rid = request.headers.get("x-request-id")
    if rid is not None or path.removeprefix("/user/v1") not in _SESSION_PATHS:
        if not rid or str(UUID(rid)) != rid or UUID(rid).version != 4:
            raise ValueError


def create_edge_app(*, settings: EdgeSettings | None = None) -> FastAPI:
    """Создаёт шлюз без доступа к базе данных и ключам подписи."""
    config = settings or EdgeSettings.from_env()
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    async def proxy(request: Request) -> Response:
        """Проверяет секрет и сертификат до чтения тела запроса."""
        secrets = request.headers.getlist("x-proxy-secret")
        if len(secrets) != 1 or not verify_edge_request(secrets[0], config.caddy_secret):
            return Response(status_code=403)
        try:
            der = extract_device_der(request.headers)
        except ValueError:
            return Response(status_code=401)
        try:
            _validate_request(request)
            async with asyncio.timeout(5):
                body = await _body(request, config.max_body_bytes)
        except TimeoutError:
            return Response(status_code=408)
        except OverflowError:
            return Response(status_code=413)
        except ValueError:
            return Response(status_code=400)
        return await forward_request(config.socket_path, request, body, der)

    for path in sorted(_SESSION_PATHS | _OWNER_PATHS):
        method = "GET" if path in {"/profile", "/tasks/{task_id:uuid}"} else "POST"
        app.add_api_route("/user/v1" + path, proxy, methods=[method])
    return app


app = create_edge_app()
