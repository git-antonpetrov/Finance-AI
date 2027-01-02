"""Ограничивает публичный мобильный API перед передачей в закрытый сокет."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import os
from uuid import UUID

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from .device import extract_device_der, load_trusted_issuers, verify_edge_request
from .enrollment import (
    ASSOCIATION_PATHS, ENROLL_PATHS, association_response, enroll_secret_usable, validate_enroll_request,
)
from .transport import forward_enroll_request, forward_request

_MOBILE_SOCKET = "/app/user-mobile/mobile.sock"
_ENROLL_SOCKET = "/app/user-enroll/enroll.sock"
_SESSION_PATHS = {"/register", "/login", "/refresh", "/profile", "/logout"}
_OWNER_PATHS = {
    "/dialogs", "/dialogs/list", "/dialogs/{thread_id:uuid}/messages", "/dialogs/{thread_id:uuid}/decisions",
    "/dialogs/{thread_id:uuid}/history", "/tasks/{task_id:uuid}", "/tasks/{task_id:uuid}/cancel",
    "/decisions/unresolved", "/analytics/list",
    "/schedules/list", "/schedules/cancel",
    "/authority/grants", "/authority/revoke", "/authority/stop", "/authority/list",
    "/activity/list", "/goals/list", "/goals/upsert", "/goals/archive",
    "/memory/list", "/memory/upsert", "/memory/delete",
}
_ACCOUNT_PATHS = {
    "/session/start", "/session/verify", "/account/get", "/account/reauth", "/account/verify",
    "/account/password", "/account/contact/start", "/account/contact/verify", "/account/factors/start",
    "/account/factors/verify", "/account/factors/remove", "/account/backup/rotate", "/account/backup/confirm",
    "/account/cancel", "/devices/revoke", "/devices/renew", "/devices/status",
}
_FORBIDDEN = {
    "x-owner", "x-owner-id", "x-subject", "x-scope", "x-user-id", "x-client-id", "x-enclave-signature",
    "content-encoding", "x-http-method-override",
}
_OPTIONAL_HEADERS = ("authorization", "content-type", "x-request-id", "x-device-proof")


@dataclass(frozen=True)
class EdgeSettings:
    """Хранит секреты прокси, пути сокетов, документы ассоциации и лимит тела в байтах."""

    caddy_secret: str = field(repr=False)
    socket_path: str = _MOBILE_SOCKET
    max_body_bytes: int = 64 * 1024
    enroll_secret: str = field(default="", repr=False)
    enroll_socket_path: str = _ENROLL_SOCKET
    association_assetlinks: str = ""
    association_aasa: str = ""
    trusted_ca_files: tuple[str, ...] = ()
    live_providers: bool = False

    @classmethod
    def from_env(cls) -> "EdgeSettings":
        """Загружает настройки из окружения."""
        ca_files: list[str] = []
        for name in ("USER_CA_FILE", "USER_CA_CERT", "USER_DEVICE_CA_FILE"):
            value = os.getenv(name, "")
            if value:
                ca_files.append(value)
        trust_list = os.getenv("USER_CA_TRUST_LIST", "")
        if trust_list:
            ca_files.extend(path for path in trust_list.split(os.pathsep) if path)
        return cls(
            os.getenv("PROXY_USER_SECRET", ""),
            os.getenv("USER_SERVER_SOCKET", _MOBILE_SOCKET),
            int(os.getenv("USER_MAX_BODY", "65536")),
            os.getenv("PROXY_ENROLL_SECRET", ""),
            os.getenv("USER_ENROLL_SOCKET", _ENROLL_SOCKET),
            os.getenv("USER_ASSOCIATION_ASSETLINKS", ""),
            os.getenv("USER_ASSOCIATION_AASA", ""),
            tuple(ca_files),
            os.getenv("USER_LIVE_PROVIDERS", "false") == "true",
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


def _single_secrets(request: Request) -> str:
    """Возвращает единственный секрет прокси либо отклоняет неоднозначный заголовок."""
    secrets = request.headers.getlist("x-proxy-secret")
    if len(secrets) != 1:
        raise PermissionError
    return secrets[0]


def _validate_request(request: Request) -> None:
    """Отсекает неоднозначные пути, подмену контекста и неверный ключ повтора."""
    path = request.scope["path"]
    if request.scope["query_string"] or request.scope.get("raw_path") != path.encode():
        raise ValueError
    if _FORBIDDEN.intersection(request.headers):
        raise ValueError
    for name in _OPTIONAL_HEADERS:
        values = request.headers.getlist(name)
        if len(values) > 1 or (values and not values[0].isascii()):
            raise ValueError
    if any(str(value) not in path or value.version != 4 for value in request.path_params.values()):
        raise ValueError
    rid = request.headers.get("x-request-id")
    relative = path.removeprefix("/user/v1")
    if rid is not None or relative not in _SESSION_PATHS:
        if not rid or str(UUID(rid)) != rid or UUID(rid).version != 4:
            raise ValueError
    if relative == "/devices/renew" and not request.headers.get("x-device-proof"):
        raise ValueError


def create_edge_app(*, settings: EdgeSettings | None = None) -> FastAPI:
    """Создаёт шлюз без доступа к базе данных и ключам подписи."""
    config = settings or EdgeSettings.from_env()
    trusted_issuers = load_trusted_issuers(config.trusted_ca_files) if config.trusted_ca_files else ()
    enroll_ready = enroll_secret_usable(config.enroll_secret, config.caddy_secret)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.middleware("http")
    async def no_store(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        """Запрещает кэширование в том числе при отказе до пересылки."""
        response = await call_next(request)
        if request.scope["path"].startswith("/user/v1/banks/live/"):
            if not response.headers.get("content-type") and response.status_code in (400, 413):
                code = "body_too_large" if response.status_code == 413 else "invalid_request"
                response = JSONResponse({"detail": code}, status_code=response.status_code)
            response.headers["Cache-Control"] = "no-store"
        return response

    async def proxy(request: Request) -> Response:
        """Проверяет секрет мобильного входа и сертификат до чтения тела запроса."""
        try:
            secret = _single_secrets(request)
        except PermissionError:
            return Response(status_code=403)
        if not verify_edge_request(secret, config.caddy_secret):
            return Response(status_code=403)
        if verify_edge_request(secret, config.enroll_secret):
            return Response(status_code=403)
        try:
            der = extract_device_der(request.headers, trusted_issuers)
        except ValueError:
            return Response(status_code=401)
        try:
            _validate_request(request)
            async with asyncio.timeout(5):
                limit = config.max_body_bytes
                if request.scope["path"].startswith("/user/v1/banks/live/"):
                    limit = min(limit, 65536)
                body = await _body(request, limit)
        except TimeoutError:
            return Response(status_code=408)
        except OverflowError:
            return Response(status_code=413)
        except ValueError:
            return Response(status_code=400)
        return await forward_request(config.socket_path, request, body, der)

    async def enroll(request: Request) -> Response:
        """Проверяет отдельный секрет регистрации и передаёт запрос без сертификата."""
        try:
            secret = _single_secrets(request)
        except PermissionError:
            return Response(status_code=403)
        if not enroll_ready or not verify_edge_request(secret, config.enroll_secret):
            return Response(status_code=403)
        if verify_edge_request(secret, config.caddy_secret):
            return Response(status_code=403)
        if _FORBIDDEN.intersection(request.headers):
            return Response(status_code=400)
        try:
            validate_enroll_request(request)
            async with asyncio.timeout(5):
                body = await _body(request, config.max_body_bytes)
        except TimeoutError:
            return Response(status_code=408)
        except OverflowError:
            return Response(status_code=413)
        except ValueError:
            return Response(status_code=400)
        return await forward_enroll_request(config.enroll_socket_path, request, body)

    async def association(request: Request) -> Response:
        """Отдаёт статический документ ассоциации без секрета прокси и без mTLS."""
        if request.scope["query_string"] or request.scope.get("raw_path") != request.scope["path"].encode():
            return Response(status_code=404)
        document = (
            config.association_assetlinks
            if ASSOCIATION_PATHS[request.scope["path"]] == "assetlinks"
            else config.association_aasa
        )
        return association_response(document)

    user_paths = _SESSION_PATHS | _OWNER_PATHS | _ACCOUNT_PATHS | {
        "/banks/list", "/banks/add", "/banks/remove", "/banks/onboarding/dismiss",
    }
    if config.live_providers is True:
        user_paths.update("/banks/live/" + suffix for suffix in (
            "list", "connect", "login/start", "login/frame", "login/input", "token", "disconnect",
        ))
    for path in sorted(user_paths):
        method = "GET" if path in {"/profile", "/tasks/{task_id:uuid}"} else "POST"
        app.add_api_route("/user/v1" + path, proxy, methods=[method])
    for path in sorted(ENROLL_PATHS):
        app.add_api_route(path, enroll, methods=["POST"])
    for path in ASSOCIATION_PATHS:
        app.add_api_route(path, association, methods=["GET"])
    return app


app = create_edge_app()
