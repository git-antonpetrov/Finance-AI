"""Запускает закрытый API идентификации на сокете мобильного шлюза."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
import json
import os
from pathlib import Path
from uuid import UUID

import asyncpg
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
import httpx

from . import authority, bank_routes, delivery, entitlements, issuer, storage
from .account import AccountService, ResourceMissing, StateConflict
from .enrollment import IssuerUnavailable, create_enroll_app
from .identity import IdentityError
from .mobile import current_subject, router
from .runtime_client import OWNER_ROUTES, RuntimeClient, RuntimeProtocolError, validate_request_id
from .sessions import (
    ProofRequired,
    RegistrationConflict,
    RequestConflict,
    SecretAlreadyIssued,
    SessionExpired,
    SessionService,
)
from .bank_store import LiveError
from .live_settings import LiveSettings
from .provider_lifecycle import Lifecycle
from .settings import Settings
from .storage import Throttled, UserStore

_NEW_IDENTITY_PREFIXES = (
    "/user/v1/session/",
    "/user/v1/account/",
    "/user/v1/banks/",
    "/user/v1/devices/",
)


def _unique(pairs: list[tuple[str, object]]) -> dict:
    """Отклоняет повторы полей на любом уровне вложенности."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


async def _bounded_request(request: Request, limit: int) -> None:
    """Проверяет границы сообщения и сохраняет точные байты для подписи."""
    if (
        request.scope["query_string"] or "content-encoding" in request.headers
        or request.scope.get("raw_path") != request.scope["path"].encode()
        or any(name in request.headers for name in (
            "x-owner", "x-owner-id", "x-subject", "x-scope", "x-user-id", "x-client-id",
            "x-proxy-secret", "x-enclave-signature", "x-http-method-override",
        ))
        or any(len(request.headers.getlist(name)) > 1 for name in ("x-request-id", "authorization", "content-type"))
    ):
        raise ValueError("unsupported request")
    lengths = request.headers.getlist("content-length")
    if lengths and (
        len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit()
        or "transfer-encoding" in request.headers
    ):
        raise ValueError("invalid length")
    if lengths and int(lengths[0]) > limit:
        raise OverflowError
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise OverflowError
        body.extend(chunk)
    if lengths and int(lengths[0]) != len(body):
        raise ValueError("length mismatch")
    request.state.raw_body = bytes(body)
    request.state.payload = None
    if not body:
        return
    types = request.headers.getlist("content-type")
    if (
        request.method == "GET" or request.scope["path"] == "/user/v1/logout"
        or len(types) != 1 or types[0].lower().split(";")[0].strip() != "application/json"
    ):
        raise ValueError("unexpected body")
    data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(data, dict) and not request.scope["path"].startswith("/user/v1/banks/"):
        raise ValueError("expected object")
    json.dumps(data, ensure_ascii=False, allow_nan=False).encode()
    request.state.payload = data


def create_app(*, settings: Settings | None = None, live_settings: LiveSettings | None = None) -> FastAPI:
    """Создаёт приложение без публичной схемы и без подключения до старта."""

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        """Проверяет доверенный корень и схему хранилища до обработки запросов."""
        config = settings or Settings.from_env()
        config.__post_init__()
        live = live_settings or LiveSettings.from_env()
        live.validate()
        application.state.settings = config
        application.state.root = config.root
        pool = await storage.open_pool(config)
        try:
            if not await storage.supported_schema(pool):
                raise RuntimeError("unsupported user schema")
            application.state.user_store = UserStore(pool, config)
            providers = Lifecycle(application.state.user_store, live)
            application.state.providers = providers if live.enabled else None
            application.state.sessions = SessionService(application.state.user_store)
            application.state.account = AccountService(application.state.user_store, application.state.sessions)
            enroll_app = getattr(application.state, "enroll_app", None)
            if enroll_app is not None:
                enroll_app.state.parent = application
                enroll_app.state.settings = config
                enroll_app.state.user_store = application.state.user_store
                enroll_app.state.sessions = application.state.sessions
            worker = asyncio.create_task(entitlements.recover(application.state.user_store, config))
            delivery_stop = asyncio.Event()
            delivery_worker = asyncio.create_task(delivery.worker(application.state.user_store, config, delivery_stop))
            enroll_server = None
            enroll_task = None
            try:
                async with issuer.listeners(application.state.user_store), providers.run():
                    enroll_server, enroll_task = await _start_enroll_listener(application, config)
                    yield
            finally:
                if mobile := getattr(application.state, "mobile_socket", None):
                    mobile.unlink(missing_ok=True)
                if enroll_server is not None:
                    enroll_server.should_exit = True
                if enroll_task is not None:
                    with suppress(asyncio.CancelledError):
                        await enroll_task
                if enroll_socket := getattr(application.state, "enroll_socket", None):
                    enroll_socket.unlink(missing_ok=True)
                worker.cancel()
                with suppress(asyncio.CancelledError):
                    await worker
                delivery_stop.set()
                with suppress(asyncio.CancelledError):
                    await delivery_worker
        finally:
            await pool.close()

    server = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    server.include_router(router)
    server.include_router(bank_routes.router)
    enroll_app = create_enroll_app()
    enroll_app.state.parent = server
    server.state.enroll_app = enroll_app

    @server.middleware("http")
    async def validate(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        """Ограничивает тело до обработки и запрещает кэширование учётных данных."""
        path = request.scope["path"]
        live = path.startswith("/user/v1/banks/live/")
        headers = {"Cache-Control": "no-store"}
        if live and not getattr(request.app.state, "providers", None):
            return Response(status_code=404, headers=headers)
        if not hasattr(request.app.state, "settings"):
            return Response(status_code=503, headers=headers)
        try:
            async with asyncio.timeout(5):
                limit = request.app.state.settings.max_body_bytes
                await _bounded_request(request, min(limit, 65536) if live else limit)
        except TimeoutError:
            return Response(status_code=408, headers=headers)
        except OverflowError:
            if not live:
                return Response(status_code=413, headers=headers)
            return JSONResponse({"detail": "body_too_large"}, status_code=413, headers=headers)
        except (ValueError, RecursionError):
            if not live:
                return Response(status_code=400, headers=headers)
            return JSONResponse({"detail": "invalid_request"}, status_code=400, headers=headers)
        try:
            response = await call_next(request)
        except LiveError as exc:
            response = JSONResponse({"detail": exc.code}, status_code=exc.status)
        except ProofRequired:
            response = JSONResponse({"detail": "proof_required"}, status_code=403)
        except SessionExpired:
            response = JSONResponse({"detail": "expired"}, status_code=410)
        except RequestConflict:
            response = JSONResponse({"detail": "request_conflict"}, status_code=409)
        except SecretAlreadyIssued:
            response = JSONResponse({"detail": "secret_already_issued"}, status_code=409)
        except StateConflict:
            response = JSONResponse({"detail": "state_conflict"}, status_code=409)
        except ResourceMissing:
            response = JSONResponse({"detail": "not_found"}, status_code=404)
        except IssuerUnavailable:
            response = JSONResponse({"detail": "issuer_unavailable"}, status_code=503)
        except IdentityError as exc:
            if str(exc) == "request_conflict":
                response = JSONResponse({"detail": "request_conflict"}, status_code=409)
            else:
                detail = "invalid_proof" if path.startswith(_NEW_IDENTITY_PREFIXES) else "authentication failed"
                response = JSONResponse({"detail": detail}, status_code=401)
        except RegistrationConflict:
            response = JSONResponse({"detail": "registration conflict"}, status_code=409)
        except Throttled as exc:
            if path.startswith(_NEW_IDENTITY_PREFIXES):
                retry = exc.args[0] if exc.args else 60
                response = JSONResponse({"detail": "rate_limited"}, status_code=429)
                response.headers["Retry-After"] = str(int(retry))
            else:
                response = JSONResponse({"detail": "too many attempts"}, status_code=429)
        except (asyncpg.PostgresError, asyncpg.InterfaceError, OSError, InvalidTag):
            detail = "provider_unavailable" if live else "service unavailable"
            response = JSONResponse({"detail": detail}, status_code=503)
        response.headers["Cache-Control"] = "no-store"
        return response

    for (method, path), scope in OWNER_ROUTES.items():
        server.add_api_route("/user" + path, _owner_handler(scope), methods=[method])
    return server


_SAFE_ERRORS = {
    "not_found", "conflict", "invalid_request", "invalid_message", "invalid_decision", "idempotency_conflict",
    "queue_full", "thread_busy", "not_cancellable", "request_timeout", "body_too_large", "unavailable",
    "decision_conflict", "cursor_stale",
}
_GATED = {"authority:grant", "authority:revoke", "authority:stop"}


def _runtime_response(response: httpx.Response) -> Response:
    """Передаёт статус ядра и исключает отражение неизвестных ошибок и служебных данных."""
    status = response.status_code
    if status == 204 and not response.content:
        return Response(status_code=204)
    if 400 <= status < 600:
        try:
            data = response.json()
        except (ValueError, RecursionError):
            data = None
        detail = data.get("detail") if isinstance(data, dict) else None
        if not isinstance(detail, str) or detail not in _SAFE_ERRORS:
            detail = "runtime_error"
        return JSONResponse({"detail": detail}, status_code=status)
    if not 200 <= status < 300:
        return Response(status_code=502)
    try:
        data = response.json()
        if isinstance(data, dict):
            return JSONResponse(data, status_code=status)
    except (ValueError, RecursionError):
        pass
    return Response(status_code=502)


def _owner_handler(scope: str) -> Callable[[Request], Awaitable[Response]]:
    """Закрепляет полномочие за маршрутом без параметров из строки запроса."""
    async def invoke(request: Request) -> Response:
        """Проверяет сессию и подписывает запрос только от имени её владельца."""
        subject = await current_subject(request)
        try:
            request_id = validate_request_id(request.headers.get("x-request-id", ""))
        except RuntimeProtocolError:
            return Response(status_code=400)
        settings = request.app.state.settings
        key = settings.runtime_key
        if key is None:
            return JSONResponse({"detail": "runtime unavailable"}, status_code=503)
        client = RuntimeClient(settings.runtime_socket, key)
        if scope in _GATED:
            try:
                result = await authority.mutate(
                    request.app.state.user_store, client, subject, UUID(request_id),
                    request.scope["path"].removeprefix("/user"), request.state.raw_body,
                )
                return _runtime_response(result)
            except RuntimeProtocolError:
                return Response(status_code=502)
            except ValueError:
                return Response(status_code=422)
            except (httpx.HTTPError, OSError):
                return Response(status_code=503)
        try:
            signed = client.build(
                request.method, request.scope["path"].removeprefix("/user"), request.state.raw_body,
                subject, scope, request_id,
            )
        except RuntimeProtocolError:
            return Response(status_code=400)
        try:
            return _runtime_response(await client.send(signed))
        except (TimeoutError, httpx.TimeoutException):
            return Response(status_code=504)
        except (RuntimeProtocolError, httpx.HTTPError, OSError):
            return Response(status_code=502)

    return invoke


async def _start_enroll_listener(application: FastAPI, config: Settings) -> tuple[object | None, asyncio.Task | None]:
    """Открывает enroll.sock только при существующем закрытом каталоге тома."""
    import uvicorn

    directory = config.enroll_socket.parent
    if not directory.exists():
        return None, None
    sock = issuer.private_socket(config.enroll_socket)
    application.state.enroll_socket = config.enroll_socket
    enroll_app = application.state.enroll_app
    server = uvicorn.Server(uvicorn.Config(
        enroll_app, access_log=False, proxy_headers=False, ws="none", lifespan="off",
    ))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    return server, task


app = create_app()


def main() -> None:
    """Запускает мобильный канал с правами 0600 и закрытыми каналами издателя."""
    import uvicorn

    os.umask(0o077)
    mobile = Path("/app/user-mobile/mobile.sock")
    with issuer.private_socket(mobile) as listener:
        app.state.mobile_socket = mobile
        try:
            server = uvicorn.Server(uvicorn.Config(app, access_log=False, proxy_headers=False, ws="none"))
            server.run(sockets=[listener])
            if not server.started:
                raise SystemExit(1)
        finally:
            mobile.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
