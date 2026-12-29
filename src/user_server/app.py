"""Запускает закрытый API идентификации на сокете мобильного шлюза."""

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
import json

import asyncpg
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from . import storage
from .identity import IdentityError
from .mobile import router
from .sessions import RegistrationConflict, SessionService
from .settings import Settings
from .storage import Throttled, UserStore


def _unique(pairs: list[tuple[str, object]]) -> dict:
    """Отклоняет повторы полей на любом уровне вложенности."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


async def _bounded_request(request: Request, limit: int) -> None:
    """Проверяет границы сообщения и сохраняет точные байты для подписи."""
    if (
        request.scope["query_string"] or request.headers.get("content-encoding")
        or request.scope.get("raw_path") != request.scope["path"].encode()
        or any(name in request.headers for name in ("x-owner", "x-subject", "x-scope", "x-user-id", "x-proxy-secret"))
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
        request.method == "GET" or request.url.path == "/user/v1/logout"
        or len(types) != 1 or types[0].lower().split(";")[0].strip() != "application/json"
    ):
        raise ValueError("unexpected body")
    data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(data, dict):
        raise ValueError("expected object")
    json.dumps(data, ensure_ascii=False, allow_nan=False).encode()
    request.state.payload = data


def create_app(*, settings: Settings | None = None) -> FastAPI:
    """Создаёт приложение без публичной схемы и без подключения до старта."""

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        """Проверяет доверенный корень и схему хранилища до обработки запросов."""
        config = settings or Settings.from_env()
        application.state.settings = config
        application.state.root = config.root
        pool = await storage.open_pool(config)
        try:
            if await pool.fetchval("SELECT array_agg(version) FROM schema_migrations") != [1]:
                raise RuntimeError("unsupported user schema")
            application.state.user_store = UserStore(pool, config)
            application.state.sessions = SessionService(application.state.user_store)
            yield
        finally:
            await pool.close()

    server = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    server.include_router(router)

    @server.middleware("http")
    async def validate(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        """Ограничивает тело до обработки и запрещает кэширование учётных данных."""
        if not hasattr(request.app.state, "settings"):
            return Response(status_code=503)
        try:
            await _bounded_request(request, request.app.state.settings.max_body_bytes)
        except OverflowError:
            return Response(status_code=413)
        except (ValueError, RecursionError):
            return Response(status_code=400)
        try:
            response = await call_next(request)
        except IdentityError:
            response = JSONResponse({"detail": "authentication failed"}, status_code=401)
        except RegistrationConflict:
            response = JSONResponse({"detail": "registration conflict"}, status_code=409)
        except Throttled:
            response = JSONResponse({"detail": "too many attempts"}, status_code=429)
        except (asyncpg.PostgresError, asyncpg.InterfaceError, OSError, InvalidTag):
            response = JSONResponse({"detail": "service unavailable"}, status_code=503)
        response.headers["Cache-Control"] = "no-store"
        return response

    return server


app = create_app()
