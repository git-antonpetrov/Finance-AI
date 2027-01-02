"""Выполняет подписанные сценарии одного банка и сверяет платежи через закрытый UDS."""

import argparse
import asyncio
import os
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager, nullcontext
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request

from src.common.wire.connector import (
    BANK_PROVIDERS,
    DriverRequestV2,
    WireResult,
    provider_action,
    provider_schemas,
    validate_payload,
)

from ..service import authorize_driver_tool, read_message, serve
from .banks import ORIGINS, BankUnavailable, LoginRequired, open_page, session_state, visit
from .interaction import BrowserLeaseRegistry, commit, get_status, interact, prepare
from .owner_login import OwnerLogin
from .profiles import Profile


def create_app(provider: str, key: str, catalog: Path) -> FastAPI:
    """Закрепляет драйвер за одним источником и проверяет полномочия до открытия профиля."""
    origin = ORIGINS[provider]
    leases = BrowserLeaseRegistry()
    control = os.getenv("BROWSER_CONTROL_SOCKET")
    check = os.getenv("BROWSER_CHECK_SOCKET")
    if bool(control) != bool(check) or control and control == check:
        raise ValueError("Нужны отдельные сокеты управления и проверки.")
    manager = OwnerLogin(provider, Path(check), leases) if check else None

    @contextmanager
    def credential(profile: Profile) -> Iterator[None]:
        """Отзывает управляемую сессию при запросе повторного входа под той же блокировкой."""
        with profile.lock():
            try:
                yield
            except LoginRequired:
                if manager:
                    profile.revoke()
                raise

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        """Отслеживает отзыв профиля и закрывает браузеры при остановке драйвера."""
        try:
            listener = manager.listen(Path(control)) if manager else nullcontext()
            async with listener, asyncio.TaskGroup() as tasks:
                expiry = tasks.create_task(manager.monitor()) if manager else None
                monitor = tasks.create_task(leases.monitor())
                try:
                    yield
                finally:
                    monitor.cancel()
                    if expiry:
                        expiry.cancel()
        finally:
            await leases.reap(shutdown=True)

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False, lifespan=lifespan)

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Проверяет процесс без подключения к банку."""
        return {"kind": provider, "status": "ok"}

    @app.post("/v2/scenario")
    async def scenario(request: Request) -> WireResult:
        """Отказывает при смене страницы, занятом профиле и запросе повторного входа."""
        body = await read_message(request)
        try:
            if body.keys() != {"origin", "scenario", "method", "request"}:
                raise ValueError
            command = DriverRequestV2.model_validate(body["request"])
            method = body["method"]
            if (
                body["origin"] != origin or body["scenario"] != command.tool_id
                or method not in ("execute", "get_status")
            ):
                raise ValueError

            def authorize() -> None:
                """Повторно проверяет актуальный каталог перед отправкой и возвратом ответа."""
                authorize_driver_tool(command, provider, key, catalog, method)

            authorize()
            action = provider_action(provider, command.tool_id, command.client_id, command.connection_id)
        except ValueError:
            raise HTTPException(403, "operation_not_allowed") from None
        rejected = WireResult(operation_id=command.operation_id, status="rejected", data={})
        uncertain = WireResult(operation_id=command.operation_id, status="uncertain", data={})
        if action not in {"accounts", "observe", "navigate", "prepare", "commit"}:
            return rejected
        fallback = uncertain if action == "commit" else rejected
        lease = None
        keep = False
        try:
            generation = None
            owner, connection = command.client_id, command.connection_id
            if manager:
                if action == "accounts" or (owner, connection) in manager.sessions:
                    return rejected
                generation = await manager.admission.check(owner, connection, 0)
                await manager.admission.check(owner, connection, generation, "use")

            async def submit() -> None:
                """Повторно проверяет поколение и каталог перед резервированием POST."""
                if manager:
                    await manager.admission.check(owner, connection, generation, "submit")
                authorize()

            await leases.reap()
            lease = leases.acquire(command.client_id, provider, command.connection_id)
            lease.busy = True
            profile = Profile(command.client_id, provider, command.connection_id)
            with credential(profile):
                if manager and (owner, connection) in manager.sessions:
                    return rejected
                state = profile.load()
                if manager and (profile.generation != generation or lease.generation not in (None, generation)):
                    return fallback
                lease.generation = generation
                if not isinstance(state, dict) or lease.expired():
                    return fallback
                lease.bind(profile)
                remaining = min(8, profile.expires_at - time.time(), lease.remaining())
                async with asyncio.timeout(remaining):
                    status = "succeeded"
                    if action == "commit":
                        record = profile.lookup(command.operation_id)
                        if method == "execute":
                            if record and record["intent"] != command.arguments["intent_digest_value"]:
                                return rejected
                            if record is None:
                                if lease.page is None:
                                    return rejected
                                fallback = rejected
                                state = await commit(lease, command.arguments, command.operation_id, submit)
                                if manager:
                                    state = session_state(state, provider)
                                profile.save(state)
                                lease.bind(profile)
                                record = profile.lookup(command.operation_id)
                        if not record:
                            return uncertain
                        await lease.resources.aclose()
                        await open_page(lease, state, history=True)
                        status, data = await get_status(lease, record)
                        updated = state
                    elif action == "accounts":
                        data, updated = await visit(provider, state)
                    else:
                        if lease.page is None:
                            if action != "observe":
                                return rejected
                            await open_page(lease, state)
                        if action == "prepare":
                            data, updated = await prepare(lease, command.arguments), state
                        else:
                            data, updated = await interact(lease, command.arguments if action == "navigate" else None)
                    if status == "succeeded":
                        validate_payload(provider_schemas(provider, action)[2], data)
                    if manager:
                        await manager.admission.check(owner, connection, generation, "return")
                    authorize()
                    if lease.expired() or lease.refused:
                        return uncertain if action == "commit" else rejected
                    if action != "commit":
                        profile.save(session_state(updated, provider) if manager else updated)
                        lease.bind(profile)
                        lease.touched_at = time.monotonic()
                        keep = action != "accounts"
            return WireResult(operation_id=command.operation_id, status=status, data=data)
        except (BankUnavailable, OSError, ValueError, TimeoutError):
            return uncertain if lease and lease.dispatched else fallback
        finally:
            if lease is not None:
                if not keep:
                    await leases.release(lease)
                lease.busy = False

    return app


def main() -> None:
    """Читает только публичный ключ, каталог и путь локального сокета."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provider", choices=BANK_PROVIDERS)
    provider = parser.parse_args().provider
    app = create_app(
        provider, os.environ["AGENT_RUNTIME_CONNECTOR_KEY"],
        Path(os.getenv("CONNECTOR_CATALOG", "/app/catalog/catalog.json")),
    )
    serve(app, Path(os.getenv("CONNECTOR_SOCKET", f"/app/drivers/{provider}.sock")))


if __name__ == "__main__":
    main()
