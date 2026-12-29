"""Выполняет подписанный сценарий чтения счетов одного банка через закрытый UDS."""

import argparse
import asyncio
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request

from src.common.wire.connector import BANK_PROVIDERS, DriverRequestV2, WireResult, provider_schemas, validate_payload
from ..service import authorize_driver, read_message, serve
from .banks import ORIGINS, BankUnavailable, visit
from .profiles import Profile


def create_app(provider: str, key: str, catalog: Path) -> FastAPI:
    """Закрепляет драйвер за одним источником и проверяет полномочия до открытия профиля."""
    origin = ORIGINS[provider]
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    busy = asyncio.Lock()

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
            if body["origin"] != origin or body["scenario"] != command.tool_id or body["method"] != "execute":
                raise ValueError
            action = authorize_driver(command, provider, key, catalog)
        except ValueError:
            raise HTTPException(403, "operation_not_allowed") from None
        rejected = WireResult(operation_id=command.operation_id, status="rejected", data={})
        if busy.locked():
            return rejected
        try:
            async with busy, asyncio.timeout(8):
                profile = Profile(command.client_id, provider, command.connection_id)
                with profile.lock():
                    state = profile.load()
                    if not isinstance(state, dict):
                        return rejected
                    data, updated = await visit(provider, state)
                    validate_payload(provider_schemas(provider, action)[2], data)
                    authorize_driver(command, provider, key, catalog)
                    profile.save(updated)
            return WireResult(operation_id=command.operation_id, status="succeeded", data=data)
        except (BankUnavailable, OSError, ValueError):
            return rejected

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
