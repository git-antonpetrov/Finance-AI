"""Открывает исполнение демонстрационного контракта только через закрытый сокет песочницы."""

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request

from src.common.wire.connector import DriverRequestV2, WireResult
from ..service import authorize_driver, read_message, serve
from .simulation import simulate


def create_app(key: str, catalog: Path) -> FastAPI:
    """Принимает только команду чтения из действующего каталога песочницы."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Проверяет процесс без выполнения контракта."""
        return {"kind": "digital_demo", "status": "ok"}

    @app.post("/v2/execute")
    async def execute(request: Request) -> WireResult:
        """Выполняет один воспроизводимый прогон без чтения реальных счетов или часов для сценария."""
        try:
            command = DriverRequestV2.model_validate(await read_message(request))
            authorize_driver(command, "digital_demo", key, catalog)
        except ValueError:
            raise HTTPException(403, "operation_not_allowed") from None
        try:
            data = simulate(command.arguments)
        except ValueError:
            return WireResult(operation_id=command.operation_id, status="rejected", data={})
        return WireResult(operation_id=command.operation_id, status="succeeded", data=data)

    return app


def main() -> None:
    """Запускает сервис без сетевого слушателя."""
    app = create_app(
        os.environ["AGENT_RUNTIME_CONNECTOR_KEY"], Path(os.getenv("CONNECTOR_CATALOG", "/app/catalog/catalog.json")),
    )
    serve(app, Path(os.getenv("CONNECTOR_SOCKET", "/app/drivers/digital_demo.sock")))


if __name__ == "__main__":
    main()
