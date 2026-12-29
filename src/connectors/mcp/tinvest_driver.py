"""Запускает закрытый драйвер T-Invest MCP с раздельными токенами подключений."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import ssl
import stat

from fastapi import FastAPI, HTTPException, Request
import httpx

from src.common.wire.connector import DriverRequestV2, WireResult, canonical_json, provider_schemas, validate_payload
from ..service import authorize_driver, read_message, serve
from .client import execute

_PROVIDER = "tinvest_mcp"


def token_name(owner: str, connection: str) -> str:
    """Формирует имя файла без пользовательских компонентов пути."""
    binding = canonical_json({"owner": owner, "connection": connection})
    return hashlib.sha256(binding).hexdigest() + ".token"


def _token(directory: Path, command: DriverRequestV2) -> str:
    """Читает текущий токен без следования по ссылке и кеширования между вызовами."""
    path = directory / token_name(command.client_id, command.connection_id)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or info.st_nlink != 1
        ):
            raise ValueError("Небезопасный файл токена.")
        token = stream.read(4097)
    if len(token) > 4096 or not re.fullmatch(rb"[A-Za-z0-9._~+/-]+=*(?:\r?\n)?", token):
        raise ValueError("Неверный формат токена.")
    return token.strip().decode("ascii")


def _command(body: dict) -> DriverRequestV2:
    """Сверяет метод, идентификаторы и очищенную внутреннюю команду JSON-RPC."""
    params = body.get("params")
    if (
        body.keys() != {"jsonrpc", "id", "method", "params"} or body["jsonrpc"] != "2.0"
        or body["method"] != "tools/call" or not isinstance(params, dict)
        or params.keys() != {"name", "arguments", "_meta"}
    ):
        raise ValueError("Неизвестная команда MCP.")
    meta = params["_meta"]
    if (
        not isinstance(meta, dict) or meta.keys() != {"method", "request"} or meta["method"] != "execute"
        or not isinstance(meta["request"], dict) or "arguments" in meta["request"]
    ):
        raise ValueError("Некорректный контекст MCP.")
    command = DriverRequestV2.model_validate({**meta["request"], "arguments": params["arguments"]})
    if command.operation_id != body["id"] or command.tool_id != params["name"]:
        raise ValueError("Идентификаторы MCP не совпадают.")
    return command


def create_app(
    key: str, catalog: Path, tokens: Path, context: ssl.SSLContext, *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Отделяет внутренний конверт от разрешённых входных и выходных данных T-Invest."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Проверяет процесс без обращения к брокеру."""
        return {"kind": _PROVIDER, "status": "ok"}

    @app.post("/mcp")
    async def call(request: Request) -> dict:
        """Отказывает до отправки при несовпадении снимка или отсутствии секретного файла."""
        try:
            command = _command(await read_message(request))
            action = authorize_driver(command, _PROVIDER, key, catalog)
            token = _token(tokens, command)
        except (ValueError, OSError):
            raise HTTPException(403, "operation_not_allowed") from None
        try:
            data = await execute(action, command.arguments, token, context, transport=transport)
            validate_payload(provider_schemas(_PROVIDER, action)[2], data)
            result = WireResult(operation_id=command.operation_id, status="succeeded", data=data)
        except (ValueError, OSError, httpx.HTTPError):
            result = WireResult(operation_id=command.operation_id, status="uncertain", data={})
        return {"jsonrpc": "2.0", "id": command.operation_id, "result": {"structuredContent": result.model_dump()}}

    return app


def main() -> None:
    """Добавляет доверенные сертификаты только в контекст клиента T-Invest."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token-name", nargs=2, metavar=("OWNER", "CONNECTION"))
    args = parser.parse_args()
    if args.token_name:
        print(token_name(*args.token_name))
        return
    context = ssl.create_default_context()
    if bundle := os.environ.get("TINVEST_CA_FILE"):
        context.load_verify_locations(cafile=bundle)
    app = create_app(
        os.environ["AGENT_RUNTIME_CONNECTOR_KEY"], Path(os.getenv("CONNECTOR_CATALOG", "/app/catalog/catalog.json")),
        Path(os.getenv("TINVEST_TOKEN_DIR", "/app/tokens")), context,
    )
    serve(app, Path(os.getenv("CONNECTOR_SOCKET", "/app/run/tinvest_mcp.sock")))


if __name__ == "__main__":
    main()
