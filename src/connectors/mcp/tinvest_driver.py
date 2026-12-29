"""Запускает закрытый драйвер T-Invest MCP с раздельными токенами подключений."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import ssl
import stat

from fastapi import FastAPI, HTTPException, Request
import httpx

from src.common.wire.connector import (
    MAX_WIRE_BYTES, DeclaredToolV2, DriverRequestV2, VerifiedCatalog, WireResult, canonical_json, mcp_payload,
    provider_schemas, validate_payload, verify_driver,
)
from ..service import authorize_driver, authorize_driver_tool, read_catalog, read_message, serve
from .client import call_tool, execute, execution_session, list_tools, open_accounts
from .discovery import (
    ACCOUNT_FIELDS, ORDER_FIELDS, REQUEST_FIELDS, Inventory, Operation, account_scope, check_accounts, checked_payload,
    declarations, field_name,
)

_PROVIDER = "tinvest_mcp"
_MAX_ORDERS = 65_536


def token_name(owner: str, connection: str) -> str:
    """Формирует имя файла без пользовательских компонентов пути."""
    binding = canonical_json({"owner": owner, "connection": connection})
    return hashlib.sha256(binding).hexdigest() + ".token"


def _token(directory: Path, owner: str, connection: str) -> str:
    """Читает текущий токен без следования по ссылке и кеширования между вызовами."""
    path = directory / token_name(owner, connection)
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


async def discover(
    owner: str, connection: str, tokens: Path, context: ssl.SSLContext, *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Inventory:
    """Готовит снимок для проверки оператором без изменения подписанного каталога."""
    methods = await list_tools(_token(tokens, owner, connection), context, transport=transport)
    return declarations(owner, connection, methods)


def resolve_method(
    command: DriverRequestV2, key: str, catalog: Path, inventory: Inventory, method: str = "execute",
) -> tuple[str, Operation]:
    """Разрешает имя только по подписанному запросу и снимку текущей сессии T-Invest."""
    signed = authorize_driver_tool(command, _PROVIDER, key, catalog, method)
    return inventory.resolve(signed)


@dataclass
class _Order:
    """Хранит до перезапуска только привязку заявки и признаки отправки и завершения."""

    binding: tuple[str, str, str, str]
    account: str
    exchange_id: str | None = None
    cancelling: bool = False
    terminal: str | None = None
    busy: bool = False


def _companion(
    snapshot: VerifiedCatalog, inventory: Inventory, command: DriverRequestV2, name: str,
) -> DeclaredToolV2:
    """Требует отдельную подписанную схему вспомогательного метода того же подключения."""
    matches = [
        tool for tool in snapshot.catalog.tools
        if tool.enabled and tool.mcp_method and tool.mcp_method.name == name
        and tool.owners == [command.client_id] and tool.connection_id == command.connection_id
    ]
    if len(matches) != 1:
        raise ValueError("Не подтверждён вспомогательный метод MCP.")
    inventory.resolve(matches[0])
    return matches[0]


async def _accounts(
    client: httpx.AsyncClient, snapshot: VerifiedCatalog, inventory: Inventory, command: DriverRequestV2,
) -> dict:
    """Сверяет опубликованный список счетов либо использует встроенный контракт чтения."""
    name = "invest_list_accounts"
    args = {"status": "ACCOUNT_STATUS_OPEN"}
    if not any(
        tool.mcp_method and tool.mcp_method.name == name and tool.owners == [command.client_id]
        and tool.connection_id == command.connection_id for tool in snapshot.catalog.tools
    ):
        return await call_tool(client, name, args, 6)
    tool = _companion(snapshot, inventory, command, name)
    if "status" not in tool.input_schema["properties"]:
        args = {}
    checked_payload(tool, args, output=False)
    listing = await call_tool(client, name, args, 6)
    checked_payload(tool, listing, output=True)
    return listing


def _lookup_arguments(tool: DeclaredToolV2, order: _Order, reference: str) -> dict:
    """Выбирает биржевой номер либо ключ запроса, сохраняя область счёта."""
    args = {field_name(tool, ACCOUNT_FIELDS): order.account}
    props = tool.input_schema["properties"]
    if any(key in props for key in ORDER_FIELDS):
        args[field_name(tool, ORDER_FIELDS)] = order.exchange_id or reference
        for key in ("orderIdType", "order_id_type"):
            if key in props:
                args[key] = "ORDER_ID_TYPE_EXCHANGE" if order.exchange_id else "ORDER_ID_TYPE_REQUEST"
    else:
        args[field_name(tool, REQUEST_FIELDS)] = reference
    checked_payload(tool, args, output=False)
    return args


def _outcome(
    command: DriverRequestV2, original: DeclaredToolV2, order: _Order, method: str, data: dict,
) -> WireResult:
    """Сверяет ответ с заявкой и возвращает успех только по исходной закрытой схеме."""
    reference = command.operation_id
    exchange = None
    for key in REQUEST_FIELDS:
        if key in data and data[key] != reference:
            raise ValueError("Ключ ответа не соответствует заявке.")
    for key in ORDER_FIELDS:
        if key in data:
            if exchange is not None or not isinstance(data[key], str) or not 1 <= len(data[key]) <= 128:
                raise ValueError("Неоднозначный номер заявки.")
            exchange = data[key]
            if order.exchange_id not in (None, exchange):
                raise ValueError("Номер заявки не совпадает.")
    if method == "get_status" and not order.exchange_id and exchange != reference and not any(
        key in data for key in REQUEST_FIELDS
    ):
        raise ValueError("Не подтверждена связь с исходным запросом.")
    if exchange and method != "cancel":
        order.exchange_id = exchange
    states = [data[key] for key in ("executionReportStatus", "execution_report_status", "status") if key in data]
    state = states[0] if len(states) == 1 else None
    if method == "cancel" and state == "succeeded":
        status = "uncertain"
    elif state in ("EXECUTION_REPORT_STATUS_FILL", "filled", "succeeded"):
        status = "succeeded"
    elif state in ("EXECUTION_REPORT_STATUS_CANCELLED", "cancelled", "canceled"):
        status = "cancelled"
    elif state in ("EXECUTION_REPORT_STATUS_REJECTED", "rejected") and method != "cancel":
        status = "rejected"
    elif state in ("EXECUTION_REPORT_STATUS_NEW", "EXECUTION_REPORT_STATUS_PARTIALLYFILL", "pending", "new"):
        status = "pending"
    elif not states and method == "execute" and exchange:
        status = "pending"
    else:
        status = "uncertain"
    if order.terminal and status != order.terminal:
        raise ValueError("Исход заявки изменился.")
    result = {}
    if status == "succeeded":
        wrapped = mcp_payload(data, restore=False)
        result = {key: value for key, value in wrapped.items() if key in original.output_schema["properties"]}
        validate_payload(original.output_schema, result)
    if status in ("succeeded", "cancelled", "rejected"):
        order.terminal = status
    return WireResult(operation_id=reference, status=status, data=result)


async def _dynamic(
    client: httpx.AsyncClient, methods: dict, command: DriverRequestV2, method: str,
    key: str, catalog: Path, orders: dict[str, _Order],
) -> WireResult:
    """Привязывает отправку к снимку и резервирует её до первого сетевого ожидания записи."""
    inventory = declarations(command.client_id, command.connection_id, methods)
    _, snapshot = read_catalog(catalog, "mcp", key)
    original = verify_driver(snapshot, command, method)
    name, operation = inventory.resolve(original)
    if operation == "cancel" or (method != "execute" and operation != "order"):
        raise ValueError("Отмена допустима только для исходной заявки.")
    reference = command.operation_id
    binding = (command.client_id, command.connection_id, command.digest, command.tool_id)
    tool = original
    args = mcp_payload(command.arguments, restore=True)
    order = None
    if method == "execute":
        account = account_scope(original, args)
        if operation == "order":
            order = _Order(binding, account)
            field = field_name(original, ORDER_FIELDS + REQUEST_FIELDS)
            if args.get(field, reference) != reference:
                raise ValueError("Ключ отправки не совпадает.")
            args[field] = reference
            checked_payload(original, args, output=False)
            status_tool = _companion(snapshot, inventory, command, "invest_get_order_state")
            _lookup_arguments(status_tool, order, reference)
            if original.supports_cancel:
                cancel_tool = _companion(snapshot, inventory, command, "invest_cancel_order")
                _lookup_arguments(cancel_tool, order, reference)
    else:
        order = orders.get(reference)
        if order is None or order.binding != binding:
            raise ValueError("Нет исходной заявки.")
        account = order.account
        name = "invest_cancel_order" if method == "cancel" else "invest_get_order_state"
        tool = _companion(snapshot, inventory, command, name)
    if account is not None:
        if "invest_list_accounts" not in methods:
            raise ValueError("Нельзя проверить счёт.")
        listing = await _accounts(client, snapshot, inventory, command)
        if account not in open_accounts(listing):
            raise ValueError("Счёт недоступен.")
    resolve_method(command, key, catalog, inventory, method)
    if order is None:
        data = await call_tool(client, name, args, 7)
        check_accounts(data, account)
        return WireResult(operation_id=reference, status="succeeded", data=checked_payload(tool, data, output=True))

    # Между проверкой и резервированием в единственном цикле событий нет точки переключения.
    if method == "execute":
        if reference in orders or len(orders) >= _MAX_ORDERS:
            raise ValueError("Отправка не разрешена.")
        orders[reference] = order
    if order.busy or (method == "cancel" and (order.cancelling or order.terminal)):
        raise ValueError("Заявка недоступна для операции.")
    if method != "execute":
        args = _lookup_arguments(tool, order, reference)
    if method == "cancel":
        if not order.exchange_id and any(key in args for key in ORDER_FIELDS) and not (
            "orderIdType" in args or "order_id_type" in args
        ):
            raise ValueError("Сначала нужна сверка биржевого номера.")
        order.cancelling = True
    order.busy = True
    try:
        data = await call_tool(client, name, args, 7)
        checked_payload(tool, data, output=True)
        check_accounts(data, account)
        return _outcome(command, original, order, method, data)
    finally:
        order.busy = False


def _command(body: dict) -> tuple[str, DriverRequestV2]:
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
        not isinstance(meta, dict) or meta.keys() != {"method", "request"}
        or meta["method"] not in ("execute", "cancel", "get_status")
        or not isinstance(meta["request"], dict) or "arguments" in meta["request"]
    ):
        raise ValueError("Некорректный контекст MCP.")
    command = DriverRequestV2.model_validate({**meta["request"], "arguments": params["arguments"]})
    if command.operation_id != body["id"] or command.tool_id != params["name"]:
        raise ValueError("Идентификаторы MCP не совпадают.")
    return meta["method"], command


def create_app(
    key: str, catalog: Path, tokens: Path, context: ssl.SSLContext, *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Отделяет внутренний конверт от разрешённых входных и выходных данных T-Invest."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    orders: dict[str, _Order] = {}

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Проверяет процесс без обращения к брокеру."""
        return {"kind": _PROVIDER, "status": "ok"}

    @app.post("/mcp")
    async def call(request: Request) -> dict:
        """Отказывает до отправки при несовпадении снимка или отсутствии секретного файла."""
        try:
            method, command = _command(await read_message(request))
            signed = authorize_driver_tool(command, _PROVIDER, key, catalog, method)
            if signed.mcp_method is None:
                action = authorize_driver(command, _PROVIDER, key, catalog)
            token = _token(tokens, command.client_id, command.connection_id)
        except (ValueError, OSError):
            raise HTTPException(403, "operation_not_allowed") from None
        try:
            if signed.mcp_method is None:
                data = await execute(action, command.arguments, token, context, transport=transport)
                validate_payload(provider_schemas(_PROVIDER, action)[2], data)
                result = WireResult(operation_id=command.operation_id, status="succeeded", data=data)
            else:
                async with execution_session(token, context, transport) as (client, methods):
                    result = await _dynamic(client, methods, command, method, key, catalog, orders)
            response = {
                "jsonrpc": "2.0", "id": command.operation_id, "result": {"structuredContent": result.model_dump()},
            }
            if len(canonical_json(response)) <= MAX_WIRE_BYTES:
                return response
        except (ValueError, OSError, httpx.HTTPError, RecursionError):
            pass
        result = WireResult(operation_id=command.operation_id, status="uncertain", data={})
        return {"jsonrpc": "2.0", "id": command.operation_id, "result": {"structuredContent": result.model_dump()}}

    return app


def main() -> None:
    """Добавляет доверенные сертификаты только в контекст клиента T-Invest."""
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--discover", nargs=2, metavar=("OWNER", "CONNECTION"))
    options.add_argument("--token-name", nargs=2, metavar=("OWNER", "CONNECTION"))
    args = parser.parse_args()
    if args.token_name:
        print(token_name(*args.token_name))
        return
    context = ssl.create_default_context()
    if bundle := os.environ.get("TINVEST_CA_FILE"):
        context.load_verify_locations(cafile=bundle)
    tokens = Path(os.getenv("TINVEST_TOKEN_DIR", "/app/tokens"))
    if args.discover:
        inventory = asyncio.run(discover(*args.discover, tokens, context))
        print(canonical_json(inventory.model_dump()).decode())
        return
    app = create_app(
        os.environ["AGENT_RUNTIME_CONNECTOR_KEY"], Path(os.getenv("CONNECTOR_CATALOG", "/app/catalog/catalog.json")),
        tokens, context,
    )
    serve(app, Path(os.getenv("CONNECTOR_SOCKET", "/app/run/tinvest_mcp.sock")))


if __name__ == "__main__":
    main()
