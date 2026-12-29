"""Выполняет ограниченные по времени вызовы T-Invest MCP без повторной отправки."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import re
import ssl

import httpx

from src.common.wire.connector import MAX_WIRE_BYTES, canonical_json, decode_json

MAX_PAGES = 4
DISCOVERY_SECONDS = 3.0
EXECUTION_SECONDS = 7.5
_URL = "https://invest-public-api.tbank.ru/mcp"
_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
_ACCOUNTS = "invest_list_accounts"
_PORTFOLIO = "invest_get_portfolio"


async def _chunks(response: httpx.Response) -> AsyncIterator[bytes]:
    """Ограничивает размер всего ответа, включая служебные события SSE."""
    size = 0
    async for chunk in response.aiter_raw():
        size += len(chunk)
        if size > MAX_WIRE_BYTES:
            raise ValueError("Превышен размер ответа MCP.")
        yield chunk


async def _messages(response: httpx.Response) -> AsyncIterator[dict]:
    """Не ждёт закрытия потока SSE после получения результата текущего вызова."""
    media = response.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media == "application/json":
        yield decode_json(b"".join([chunk async for chunk in _chunks(response)]))
        return
    if media != "text/event-stream":
        raise ValueError("Неподдерживаемый формат MCP.")
    pending = bytearray()
    data = []
    async for chunk in _chunks(response):
        pending.extend(chunk)
        while (end := pending.find(b"\n")) >= 0:
            line = bytes(pending[:end]).removesuffix(b"\r")
            del pending[:end + 1]
            if line.startswith(b"data:"):
                data.append(line[5:].lstrip(b" "))
            elif not line and data:
                payload = b"\n".join(data)
                data.clear()
                if payload:
                    yield decode_json(payload)


async def _rpc(client: httpx.AsyncClient, method: str, params: dict, rpc_id: int | None) -> dict:
    """Связывает ответ с запросом и сохраняет идентификатор сессии только до конца чтения."""
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    if rpc_id is not None:
        body["id"] = rpc_id
    payload = canonical_json(body)
    if len(payload) > MAX_WIRE_BYTES:
        raise ValueError("Превышен размер команды MCP.")
    async with client.stream("POST", _URL, content=payload, headers={"Content-Type": "application/json"}) as response:
        if response.headers.get("content-encoding", "identity").lower() != "identity":
            raise ValueError("Сжатие MCP не разрешено.")
        if rpc_id is None and response.status_code == 202:
            return {}
        if rpc_id is None or response.status_code != 200:
            raise ValueError("Сервер MCP не принял запрос.")
        if method == "initialize" and "mcp-session-id" in response.headers:
            session = response.headers["mcp-session-id"]
            if not re.fullmatch(r"[!-~]{1,512}", session):
                raise ValueError("Некорректная сессия MCP.")
            client.headers["MCP-Session-Id"] = session
        async for message in _messages(response):
            if message.get("jsonrpc") != "2.0":
                raise ValueError("Неизвестная версия JSON-RPC.")
            if "id" not in message and isinstance(message.get("method"), str):
                if message["method"] == "notifications/tools/list_changed":
                    raise ValueError("Список методов изменился в ходе вызова.")
                continue
            if (
                type(message.get("id")) is not int or message["id"] != rpc_id or "error" in message
                or "method" in message or not isinstance(message.get("result"), dict)
            ):
                raise ValueError("Вызов MCP не подтверждён.")
            return message["result"]
    raise ValueError("Нет результата MCP.")


async def _list_tools(client: httpx.AsyncClient) -> dict[str, dict]:
    """Собирает все страницы без повторов имён и курсоров либо отклоняет снимок целиком."""
    params = {}
    cursors = set()
    methods = {}
    size = 0
    for page in range(MAX_PAGES):
        result = await _rpc(client, "tools/list", params, 2 + page)
        size += len(canonical_json(result))
        tools = result.get("tools")
        if size > MAX_WIRE_BYTES or not isinstance(tools, list) or len(methods) + len(tools) > 256:
            raise ValueError("Некорректный размер списка MCP.")
        for tool in tools:
            name = tool.get("name") if isinstance(tool, dict) else None
            if not isinstance(name, str) or not name or name in methods:
                raise ValueError("Неоднозначное имя инструмента MCP.")
            methods[name] = tool
        if "nextCursor" not in result:
            return methods
        cursor = result["nextCursor"]
        if not isinstance(cursor, str) or not 0 < len(cursor) <= 1024 or cursor in cursors:
            raise ValueError("Некорректный курсор MCP.")
        cursors.add(cursor)
        params = {"cursor": cursor}
    raise ValueError("Слишком много страниц MCP.")


async def call_tool(client: httpx.AsyncClient, name: str, arguments: dict, rpc_id: int) -> dict:
    """Принимает только структурированный результат, исключая инструкции и текст провайдера."""
    result = await _rpc(client, "tools/call", {"name": name, "arguments": arguments}, rpc_id)
    if result.get("isError", False) is not False or not isinstance(result.get("structuredContent"), dict):
        raise ValueError("Некорректный результат T-Invest.")
    return result["structuredContent"]


async def _initialize(client: httpx.AsyncClient) -> None:
    """Согласует версию протокола до просмотра методов."""
    result = await _rpc(client, "initialize", {
        "protocolVersion": _VERSIONS[0], "capabilities": {}, "clientInfo": {"name": "finance-ai", "version": "1"},
    }, 1)
    version = result.get("protocolVersion")
    if version not in _VERSIONS:
        raise ValueError("Несовместимая версия MCP.")
    client.headers["MCP-Protocol-Version"] = version
    await _rpc(client, "notifications/initialized", {}, None)


def open_accounts(listing: dict) -> list[str]:
    """Выбирает только открытые брокерские счета текущего подключения."""
    rows = listing.get("accounts")
    if not isinstance(rows, list):
        raise ValueError("Некорректный список счетов.")
    accounts = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Некорректное описание счёта.")
        if row.get("status") != "ACCOUNT_STATUS_OPEN" or "money" in row:
            continue
        account = row.get("id")
        if not isinstance(account, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", account):
            raise ValueError("Некорректный идентификатор счёта.")
        accounts.append(account)
    return accounts


async def _read(client: httpx.AsyncClient, action: str, arguments: dict) -> dict:
    """Проверяет принадлежность счёта перед запросом портфеля с тем же токеном."""
    accounts = open_accounts(await call_tool(client, _ACCOUNTS, {"status": "ACCOUNT_STATUS_OPEN"}, 6))
    if action == "accounts":
        return {"accounts": [{"account_id": account} for account in accounts]}
    if action != "portfolio" or arguments.get("account_id") not in accounts:
        raise ValueError("Портфель недоступен.")
    portfolio = await call_tool(client, _PORTFOLIO, {"accountId": arguments["account_id"], "responseView": ["BASE"]}, 7)
    total = portfolio.get("totalAmountPortfolio")
    if not isinstance(total, dict):
        raise ValueError("Нет стоимости портфеля.")
    value, currency = total.get("value"), total.get("currency")
    if (
        not isinstance(value, str) or not re.fullmatch(r"-?[0-9]{1,18}(?:\.[0-9]{1,9})?", value)
        or not isinstance(currency, str) or not re.fullmatch("[A-Za-z]{3}", currency)
    ):
        raise ValueError("Некорректная стоимость портфеля.")
    return {"total": value, "currency": currency.upper()}


@asynccontextmanager
async def _session(
    token: str, context: ssl.SSLContext, transport: httpx.AsyncBaseTransport | None,
) -> AsyncIterator[httpx.AsyncClient]:
    """Закрывает сессию без перенаправлений и повторов в пределах оставшегося времени."""
    headers = {
        "Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream",
        "Accept-Encoding": "identity",
    }
    async with httpx.AsyncClient(
        headers=headers, timeout=6, follow_redirects=False, trust_env=False, verify=context, transport=transport,
    ) as client:
        try:
            yield client
        finally:
            if "MCP-Session-Id" in client.headers and not asyncio.current_task().cancelling():
                try:
                    async with asyncio.timeout(0.5), client.stream("DELETE", _URL):
                        pass
                except (httpx.HTTPError, TimeoutError):
                    pass


async def list_tools(
    token: str, context: ssl.SSLContext, *, transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, dict]:
    """Ограничивает установку сессии, все страницы и завершение общим сроком в три секунды."""
    async with asyncio.timeout(DISCOVERY_SECONDS), _session(token, context, transport) as client:
        await _initialize(client)
        return await _list_tools(client)


@asynccontextmanager
async def execution_session(
    token: str, context: ssl.SSLContext, transport: httpx.AsyncBaseTransport | None,
) -> AsyncIterator[tuple[httpx.AsyncClient, dict[str, dict]]]:
    """Ограничивает общим сроком обнаружение, проверку счёта и вызов в одной сессии."""
    async with asyncio.timeout(EXECUTION_SECONDS), _session(token, context, transport) as client:
        async with asyncio.timeout(DISCOVERY_SECONDS):
            await _initialize(client)
            methods = await _list_tools(client)
        yield client, methods


async def execute(
    action: str, arguments: dict, token: str, context: ssl.SSLContext, *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict:
    """Допускает только встроенное чтение после сверки методов в той же сессии."""
    required = {"accounts": {_ACCOUNTS}, "portfolio": {_ACCOUNTS, _PORTFOLIO}}.get(action)
    if not required:
        raise ValueError("Неизвестное действие T-Invest.")
    async with execution_session(token, context, transport) as (client, methods):
        if not required.issubset(methods):
            raise ValueError("Недоступен обязательный инструмент T-Invest.")
        return await _read(client, action, arguments)
