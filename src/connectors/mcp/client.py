"""Читает только открытые брокерские счета и стоимость портфеля через T-Invest MCP."""

import asyncio
from collections.abc import AsyncIterator
import re
import ssl

import httpx

from src.common.wire.connector import MAX_WIRE_BYTES, decode_json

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
    async with client.stream("POST", _URL, json=body) as response:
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
                continue
            if (
                type(message.get("id")) is not int or message["id"] != rpc_id or "error" in message
                or "method" in message or not isinstance(message.get("result"), dict)
            ):
                raise ValueError("Вызов MCP не подтверждён.")
            return message["result"]
    raise ValueError("Нет результата MCP.")


async def _discover(client: httpx.AsyncClient, required: set[str]) -> None:
    """Сверяет доступность фиксированного набора методов без импорта внешних описаний."""
    params = {}
    for page in range(4):
        result = await _rpc(client, "tools/list", params, 2 + page)
        tools = result.get("tools")
        if not isinstance(tools, list):
            break
        for tool in tools:
            if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                required.discard(tool["name"])
        if not required:
            return
        cursor = result.get("nextCursor")
        if not isinstance(cursor, str) or not 0 < len(cursor) <= 1024:
            break
        params = {"cursor": cursor}
    raise ValueError("Недоступен обязательный инструмент T-Invest.")


async def _call(client: httpx.AsyncClient, name: str, arguments: dict, rpc_id: int) -> dict:
    """Принимает только структурированный результат, исключая инструкции и текст провайдера."""
    result = await _rpc(client, "tools/call", {"name": name, "arguments": arguments}, rpc_id)
    if result.get("isError", False) is not False or not isinstance(result.get("structuredContent"), dict):
        raise ValueError("Некорректный результат T-Invest.")
    return result["structuredContent"]


async def _read(client: httpx.AsyncClient, action: str, arguments: dict) -> dict:
    """Проверяет принадлежность счёта перед запросом портфеля с тем же токеном."""
    result = await _rpc(client, "initialize", {
        "protocolVersion": _VERSIONS[0], "capabilities": {}, "clientInfo": {"name": "finance-ai", "version": "1"},
    }, 1)
    version = result.get("protocolVersion")
    if version not in _VERSIONS:
        raise ValueError("Несовместимая версия MCP.")
    client.headers["MCP-Protocol-Version"] = version
    await _rpc(client, "notifications/initialized", {}, None)
    await _discover(client, {_ACCOUNTS, _PORTFOLIO} if action == "portfolio" else {_ACCOUNTS})
    listing = await _call(client, _ACCOUNTS, {"status": "ACCOUNT_STATUS_OPEN"}, 6)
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
    if action == "accounts":
        return {"accounts": [{"account_id": account} for account in accounts]}
    if action != "portfolio" or arguments.get("account_id") not in accounts:
        raise ValueError("Портфель недоступен.")
    portfolio = await _call(client, _PORTFOLIO, {"accountId": arguments["account_id"], "responseView": ["BASE"]}, 7)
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


async def execute(
    action: str, arguments: dict, token: str, context: ssl.SSLContext, *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict:
    """Ограничивает весь обмен одной сессией и общим сроком без перенаправлений и повторов."""
    headers = {
        "Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream",
        "Accept-Encoding": "identity",
    }
    async with asyncio.timeout(7.5), httpx.AsyncClient(
        headers=headers, timeout=6, follow_redirects=False, trust_env=False, verify=context, transport=transport,
    ) as client:
        try:
            return await _read(client, action, arguments)
        finally:
            if "MCP-Session-Id" in client.headers:
                try:
                    async with asyncio.timeout(0.5), client.stream("DELETE", _URL):
                        pass
                except (httpx.HTTPError, TimeoutError):
                    pass
