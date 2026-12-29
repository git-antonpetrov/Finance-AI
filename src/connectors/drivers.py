"""Преобразует разрешённый вызов в протокол локального исполнителя выбранного типа.

Драйвер сопоставляет утверждённый tool_id со своим списком допустимых операций.
Его Unix-сокет задаётся подписанным provider_id в томе канала или конкретного поставщика.
Ни пользователь, ни модель не управляют адресом, методом RPC или сценарием.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import re
import stat
from typing import Any

import httpx

from src.common.wire.connector import (
    BANK_PROVIDERS, MAX_WIRE_BYTES, PROVIDER_KINDS, DriverRequestV2, WireRequest, WireResult, canonical_json,
    VerifiedCatalog, decode_json, provider_action, provider_schemas, validate_payload, validate_result, verify_driver,
)


def browser_origins(setting: str) -> dict[str, str]:
    """Проверяет локальный список HTTPS-источников без путей, параметров и учётных данных."""
    origins = decode_json((setting or "{}").encode())
    for origin in origins.values():
        if not isinstance(origin, str) or not re.fullmatch(
            r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", origin
        ):
            raise ValueError("Некорректный источник браузерного сценария.")
    return origins


def driver_envelope(
    kind: str, method: str, request: WireRequest | DriverRequestV2, origins: dict[str, str],
    *, snapshot: VerifiedCatalog | None = None,
) -> tuple[str, dict[str, Any]]:
    """Формирует команду без подстановки аргументов в пути, имена методов и источники."""
    if type(request) not in (WireRequest, DriverRequestV2):
        raise ValueError("Драйвер принимает только очищенную команду.")
    data = request.model_dump()
    version = "v2" if isinstance(request, DriverRequestV2) else "v1"
    if kind == "sandbox" or request.provider_id in PROVIDER_KINDS:
        if PROVIDER_KINDS.get(request.provider_id) != kind or not isinstance(request, DriverRequestV2):
            raise ValueError("Поставщик требует протокол v2.")
        action = provider_action(request.provider_id, request.tool_id, request.client_id, request.connection_id)
        if snapshot is not None:
            verify_driver(snapshot, request, method)
        else:
            if request.mode != "read" or method != "execute" or action not in {"accounts", "portfolio", "simulate"}:
                raise ValueError("Для действия требуется проверенная привязка.")
            _, inputs, _ = provider_schemas(request.provider_id, action)
            validate_payload(inputs, request.arguments)
        if kind == "sandbox":
            return "/v2/execute", data
    if kind == "api":
        if isinstance(request, DriverRequestV2) and request.provider_id in {"rag", "tavily"}:
            # Встроенный драйвер повторно сверяет конверт чтения с каталогом на общем маршруте.
            if request.mode != "read" or method != "execute":
                raise ValueError("Драйвер знаний допускает только чтение.")
            data["authorization"] = {"mode": data.pop("mode")}
            return "/v1/execute", data
        return f"/{version}/{method}", data
    if kind == "mcp":
        # Промежуточный драйвер отличает сверку и отмену от исполнения по _meta.method.
        # Внешнему MCP передаётся только подготовленный вызов разрешённого инструмента.
        args = data.pop("arguments")
        return "/mcp", {
            "jsonrpc": "2.0", "id": request.operation_id, "method": "tools/call",
            "params": {"name": request.tool_id, "arguments": args, "_meta": {"method": method, "request": data}},
        }
    if kind == "browser" and request.provider_id in origins:
        return f"/{version}/scenario", {
            "origin": origins[request.provider_id], "scenario": request.tool_id, "method": method, "request": data,
        }
    raise ValueError("Для такого провайдера нет разрешённого сценария.")


def parse_response(raw: bytes, kind: str, operation_id: str) -> WireResult:
    """Проверяет корреляцию и принимает только структурированные данные локального драйвера."""
    body = decode_json(raw)
    if kind == "mcp":
        result = body.get("result")
        if (
            body.get("jsonrpc") != "2.0" or body.get("id") != operation_id or "error" in body
            or not isinstance(result, dict) or result.get("isError", False) is not False
        ):
            raise ValueError("Драйвер не подтвердил исход вызова.")
        body = result.get("structuredContent")
    outcome = WireResult.model_validate(body)
    if outcome.operation_id != operation_id or (outcome.status != "succeeded" and outcome.data):
        raise ValueError("Ответ не соответствует вызову.")
    return outcome


async def call_driver(
    directory: Path, kind: str, method: str, request: WireRequest | DriverRequestV2, origins: dict[str, str],
    *, snapshot: VerifiedCatalog | None = None,
) -> WireResult:
    """Обращается к закрытому сокету без перенаправлений, автоматического повтора и распаковки."""
    if (
        (kind == "api" and request.provider_id in {"rag", "tavily"})
        or (kind == "browser" and request.provider_id in BANK_PROVIDERS)
    ):
        directory = directory.parent / request.provider_id
    address = directory / f"{request.provider_id}.sock"
    info = address.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Небезопасный сокет исполнителя.")
    path, message = driver_envelope(kind, method, request, origins, snapshot=snapshot)
    body = canonical_json(message)
    if len(body) > MAX_WIRE_BYTES:
        raise ValueError("Превышен размер запроса к драйверу.")
    transport = httpx.AsyncHTTPTransport(uds=str(address), retries=0)
    async with asyncio.timeout(10), httpx.AsyncClient(transport=transport, trust_env=False, timeout=10) as client:
        async with client.stream(
            "POST", "http://localhost" + path, content=body,
            headers={"Content-Type": "application/json", "Accept-Encoding": "identity"},
        ) as response:
            if response.status_code != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
                raise ValueError("Драйвер не вернул результат.")
            raw = bytearray()
            async for chunk in response.aiter_raw():
                if len(raw) + len(chunk) > MAX_WIRE_BYTES:
                    raise ValueError("Превышен размер ответа исполнителя.")
                raw.extend(chunk)
            result = parse_response(bytes(raw), kind, request.operation_id)
            if snapshot is not None:
                validate_result(verify_driver(snapshot, request, method), request, result)
            return result
