"""Готовит неподписанные объявления T-Invest по локальной политике эффектов."""

import re
from typing import Any, Literal

from pydantic import BaseModel

from src.common.wire.connector import (
    MAX_WIRE_BYTES, DeclaredToolV2, canonical_json, mcp_declaration, mcp_payload, validate_payload,
)

Operation = Literal["read", "order", "cancel", "status"]
_OPERATIONS: dict[str, Operation] = {
    "invest_list_accounts": "read",
    "invest_get_portfolio": "read",
    "invest_get_positions": "read",
    "invest_get_operations": "read",
    "invest_get_orders": "read",
    "invest_get_last_prices": "read",
    "invest_get_candles": "read",
    "invest_get_order_book": "read",
    "invest_find_instrument": "read",
    "invest_post_order": "order",
    "invest_cancel_order": "cancel",
    "invest_get_order_state": "status",
}
_SCOPED = {
    "invest_get_portfolio", "invest_get_positions", "invest_get_operations", "invest_get_orders",
    "invest_post_order", "invest_cancel_order", "invest_get_order_state",
}
ACCOUNT_FIELDS = ("accountId", "account_id")
ORDER_FIELDS = ("orderId", "order_id")
REQUEST_FIELDS = ("orderRequestId", "order_request_id", "idempotencyKey", "idempotency_key")
_METADATA = {"title", "description", "examples", "default", "$schema", "$comment"}


class Unsupported(BaseModel):
    """Отмечает причину исключения метода без копирования внешнего описания."""

    name: str
    reason: Literal["unknown_effect", "unsupported_schema", "invalid_name", "missing_status"]


class Inventory(BaseModel):
    """Отделяет кандидатов на подпись от отчёта об исключениях."""

    tools: list[DeclaredToolV2]
    unsupported: list[Unsupported]

    def resolve(self, signed: DeclaredToolV2) -> tuple[str, Operation]:
        """Сверяет подписанную привязку с текущими схемами и независимой классификацией."""
        for tool in self.tools:
            if tool.tool_id != signed.tool_id or tool.mcp_method is None:
                continue
            if (
                tool.mcp_method == signed.mcp_method and tool.effect == signed.effect
                and tool.owners == signed.owners and tool.connection_id == signed.connection_id
                and tool.input_schema == signed.input_schema and tool.output_schema == signed.output_schema
                and tool.supports_status == signed.supports_status and tool.supports_cancel == signed.supports_cancel
            ):
                name = tool.mcp_method.name
                return name, _OPERATIONS[name]
        raise ValueError("Привязка T-Invest не подтверждена.")


def field_name(tool: DeclaredToolV2, aliases: tuple[str, ...]) -> str:
    """Выбирает единственное поле исходной схемы без неявной подстановки псевдонимов."""
    properties = mcp_payload(dict.fromkeys(tool.input_schema["properties"]), restore=True)
    names = [name for name in aliases if name in properties]
    if len(names) != 1:
        raise ValueError("Неоднозначное поле привязки MCP.")
    return names[0]


def check_accounts(value: Any, account: str | None) -> None:
    """Отвергает вторую область доступа в том числе во вложенных объектах."""
    if isinstance(value, list):
        for item in value:
            check_accounts(item, account)
    elif isinstance(value, dict):
        for key, item in value.items():
            normalized = key.replace("_", "").lower()
            if normalized in {"accountid", "accountids", "brokeraccountid", "brokeraccountids"}:
                if account is None or key not in ACCOUNT_FIELDS or item != account:
                    raise ValueError("Счёт не соответствует запросу.")
            check_accounts(item, account)


def account_scope(tool: DeclaredToolV2, arguments: dict) -> str | None:
    """Требует явный счёт для клиентских данных и операций даже при необязательном поле схемы."""
    account = None
    if tool.mcp_method.name in _SCOPED or any(key in tool.input_schema["properties"] for key in ACCOUNT_FIELDS):
        account = arguments.get(field_name(tool, ACCOUNT_FIELDS))
        if not isinstance(account, str) or not account:
            raise ValueError("Не указан брокерский счёт.")
    check_accounts(arguments, account)
    return account


def checked_payload(tool: DeclaredToolV2, data: dict, *, output: bool) -> dict:
    """Проверяет типы и размер после экранирования служебных имён."""
    wrapped = mcp_payload(data, restore=False)
    validate_payload(tool.output_schema if output else tool.input_schema, wrapped)
    if len(canonical_json(wrapped)) > MAX_WIRE_BYTES:
        raise ValueError("Превышен размер данных MCP.")
    return wrapped


def _normalize(raw: dict, depth: int = 0) -> dict:
    """Закрывает объекты и ограничивает размеры, сохраняя проверяемые ограничения протокола."""
    if not isinstance(raw, dict) or depth > 6:
        raise ValueError("Некорректная схема MCP.")
    node = {key: value for key, value in raw.items() if key not in _METADATA}
    kind = node.get("type")
    if kind == "object":
        props = node.get("properties", {})
        if not isinstance(props, dict) or len(props) > 64 or type(node.get("additionalProperties", False)) is not bool:
            raise ValueError("Некорректные поля MCP.")
        node["properties"] = {key: _normalize(child, depth + 1) for key, child in props.items()}
        node["additionalProperties"] = False
        required = node.get("required", [])
        if not isinstance(required, list) or not all(isinstance(key, str) for key in required):
            raise ValueError("Некорректные обязательные поля MCP.")
        node["required"] = sorted(required)
    elif kind in ("array", "string"):
        if kind == "array":
            node["items"] = _normalize(node.get("items"), depth + 1)
            limit, cap = "maxItems", 1000
        else:
            limit, cap = "maxLength", 16_384
        if type(node.get(limit, cap)) is not int:
            raise ValueError("Некорректная граница MCP.")
        node[limit] = min(node.get(limit, cap), cap)
    return node


def declarations(owner: str, connection: str, methods: dict[str, dict]) -> Inventory:
    """Публикует только известные эффекты с двумя проверяемыми схемами и сверкой для записи."""
    unsupported = []
    candidates = {}
    for name, method in sorted(methods.items()):
        if name != method.get("name"):
            raise ValueError("Подменено имя метода MCP.")
        if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,128}", name):
            unsupported.append(Unsupported(name="<invalid>", reason="invalid_name"))
            continue
        operation = _OPERATIONS.get(name)
        if operation is None:
            unsupported.append(Unsupported(name=name, reason="unknown_effect"))
            continue
        write = operation in ("order", "cancel")
        try:
            candidates[name] = mcp_declaration(
                owner, connection, name, _normalize(method.get("inputSchema")), _normalize(method.get("outputSchema")),
                "write" if write else "read", f"Т-Инвестиции — {name}", supports_status=write,
            )
        except ValueError:
            unsupported.append(Unsupported(name=name, reason="unsupported_schema"))
    tools = []
    for name, tool in candidates.items():
        if tool.effect == "write" and "invest_get_order_state" not in candidates:
            unsupported.append(Unsupported(name=name, reason="missing_status"))
            continue
        if _OPERATIONS[name] == "order" and "invest_cancel_order" in candidates:
            tool = tool.model_copy(update={"supports_cancel": True})
        tools.append(tool)
    inventory = Inventory(tools=tools, unsupported=unsupported)
    if len(canonical_json(inventory.model_dump())) > MAX_WIRE_BYTES:
        raise ValueError("Превышен размер объявлений MCP.")
    return inventory
