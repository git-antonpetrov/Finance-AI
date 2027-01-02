"""Готовит неподписанный снимок v2 для проверки и последующей публикации оператором."""

import argparse
import os
from pathlib import Path
import sys
import time

from src.common.wire.connector import (
    BANK_PROVIDERS, MAX_WIRE_BYTES, PROVIDER_KINDS, CatalogV2, DeclaredToolV2, canonical_json, decode_json,
    mcp_declaration, provider_schemas, provider_tool_id,
)

_BANKS = {"sber_web": "СберБанк", "alfa_web": "Альфа-Банк", "vtb_web": "ВТБ", "tbank_web": "Т-Банк"}
_BROWSER_MANAGED = (
    ("observe", "Получить снимок страницы банка"),
    ("navigate", "Перейти к элементу страницы без проведения операции"),
    ("prepare", "Подготовить подтверждение операции в банке"),
)
_COMMIT = ("commit", "Выполнить подтверждённую операцию в банке")


def declarations(
    owner: str, provider: str, connection: str, *, action: str | None = None,
) -> list[DeclaredToolV2]:
    """Описывает прежний набор чтения или одно явно разрешённое действие подключения."""
    if provider in _BANKS:
        actions = {"accounts": f"{_BANKS[provider]} — посмотреть остатки на счетах"}
    elif provider == "tinvest_mcp":
        actions = {"accounts": "Т-Инвестиции — список счетов", "portfolio": "Т-Инвестиции — стоимость портфеля"}
    elif provider == "digital_demo":
        actions = {"simulate": "Смоделировать смарт-контракт цифрового рубля без реального перевода"}
    else:
        raise ValueError("Неизвестный поставщик.")
    if action is not None:
        if provider in _BANKS:
            actions.update({
                "observe": "Получить снимок страницы банка",
                "navigate": "Перейти к элементу страницы без проведения операции",
                "commit": "Выполнить подтверждённую операцию в банке",
            })
        elif provider == "digital_demo":
            actions["run_program"] = "Выполнить программу смарт-контракта в песочнице"
        if action not in actions:
            raise ValueError("Действие недоступно для этого поставщика.")
        actions = {action: actions[action]}
    tools = []
    for action, description in actions.items():
        domain, inputs, outputs = provider_schemas(provider, action)
        tools.append(DeclaredToolV2(
            tool_id=provider_tool_id(provider, action, owner, connection), domain=domain, version=1,
            description=description, effect="write" if action == "commit" else "read",
            supports_status=action == "commit", input_schema=inputs, output_schema=outputs,
            connection_id=connection, provider_id=provider, owners=[owner],
        ))
    return tools


def mapped_method(owner: str, connection: str, mapping: dict) -> DeclaredToolV2:
    """Принимает исходные схемы и классификацию без переопределения привязки оператора."""
    try:
        return mcp_declaration(owner, connection, **mapping)
    except TypeError:
        raise ValueError("Некорректное описание метода MCP.") from None


def live_commit_providers(raw: str | None = None) -> frozenset[str]:
    """Разбирает список квалифицированных банков и отвергает повторы и чужие идентификаторы."""
    text = os.environ.get("LIVE_COMMIT_PROVIDERS", "") if raw is None else raw
    if text == "":
        return frozenset()
    items = text.split(",")
    if any(item != item.strip() or not item for item in items) or len(items) != len(set(items)):
        raise ValueError("Некорректный список поставщиков записи.")
    allowed = frozenset(items)
    if not allowed <= set(BANK_PROVIDERS):
        raise ValueError("Некорректный список поставщиков записи.")
    return allowed


def writes_enabled(raw: str | None = None) -> bool:
    """Читает флаг записи и отвергает любое значение кроме true или false."""
    text = os.environ.get("AGENT_RUNTIME_CONNECTOR_WRITES", "false") if raw is None else raw
    flag = text.strip().lower()
    if flag not in {"true", "false"}:
        raise ValueError("AGENT_RUNTIME_CONNECTOR_WRITES принимает true или false.")
    return flag == "true"


def _declared(owner: str, provider: str, connection: str, action: str, description: str) -> DeclaredToolV2:
    """Собирает одно объявление управляемого пакета по закрытой схеме поставщика."""
    domain, inputs, outputs = provider_schemas(provider, action)
    return DeclaredToolV2(
        tool_id=provider_tool_id(provider, action, owner, connection), domain=domain, version=1,
        description=description, effect="write" if action == "commit" else "read",
        supports_status=action == "commit", input_schema=inputs, output_schema=outputs,
        connection_id=connection, provider_id=provider, owners=[owner],
    )


def managed_bundle(
    owner: str, provider: str, connection: str, *,
    commit_providers: frozenset[str] | None = None, writes: bool | None = None,
) -> list[DeclaredToolV2]:
    """Готовит управляемый набор наблюдения, подготовки и чтения без CLI-умолчаний accounts."""
    allowed = live_commit_providers() if commit_providers is None else commit_providers
    enabled = writes_enabled() if writes is None else writes
    if provider in _BANKS:
        actions = list(_BROWSER_MANAGED)
        if enabled and provider in allowed:
            actions.append(_COMMIT)
        return [_declared(owner, provider, connection, action, description) for action, description in actions]
    if provider == "tinvest_mcp":
        return declarations(owner, provider, connection)
    raise ValueError("Неизвестный поставщик.")


def managed_tools(
    bindings: list[tuple[str, str, str]], *,
    commit_providers: frozenset[str] | None = None, writes: bool | None = None,
) -> list[DeclaredToolV2]:
    """Собирает полный набор инструментов по упорядоченным привязкам владельцев."""
    tools = []
    for owner, provider, connection in bindings:
        tools.extend(managed_bundle(
            owner, provider, connection, commit_providers=commit_providers, writes=writes,
        ))
    return tools


def _read_mapping(path: str) -> dict:
    """Читает ровно одно ограниченное описание метода из файла оператора."""
    with Path(path).open("rb") as source:
        return decode_json(source.read(MAX_WIRE_BYTES + 1))


def main() -> None:
    """Собирает все привязки канала за один запуск, включая пустой снимок для отзыва."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=sorted(set(PROVIDER_KINDS.values())))
    parser.add_argument("--revision", type=int, required=True)
    parser.add_argument("--expires-at", type=int, required=True, help="Время окончания в Unix-секундах")
    parser.add_argument("--binding", nargs=3, action="append", default=[], metavar=("OWNER", "PROVIDER", "CONNECTION"))
    parser.add_argument("--action", nargs=4, action="append", default=[],
                        metavar=("OWNER", "PROVIDER", "CONNECTION", "ACTION"))
    parser.add_argument("--mcp-method", nargs=3, action="append", default=[], metavar=("OWNER", "CONNECTION", "JSON"))
    parser.add_argument("--revoke-all", action="store_true")
    args = parser.parse_args()
    if args.revoke_all == bool(args.binding or args.action or args.mcp_method):
        parser.error("Укажи привязки инструментов или отдельный отзыв всего каталога.")
    if args.expires_at <= time.time():
        parser.error("Нужен будущий срок окончания.")
    try:
        tools = [tool for binding in args.binding for tool in declarations(*binding)]
        for owner, provider, connection, action in args.action:
            tools.extend(declarations(owner, provider, connection, action=action))
        for owner, connection, path in args.mcp_method:
            tools.append(mapped_method(owner, connection, _read_mapping(path)))
        catalog = CatalogV2(
            protocol=2, kind=args.kind, revision=args.revision, expires_at=args.expires_at,
            tools=tools,
        )
        raw = canonical_json(catalog.model_dump(exclude_defaults=True)) + b"\n"
        if len(raw) > MAX_WIRE_BYTES:
            raise ValueError("Превышен размер каталога.")
    except (ValueError, OSError):
        parser.error("Проверь канал, ревизию, срок и привязки подключений.")
    sys.stdout.buffer.write(raw)


if __name__ == "__main__":
    main()
