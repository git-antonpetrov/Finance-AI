"""Готовит неподписанный снимок v2 для проверки и последующей публикации оператором."""

import argparse
import sys
import time

from src.common.wire.connector import (
    PROVIDER_KINDS, CatalogV2, DeclaredToolV2, canonical_json, provider_schemas, provider_tool_id,
)

_BANKS = {"sber_web": "СберБанк", "alfa_web": "Альфа-Банк", "vtb_web": "ВТБ", "tbank_web": "Т-Банк"}


def declarations(owner: str, provider: str, connection: str) -> list[DeclaredToolV2]:
    """Описывает только поддержанные драйвером сценарии одного подключения."""
    if provider in _BANKS:
        actions = {"accounts": f"{_BANKS[provider]} — посмотреть остатки на счетах"}
    elif provider == "tinvest_mcp":
        actions = {"accounts": "Т-Инвестиции — список счетов", "portfolio": "Т-Инвестиции — стоимость портфеля"}
    elif provider == "digital_demo":
        actions = {"simulate": "Смоделировать смарт-контракт цифрового рубля без реального перевода"}
    else:
        raise ValueError("Неизвестный поставщик.")
    tools = []
    for action, description in actions.items():
        domain, inputs, outputs = provider_schemas(provider, action)
        tools.append(DeclaredToolV2(
            tool_id=provider_tool_id(provider, action, owner, connection), domain=domain, version=1,
            description=description, effect="read", input_schema=inputs, output_schema=outputs,
            connection_id=connection, provider_id=provider, owners=[owner],
        ))
    return tools


def main() -> None:
    """Собирает все привязки канала за один запуск, включая пустой снимок для отзыва."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=sorted(set(PROVIDER_KINDS.values())))
    parser.add_argument("--revision", type=int, required=True)
    parser.add_argument("--expires-at", type=int, required=True, help="Время окончания в Unix-секундах")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--binding", nargs=3, action="append", metavar=("OWNER", "PROVIDER", "CONNECTION"))
    group.add_argument("--revoke-all", action="store_true")
    args = parser.parse_args()
    if args.expires_at <= time.time():
        parser.error("Нужен будущий срок окончания.")
    try:
        catalog = CatalogV2(
            protocol=2, kind=args.kind, revision=args.revision, expires_at=args.expires_at,
            tools=[tool for binding in args.binding or () for tool in declarations(*binding)],
        )
    except ValueError:
        parser.error("Проверь канал, ревизию, срок и привязки подключений.")
    sys.stdout.buffer.write(canonical_json(catalog.model_dump(exclude_defaults=True)) + b"\n")


if __name__ == "__main__":
    main()
