"""Выбирает учебное условное депонирование и компилирует программу до вызова песочницы."""

import hashlib
import re

from src.common.wire.connector import canonical_json, provider_schemas, validate_payload
from .author import program_schema as program_schema
from .program import compile_artifact as compile_artifact, verified_result

_PAYMENT = re.compile(r"\b(?:оплат\w*|заплат\w*|плат[её]ж\w*|перевед\w*|перевод\w*|выплат\w*|заблокир\w*)")
_WHEN = re.compile(r"\b(?:когда|если|после|при|пока|по факту|до подтверждения)\b")
_CONDITIONS = {
    "delivered": re.compile(r"\b(?:достав\w*|получени[яиею]\s+(?:заказа|товара|посылки))"),
    "accepted": re.compile(r"\b(?:при[её]мк\w*|принят\w*\s+работ\w*|подписани\w*\s+акта)"),
}
_TERMS = ("version", "condition", "amount", "beneficiary", "oracle", "expires_at")


def conditions(message: str) -> set[str]:
    """Оставляет обычные переводы банковскому маршруту и распознаёт поддержанные внешние события."""
    text = message.lower()
    if not (_PAYMENT.search(text) and _WHEN.search(text)) and not re.search(r"смарт[ -]?контракт|эскроу", text):
        return set()
    return {name for name, pattern in _CONDITIONS.items() if pattern.search(text)}


def author_schema() -> dict:
    """Скрывает от модели вычисляемые поля и фиксированную версию программы."""
    _, schema, _ = provider_schemas("digital_demo", "simulate")
    for name in ("version", "artifact_hash"):
        del schema["properties"][name]
        schema["required"].remove(name)
    return schema


def compile_program(message: str, arguments: dict) -> dict:
    """Связывает код с условием платежа, оставляя баланс, часы и события входами прогона."""
    validate_payload(author_schema(), arguments)
    if conditions(message) != {arguments["condition"]}:
        raise ValueError("Нужно одно подтверждаемое условие платежа.")
    inputs = {"version": 1, **arguments}
    program = {key: inputs[key] for key in _TERMS}
    return {**inputs, "artifact_hash": hashlib.sha256(canonical_json(program)).hexdigest()}


def report(inputs: dict, outcome: dict) -> dict:
    """Отделяет артефакт от гипотетического результата и запрещает незаметную замену программы."""
    result = outcome.get("external_data", {}).get("data", {})
    if (
        outcome["status"] != "external_result" or result.get("simulated") is not True
        or result.get("artifact_hash") != inputs["artifact_hash"]
    ):
        return {"status": "branch_unavailable", "message": "Песочница не подтвердила симуляцию. Перевода не было."}
    explanation = {
        "locked": "Сумма зарезервирована до подтверждения события.",
        "released": "Условие выполнено, сумма зачислена получателю.",
        "refunded": "Условие отменено или срок истёк, сумма возвращена.",
        "insufficient": "Для резервирования не хватает средств.",
    }[result["outcome"]]
    return {
        **outcome,
        "message": f"Симуляция цифрового рубля. {explanation} Реальные деньги не переводились.",
        "digital_data": {
            "simulated": True, "program": {key: inputs[key] for key in _TERMS},
            "artifact_hash": inputs["artifact_hash"],
        },
    }


def program_report(inputs: dict, outcome: dict) -> dict:
    """Показывает только подтверждённую эмуляцию программы с тем же отпечатком."""
    try:
        if outcome.get("status") != "external_result":
            raise ValueError("Нет результата.")
        data = verified_result(inputs, outcome["external_data"]["data"])
    except (ValueError, KeyError, TypeError):
        return {"status": "branch_unavailable", "message": "Песочница не подтвердила эмуляцию. Перевода не было."}
    result = data["outcome"]
    return {
        **outcome,
        "message": (
            f"Эмуляция цифрового рубля. В резерве {result['locked']} коп., "
            f"выплачено {sum(result['paid'].values())} коп., возвращено {result['refunded']} коп. "
            "Реальные деньги не переводились."
        ),
        "digital_data": {"simulated": True, **data},
    }
