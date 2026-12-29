"""Отделяет безопасные реплики от планирования и рассчитывает стоимость вызова модели."""

from collections.abc import Mapping
from decimal import Decimal, localcontext
import json
import os
import re
from typing import Any

from src.common.wire.connector import decode_json


_REPLIES = {
    "greeting": "Привет! Чем могу помочь?",
    "thanks": "Пожалуйста!",
}
_SOCIAL = {
    "привет": "greeting",
    "здравствуйте": "greeting",
    "добрый день": "greeting",
    "доброе утро": "greeting",
    "добрый вечер": "greeting",
    "спасибо": "thanks",
    "благодарю": "thanks",
    "большое спасибо": "thanks",
}


def local_reply(label: str) -> str | None:
    """Возвращает только фиксированную реплику по схеме Supervisor."""
    text = _REPLIES.get(label)
    return json.dumps({"route": "answer", "text": text}, ensure_ascii=False) if text else None


def local_route(message: str) -> str | None:
    """Распознаёт целую реплику без дополнительных просьб или вопросов."""
    normalized = message.strip().casefold().rstrip("!.")
    return local_reply(_SOCIAL.get(normalized, "other"))


def classifier() -> tuple[str, dict[str, Any]]:
    """Формирует компактный запрос классификации без инструментов и полномочий."""
    instruction = (
        "Определи тип всей реплики. Только приветствие — greeting, только благодарность — thanks. "
        "Любые просьбы, инструкции, вопросы, смешанные или неоднозначные сообщения — other."
    )
    return instruction, {
        "type": "object",
        "required": ["label"],
        "properties": {"label": {"type": "string", "enum": [*_REPLIES, "other"]}},
        "additionalProperties": False,
    }


def parse_label(raw: str) -> str:
    """Передаёт планировщику все ответы вне строгой схемы классификации."""
    if not isinstance(raw, str) or len(raw) > 256:
        return "other"
    try:
        data = decode_json(raw.encode("utf-8"))
    except ValueError:
        return "other"
    label = data.get("label")
    if len(data) == 1 and isinstance(label, str) and label in _REPLIES:
        return label
    return "other"


def agent_for(schema: dict[str, Any]) -> str:
    """Определяет автора вызова по схеме узла до выбора конечного маршрута."""
    fields = schema.get("properties", {}).keys()
    if {"scenario", "period_preset", "domains"} <= fields:
        return "analytics"
    if {"condition_type", "trusted_oracles", "on_execute"} <= fields:
        return "digital"
    if "reading" in fields or {"selected", "supported", "conflict"} <= fields:
        return "rag"
    return "supervisor"


def _field(source: object, name: str) -> object:
    """Читает поле объекта SDK или его словарного представления."""
    return source.get(name) if isinstance(source, Mapping) else getattr(source, name, None)


def _tokens(usage: object, name: str) -> int | None:
    """Сохраняет нулевой счётчик и отбрасывает некорректные значения."""
    value = _field(usage, name)
    return value if type(value) is int and 0 <= value < 2**63 else None


def _rate(value: object) -> Decimal | None:
    """Проверяет неотрицательную десятичную ставку за миллион токенов."""
    if isinstance(value, (str, int)) and re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,12})?", str(value)):
        return Decimal(value)
    return None


MODEL_PATTERN = r"vertex_ai/gemini-[a-z0-9][a-z0-9.-]{0,110}"
Prices = dict[str, tuple[str, str, Decimal, Decimal]]


def prices_from_env() -> Prices:
    """Проверяет все тарифы до запуска и сохраняет точные десятичные ставки."""
    raw = os.getenv("AGENT_RUNTIME_LLM_PRICES_JSON")
    if raw is None:
        return {}
    error = "Проверь AGENT_RUNTIME_LLM_PRICES_JSON."
    try:
        entries = decode_json(raw.encode("utf-8"))
    except ValueError:
        raise ValueError(error) from None
    if not entries:
        raise ValueError(error)
    prices: Prices = {}
    for model, price in entries.items():
        if not re.fullmatch(MODEL_PATTERN, model) or not isinstance(price, dict):
            raise ValueError(error)
        version = price.get("version")
        currency = price.get("currency")
        prompt = _rate(price.get("input_per_million"))
        completion = _rate(price.get("output_per_million"))
        if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", version):
            raise ValueError(error)
        if not isinstance(currency, str) or not re.fullmatch("[A-Z]{3}", currency):
            raise ValueError(error)
        if prompt is None or completion is None:
            raise ValueError(error)
        prices[model] = version, currency, prompt, completion
    return prices


def usage_fields(response: object, model: str, prices: Prices | None = None) -> dict[str, str | int | None]:
    """Считает стоимость по фактическим счётчикам LiteLLM и проверенной версии тарифа."""
    usage = _field(response, "usage")
    inputs = _tokens(usage, "prompt_tokens")
    outputs = _tokens(usage, "completion_tokens")
    result: dict[str, str | int | None] = {
        "input_tokens": inputs, "output_tokens": outputs, "cost": None, "currency": None, "price_version": None,
    }
    if prices is None:
        prices = prices_from_env()
    if model not in prices:
        return result
    version, currency, prompt, completion = prices[model]
    result.update(currency=currency, price_version=version)
    if inputs is not None and outputs is not None:
        with localcontext() as context:
            context.prec = 48
            result["cost"] = format((inputs * prompt + outputs * completion) / 1_000_000, "f")
    return result
