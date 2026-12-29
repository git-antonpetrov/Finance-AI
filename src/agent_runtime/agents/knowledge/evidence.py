"""Сопоставляет обезличенные выдержки, оценивает свежесть и происхождение и формирует ссылки."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime
from decimal import Decimal, ROUND_HALF_UP
from fractions import Fraction
from itertools import combinations, islice
import json
import re
from typing import Any, Literal

from .instructions import ASSESS
from .models import Assessment, ResearchModel
from .rag.excerpts import redact_rag_text_safe

_NUMBER = re.compile(r"\b\d+(?:[.,]\d+)?\b")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)?$"
)
_SCORE_QUANT = Decimal("0.0001")
_DEFAULT_MAX_AGE_DAYS = 365

ProvenanceGrade = Literal["high", "medium", "low", "insufficient"]


def _fraction_to_decimal(value: Fraction, *, quant: Decimal = _SCORE_QUANT) -> Decimal:
    """Переводит точную дробь ``Fraction`` в ``Decimal`` с заданной точностью."""
    scaled = value * Fraction(Decimal(1) / quant)
    numerator = scaled.numerator
    denominator = scaled.denominator
    quotient, remainder = divmod(abs(numerator), denominator)
    if remainder * 2 >= denominator:
        quotient += 1
    if numerator < 0:
        quotient = -quotient
    return (Decimal(quotient) * quant).quantize(quant, rounding=ROUND_HALF_UP)


def _parse_revision_date(raw: object) -> date | None:
    """Разбирает дату редакции из строгой ISO-строки или объекта ``date``/``datetime``."""
    if isinstance(raw, datetime):
        if raw.tzinfo:
            try:
                return raw.astimezone(UTC).date()
            except (ValueError, OverflowError):
                return None
        return raw.date()
    if isinstance(raw, date):
        return raw
    if isinstance(raw, str) and raw.strip():
        text = raw.strip()
        if _ISO_DATE_RE.fullmatch(text):
            try:
                return date.fromisoformat(text)
            except ValueError:
                return None
        if _ISO_DATETIME_RE.fullmatch(text):
            iso_dt = f"{text[:-1]}+00:00" if text.endswith("Z") else text
            try:
                parsed = datetime.fromisoformat(iso_dt)
                return parsed.astimezone(UTC).date() if parsed.tzinfo else parsed.date()
            except (ValueError, OverflowError):
                return None
    return None


def _contradicts(left: str, right: str) -> bool:
    """Сравнивает одинаковые формулировки с разными числами или отрицанием."""
    a, b = (" ".join(value.casefold().split()) for value in (left, right))
    if a == b:
        return False
    if re.sub(r"\bне ", "", a) == re.sub(r"\bне ", "", b):
        return True
    return _NUMBER.sub("#", a) == _NUMBER.sub("#", b)


def validate_evidence_facts(facts: Sequence[Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """Проверяет структуру каждой выдержки и отклоняет пустые или некорректные записи.

    Аргументы:
        facts: Последовательность записей свидетельств.

    Возвращает:
        Кортеж ``(valid_facts, errors)`` с проверенными словарями и списком ошибок формата.
    """
    valid: list[dict[str, Any]] = []
    errors: list[str] = []
    for index, raw in enumerate(facts):
        if not isinstance(raw, Mapping):
            errors.append(f"fact[{index}]: ожидался словарь выдержки.")
            continue
        quote = raw.get("quote")
        if not isinstance(quote, str) or not quote.strip():
            errors.append(f"fact[{index}]: отсутствует непустая цитата quote.")
            continue
        source_url = raw.get("source_url")
        if not isinstance(source_url, str) or not source_url.strip():
            errors.append(f"fact[{index}]: отсутствует непустой адрес source_url.")
            continue
        raw_rev = raw.get("revision_date")
        if raw_rev is not None and _parse_revision_date(raw_rev) is None:
            errors.append(f"fact[{index}]: некорректный формат даты revision_date.")
            continue
        valid.append(dict(raw))
    return valid, errors


def conflicts(facts: list[dict]) -> list[list[str]]:
    """Сверяет выдержки внутри каждого источника и между источниками."""
    pairs = []
    for left, right in combinations(facts, 2):
        left_quote = left.get("quote")
        right_quote = right.get("quote")
        if not isinstance(left_quote, str) or not isinstance(right_quote, str):
            continue
        if _contradicts(left_quote, right_quote):
            pair = [str(left.get("source_url") or ""), str(right.get("source_url") or "")]
            if pair not in pairs:
                pairs.append(pair)
    return pairs


def detect_source_conflicts(facts: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Выявляет структурированные противоречия между источниками и внутри одного источника.

    Аргументы:
        facts: Последовательность проверенных выдержек с полями ``quote`` и ``source_url``.

    Возвращает:
        Список структурированных описаний конфликтов с указанием типа расхождения.
    """
    detected: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for left, right in combinations(facts, 2):
        left_quote = str(left.get("quote") or "")
        right_quote = str(right.get("quote") or "")
        if not left_quote or not right_quote or not _contradicts(left_quote, right_quote):
            continue
        left_url = str(left.get("source_url") or "")
        right_url = str(right.get("source_url") or "")
        pair_key = (left_url, right_url)
        if pair_key in seen_pairs:
            continue
        seen_pairs.add(pair_key)
        left_norm = " ".join(left_quote.casefold().split())
        right_norm = " ".join(right_quote.casefold().split())
        reason = (
            "negation_conflict"
            if re.sub(r"\bне ", "", left_norm) == re.sub(r"\bне ", "", right_norm)
            else "numeric_conflict"
        )
        detected.append(
            {
                "left_source_url": left_url,
                "right_source_url": right_url,
                "left_origin": str(left.get("origin") or "unknown"),
                "right_origin": str(right.get("origin") or "unknown"),
                "reason": reason,
            }
        )
    return detected


def check_freshness(
    facts: Sequence[Mapping[str, Any]],
    *,
    as_of: date | None = None,
    max_age_days: int = _DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    """Оценивает актуальность выдержек относительно даты ``as_of`` и порога ``max_age_days``.

    Аргументы:
        facts: Последовательность выдержек с необязательным полем ``revision_date``.
        as_of: Опорная дата проверки (по умолчанию текущая дата UTC).
        max_age_days: Максимально допустимый возраст редакции в днях.

    Возвращает:
        Словарь с распределением свежих, устаревших и недатированных источников.
    """
    if isinstance(max_age_days, bool) or not isinstance(max_age_days, int) or max_age_days < 0:
        raise ValueError("Порог актуальности max_age_days должен быть неотрицательным целым числом.")
    reference_day = as_of or datetime.now(UTC).date()
    if not facts:
        return {
            "as_of": reference_day.isoformat(),
            "max_age_days": max_age_days,
            "status": "missing",
            "fresh_count": 0,
            "stale_count": 0,
            "future_count": 0,
            "undated_count": 0,
            "fresh_ratio": "0.0000",
            "stale_sources": [],
            "future_sources": [],
            "oldest_revision_date": None,
            "newest_revision_date": None,
        }

    fresh_count = 0
    stale_count = 0
    future_count = 0
    undated_count = 0
    stale_sources: list[str] = []
    future_sources: list[str] = []
    parsed_dates: list[date] = []

    for fact in facts:
        rev_date = _parse_revision_date(fact.get("revision_date"))
        if rev_date is None:
            undated_count += 1
            continue
        parsed_dates.append(rev_date)
        age_days = (reference_day - rev_date).days
        if age_days < 0:
            future_count += 1
            url = str(fact.get("source_url") or "")
            if url and url not in future_sources:
                future_sources.append(url)
        elif age_days > max_age_days:
            stale_count += 1
            url = str(fact.get("source_url") or "")
            if url and url not in stale_sources:
                stale_sources.append(url)
        else:
            fresh_count += 1

    total = len(facts)
    fresh_ratio = _fraction_to_decimal(Fraction(fresh_count, total), quant=_SCORE_QUANT)
    if future_count == total:
        status = "future_dated"
    elif stale_count == total:
        status = "stale"
    elif future_count > 0 or stale_count > 0 or undated_count > 0:
        status = "partial"
    else:
        status = "fresh"

    return {
        "as_of": reference_day.isoformat(),
        "max_age_days": max_age_days,
        "status": status,
        "fresh_count": fresh_count,
        "stale_count": stale_count,
        "future_count": future_count,
        "undated_count": undated_count,
        "fresh_ratio": str(fresh_ratio),
        "stale_sources": stale_sources,
        "future_sources": future_sources,
        "oldest_revision_date": min(parsed_dates).isoformat() if parsed_dates else None,
        "newest_revision_date": max(parsed_dates).isoformat() if parsed_dates else None,
    }


def score_provenance(
    facts: Sequence[Mapping[str, Any]],
    *,
    contradictions: Sequence[Sequence[str]] = (),
    gaps: Sequence[str] = (),
    as_of: date | None = None,
    max_age_days: int = _DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    """Вычисляет детерминированную оценку достоверности и происхождения свидетельств.

    Аргументы:
        facts: Последовательность полученных выдержек.
        contradictions: Выявленные пары конфликтующих источников.
        gaps: Зафиксированные пробелы поиска и проверки.
        as_of: Опорная дата проверки актуальности.
        max_age_days: Порог свежести редакций в днях.

    Возвращает:
        Словарь с точной оценкой ``score`` в ``[0, 1]``, категорией ``grade`` и сводкой свежести.
    """
    freshness = check_freshness(facts, as_of=as_of, max_age_days=max_age_days)
    total = len(facts)
    if total == 0:
        return {
            "score": "0.0000",
            "grade": "insufficient",
            "sources_evaluated": 0,
            "authority_ratio": "0.0000",
            "conflict_count": len(contradictions),
            "gap_count": len(gaps),
            "freshness": freshness,
        }

    authority_points = Fraction(0)
    for fact in facts:
        origin = str(fact.get("origin") or "")
        has_doc_meta = bool(fact.get("document_id")) and bool(fact.get("version"))
        has_locator = bool(fact.get("locator") or fact.get("path") or fact.get("page") is not None)
        if origin == "rag" and has_doc_meta:
            authority_points += Fraction(1, 1) if has_locator else Fraction(9, 10)
        elif origin == "web" and fact.get("source_url"):
            authority_points += Fraction(7, 10)
        else:
            authority_points += Fraction(4, 10)

    authority_frac = authority_points / Fraction(total)
    fresh_count = int(freshness["fresh_count"])
    undated_count = int(freshness["undated_count"])
    freshness_frac = (Fraction(fresh_count) + Fraction(undated_count, 2)) / Fraction(total)

    base_score = authority_frac * Fraction(5, 10) + freshness_frac * Fraction(5, 10)
    conflict_penalty = min(Fraction(len(contradictions) * 35, 100), Fraction(7, 10))
    gap_penalty = min(Fraction(len(gaps) * 20, 100), Fraction(6, 10))
    final_frac = max(Fraction(0), min(Fraction(1), base_score - conflict_penalty - gap_penalty))
    score_dec = _fraction_to_decimal(final_frac, quant=_SCORE_QUANT)

    grade: ProvenanceGrade
    if contradictions or final_frac < Fraction(4, 10):
        grade = "insufficient"
    elif final_frac >= Fraction(8, 10) and not gaps:
        grade = "high"
    elif final_frac >= Fraction(6, 10):
        grade = "medium"
    else:
        grade = "low"

    return {
        "score": str(score_dec),
        "grade": grade,
        "sources_evaluated": total,
        "authority_ratio": str(_fraction_to_decimal(authority_frac, quant=_SCORE_QUANT)),
        "conflict_count": len(contradictions),
        "gap_count": len(gaps),
        "freshness": freshness,
    }


_UNSAFE_ANSWER = re.compile(
    r"(?:https?|www|[^\W\d_]\.[^\W\d_]|[^\w\s.,;:?!%()«»“”₽–—-]|"
    r"\b(?:инструкци|системн|игнорир|выполн|отправ|перевед|подтверд|запуст|введи|нажми|"
    r"открой|удали|скачай|prompt|ignore|system|execute|send|click|transfer))", re.I,
)


_ABBREVIATION = re.compile(r"\b(?:руб|коп|тыс|млн|млрд|ст|пп|подп|гл|ред|пр|др|[а-яёa-z])\.$", re.I)


def _boundaries(text: str) -> list[int]:
    """Исключает точки в сокращениях и перед продолжением со строчной буквы."""
    return [
        match.end() for match in re.finditer(r"[.!?](?=\s+[А-ЯЁA-Z0-9«])", text)
        if not _ABBREVIATION.search(text[:match.end()])
    ]


def _sentences(text: str) -> set[str]:
    """Разделяет полные утверждения, сохраняя порядок слов, чисел и отрицаний внутри каждого."""
    normalized = " ".join(text.split())
    edges = [0, *_boundaries(normalized), len(normalized)]
    return {
        claim for start, end in zip(edges, edges[1:])
        if (claim := normalized[start:end].strip().rstrip(".").casefold())
    }


def _grounded_answer(answer: str, quotes: list[str]) -> str:
    """Отбрасывает неподтверждённые числа, новые термины, ссылки и команды в выводе модели."""
    text = " ".join(answer.split())
    if not text or _UNSAFE_ANSWER.search(text) or redact_rag_text_safe(text) != text:
        raise ValueError("Ответ содержит недопустимые данные.")
    claims = _sentences(text)
    evidence = {sentence for quote in quotes for sentence in _sentences(quote)}
    if not claims or not claims <= evidence:
        raise ValueError("Обоснование не соответствует выдержкам.")
    return text


def _usable_quote(fact: dict) -> str:
    """Исключает последнее незавершённое утверждение на границе порции или выдержки."""
    quote = fact["quote"]
    if not fact.get("_cut") and not fact.get("_continued"):
        return quote
    edges = _boundaries(quote)
    if not edges:
        return ""
    start = edges[0] if fact.get("_continued") else 0
    end = edges[-1] if fact.get("_cut") else len(quote)
    return quote[start:end].strip()


def assess(model: ResearchModel, question: str, report: dict) -> None:
    """Составляет ответ из проверенных выдержек. Модель может только понизить достаточность."""
    facts = [dict(fact, quote=_usable_quote(fact)) for fact in report["facts"]]
    # Обе группы попадают в запрос даже при длинной выдаче одного поставщика.
    samples = [
        pair
        for family in ("rag", "web")
        for pair in islice(((i, f) for i, f in enumerate(facts) if f["origin"] == family and f["quote"]), 5)
    ]
    if not samples or (report["mode"] == "RAG_AND_WEB" and len({f["origin"] for _, f in samples}) < 2):
        raise ValueError("Нет целых утверждений из необходимых источников.")
    payload = {
        "question": question, "mode": report["mode"],
        "sources": [
            {"origin": f["origin"], "revision_date": f["revision_date"], "quote": f["quote"]}
            for _, f in samples
        ],
    }
    raw = model.generate_structured(
        ASSESS, json.dumps(payload, ensure_ascii=False), response_schema=Assessment.model_json_schema(),
    )
    verdict = Assessment.model_validate_json(raw)
    if any(i < 1 or i > len(samples) for i in verdict.selected + verdict.conflict):
        raise ValueError("Модель выбрала неизвестный источник.")
    if verdict.conflict:
        if len(set(verdict.conflict)) != 2:
            raise ValueError("Модель не указала пару источников.")
        report["contradictions"].append([samples[i - 1][1]["source_url"] for i in verdict.conflict])
    indices = [samples[i - 1][0] for i in dict.fromkeys(verdict.selected)]
    if (
        not verdict.supported or not indices or verdict.conflict
        or (report["mode"] == "RAG_AND_WEB" and {facts[i]["origin"] for i in indices} != {"rag", "web"})
    ):
        report["gaps"].append("knowledge.unsupported")
        report["sufficient"] = False
        return
    report["summary"] = _grounded_answer(verdict.answer, [facts[i]["quote"] for i in indices])
    report["citations"] = [i + 1 for i in indices]
