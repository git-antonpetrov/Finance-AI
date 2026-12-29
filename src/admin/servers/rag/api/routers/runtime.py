"""Принимает подписанные отчёты состояния рантайма и заявки на отсутствующие документы."""

from datetime import UTC, datetime
import json
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, field_validator
from redis.exceptions import RedisError
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from src.admin.servers.rag.api.signed import NO_STORE_HEADERS, read_request_body, sign_response, verified_request
from src.admin.servers.shared.db.database import get_db
from src.admin.servers.shared.db.models import AgentRequest
from src.admin.servers.shared.db.rag_schemas import REPORT_KEY, REPORT_TTL, Core, RuntimeReport, Subgraph, Totals
from src.common.wire.rag import (
    GAP_CATEGORIES,
    GAP_PROTOCOL_VERSION,
    GAP_REASONS,
    GAP_REQUEST_PATH,
    GAP_SOURCES,
    REPORT_PATH,
    REQUEST_PATH,
    TOPICS,
)

_CORPUS = "main"

router = APIRouter(tags=["RAG Runtime"])

__all__ = ["Core", "RuntimeReport", "StructuredGapRequest", "Subgraph", "Totals", "router"]


def _reject_json_constant(value: str) -> Any:
    """Отклоняет нестандартные JSON-константы ``NaN``, ``Infinity`` и ``-Infinity``."""
    raise ValueError(f"Недопустимая константа JSON: {value}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Отклоняет JSON-объекты с повторяющимися ключами."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Повторяющийся ключ JSON: {key}")
        result[key] = value
    return result


def _parse_json_object(body: bytes) -> dict[str, Any]:
    """Разбирает UTF-8 JSON-объект, отклоняя дубликаты ключей и не-объектный корень."""
    try:
        data = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ValueError("Некорректный JSON-объект") from None
    if not isinstance(data, dict):
        raise ValueError("Ожидается JSON-объект")
    return data


class TopicRequest(BaseModel):
    """Не допускает передачи произвольного обоснования из диалога."""

    model_config = ConfigDict(strict=True, extra="forbid")
    topic: str


class StructuredGapRequest(BaseModel):
    """Задаёт строго ограниченный структурированный запрос о пробеле знаний без сырого текста."""

    model_config = ConfigDict(strict=True, extra="forbid")

    version: str
    category: str
    source: str
    reason_code: str

    @field_validator("version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        """Проверяет поддерживаемую версию протокола пробелов знаний."""
        if value != GAP_PROTOCOL_VERSION:
            raise ValueError("Неподдерживаемая версия протокола")
        return value

    @field_validator("category")
    @classmethod
    def _validate_category(cls, value: str) -> str:
        """Проверяет допустимую категорию пробела знаний."""
        if value not in GAP_CATEGORIES:
            raise ValueError("Недопустимая категория пробела")
        return value

    @field_validator("source")
    @classmethod
    def _validate_source(cls, value: str) -> str:
        """Проверяет допустимый источник сигнала о пробеле знаний."""
        if value not in GAP_SOURCES:
            raise ValueError("Недопустимый источник пробела")
        return value

    @field_validator("reason_code")
    @classmethod
    def _validate_reason_code(cls, value: str) -> str:
        """Проверяет допустимый код причины пробела знаний."""
        if value not in GAP_REASONS:
            raise ValueError("Недопустимый код причины пробела")
        return value


@router.post(REPORT_PATH)
async def runtime_report(request: Request, db: Annotated[AsyncSession, Depends(get_db)]) -> Response:
    """Подтверждает доступность реестра документов без извлечения текстов и сохраняет отчёт в Redis."""
    body = await read_request_body(request, 4096)
    nonce, canonical = await verified_request(request, body)
    now = datetime.now(UTC)
    try:
        _parse_json_object(body)
        report = RuntimeReport.model_validate_json(body)
        if report.started_at.tzinfo is None or report.started_at > now:
            raise ValueError
    except ValueError:
        raise HTTPException(status_code=422, detail="Некорректный отчёт", headers=NO_STORE_HEADERS) from None
    await db.execute(text("SELECT 1 FROM document_registry.revisions LIMIT 1"))
    response = sign_response(JSONResponse({"ok": True}), nonce, canonical)
    core = Core(checked_at=now, **report.model_dump())
    redis_client = getattr(request.app.state, "redis", None)
    if redis_client is None:
        raise HTTPException(status_code=503, detail="Запись отчёта недоступна", headers=NO_STORE_HEADERS)
    try:
        saved = await run_in_threadpool(redis_client.setex, REPORT_KEY, REPORT_TTL, core.model_dump_json())
    except (OSError, RedisError):
        saved = False
    if not saved:
        raise HTTPException(status_code=503, detail="Запись отчёта недоступна", headers=NO_STORE_HEADERS)
    return response


@router.post(REQUEST_PATH)
async def suggest_document(request: Request, db: Annotated[AsyncSession, Depends(get_db)]) -> Response:
    """Сериализует конкурирующие заявки по теме и сохраняет одну ожидающую запись."""
    body = await read_request_body(request, 256)
    nonce, canonical = await verified_request(request, body)
    try:
        topic = TopicRequest.model_validate(_parse_json_object(body)).topic
        if topic not in TOPICS:
            raise ValueError
    except ValueError:
        raise HTTPException(status_code=422, detail="Недопустимая тема", headers=NO_STORE_HEADERS) from None
    async with db.begin():
        if db.get_bind().dialect.name == "postgresql":
            await db.execute(select(func.pg_advisory_xact_lock(func.hashtext("rag-topic:" + topic))))
        pending = await db.execute(
            select(AgentRequest.id)
            .where(
                AgentRequest.agent_name == _CORPUS,
                AgentRequest.document_name_ru == topic,
                AgentRequest.status == "pending",
            )
            .limit(1)
        )
        if pending.first() is None:
            db.add(
                AgentRequest(
                    agent_name=_CORPUS,
                    document_name_ru=topic,
                    document_name_en=topic.replace("ФЗ", "FZ"),
                    justification_ru="Ядро не нашло выдержок по запросу с упоминанием закона.",
                    justification_en="The core found no excerpts for a query mentioning this law.",
                    status="pending",
                )
            )
    return sign_response(JSONResponse({"ok": True}), nonce, canonical)


@router.post(GAP_REQUEST_PATH)
async def report_knowledge_gap(request: Request, db: Annotated[AsyncSession, Depends(get_db)]) -> Response:
    """Принимает подписанный структурированный сигнал о пробеле знаний и дедуплицирует ожидающую заявку."""
    body = await read_request_body(request, 512)
    nonce, canonical = await verified_request(request, body)
    try:
        gap = StructuredGapRequest.model_validate(_parse_json_object(body))
    except ValueError:
        raise HTTPException(
            status_code=422, detail="Некорректная заявка о пробеле знаний", headers=NO_STORE_HEADERS
        ) from None

    gap_key = f"{gap.category}:{gap.source}:{gap.reason_code}"
    canonical_doc_name = f"gap:{gap_key}"
    deduplicated = False
    try:
        async with db.begin():
            if db.get_bind().dialect.name == "postgresql":
                await db.execute(select(func.pg_advisory_xact_lock(func.hashtext("rag-gap:" + gap_key))))
            pending = await db.execute(
                select(AgentRequest.id)
                .where(
                    AgentRequest.agent_name == _CORPUS,
                    AgentRequest.document_name_ru == canonical_doc_name,
                    AgentRequest.status == "pending",
                )
                .limit(1)
            )
            if pending.first() is None:
                db.add(
                    AgentRequest(
                        agent_name=_CORPUS,
                        document_name_ru=canonical_doc_name,
                        document_name_en=canonical_doc_name,
                        justification_ru=(
                            f"Структурированный пробел знаний ({gap.version}): "
                            f"category={gap.category}, source={gap.source}, reason={gap.reason_code}."
                        ),
                        justification_en=(
                            f"Structured knowledge gap ({gap.version}): "
                            f"category={gap.category}, source={gap.source}, reason={gap.reason_code}."
                        ),
                        status="pending",
                    )
                )
            else:
                deduplicated = True
    except (SQLAlchemyError, OSError):
        raise HTTPException(
            status_code=503, detail="Сохранение заявки о пробеле знаний недоступно", headers=NO_STORE_HEADERS
        ) from None

    return sign_response(JSONResponse({"ok": True, "deduplicated": deduplicated}), nonce, canonical)
