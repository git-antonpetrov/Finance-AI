"""Обслуживает закрытый набор операций со списком банков."""

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from . import banks, mobile

router = APIRouter(prefix="/user/v1/banks")


class Selection(BaseModel):
    """Принимает только идентификатор из каталога."""

    model_config = ConfigDict(extra="forbid", strict=True)
    provider_id: banks.Provider


async def _handle(request: Request, operation: banks.Operation) -> JSONResponse:
    """Привязывает точные байты запроса к устройству и активной сессии."""
    ctx = await mobile.current_context(request)
    request_id = mobile.require_request_id(request)
    if operation in ("add", "remove"):
        provider_id = mobile._parse(request, Selection).provider_id
    else:
        mobile._parse(request, mobile.EmptyBody)
        provider_id = None
    result = await banks.execute(
        request.app.state.user_store, ctx, request_id,
        mobile.bound_request_hash(request, ctx.fingerprint, ctx.access_hash), operation, provider_id,
    )
    return JSONResponse(result["body"], status_code=result["status"])


@router.post("/list")
async def list_banks(request: Request) -> JSONResponse:
    """Возвращает сохранённые банки и признак первого выбора."""
    return await _handle(request, "list")


@router.post("/add")
async def add(request: Request) -> JSONResponse:
    """Сохраняет банк в списке владельца."""
    return await _handle(request, "add")


@router.post("/remove")
async def remove(request: Request) -> JSONResponse:
    """Удаляет выбор банка."""
    return await _handle(request, "remove")


@router.post("/onboarding/dismiss")
async def dismiss(request: Request) -> JSONResponse:
    """Отключает приглашение выбрать первый банк."""
    return await _handle(request, "dismiss")
