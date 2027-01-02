"""Обслуживает закрытый набор операций со списком банков."""

from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from src.common.wire import provider_control as wire
from src.common.wire.connector import Revision

from .bank_store import LiveError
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



class Connect(BaseModel):
    """Принимает текущую версию выбора, включая исходный ноль."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    provider_id: wire.Provider
    generation: wire.Counter


class Existing(Connect):
    """Требует существующего поколения."""

    generation: Revision


class Browser(Existing):
    """Ограничивает вход браузерными банками."""

    provider_id: banks.Provider


class Frame(Browser, wire.Frame):
    """Указывает закрытый сеанс входа."""


class Input(Browser, wire.Input):
    """Связывает ввод с показанным кадром."""


class Token(Existing, wire.Install):
    """Принимает токен только для брокера."""

    provider_id: Literal["tinvest_mcp"]


_LIVE = {
    "list": mobile.EmptyBody, "connect": Connect, "disconnect": Existing, "token": Token,
    "login/start": Browser, "login/frame": Frame, "login/input": Input,
}


async def live(request: Request) -> JSONResponse:
    """Разбирает точный контракт без преобразования типов и отражения значений."""
    ctx = await mobile.current_context(request)
    rid = mobile.require_request_id(request)
    op = request.scope["path"].removeprefix("/user/v1/banks/live/")
    content_type = request.headers.get("content-type", "").lower().replace(" ", "")
    if content_type not in ("application/json", "application/json;charset=utf-8", 'application/json;charset="utf-8"'):
        raise LiveError("invalid_request")
    try:
        payload = _LIVE[op].model_validate(request.state.payload).model_dump()
    except ValueError:
        raise LiveError("invalid_request") from None
    digest = mobile.bound_request_hash(request, ctx.fingerprint, ctx.access_hash)
    response = await request.app.state.providers.execute(ctx, rid, digest, op, payload)
    return JSONResponse(response["body"], status_code=response["status"])


for suffix in _LIVE:
    router.add_api_route("/live/" + suffix, live, methods=["POST"])
