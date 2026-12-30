"""Обрабатывает запросы профиля и сессий из отдельного сокета мобильного шлюза."""

from base64 import b64decode
import re
from typing import TypeVar
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import entitlements
from .identity import IdentityError, verify_device_certificate
from .sessions import token_hash


class Credentials(BaseModel):
    """Описывает закрытый набор полей для входа."""

    model_config = ConfigDict(extra="forbid", strict=True)
    login: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=12, max_length=512)


class Registration(Credentials):
    """Принимает явное согласие и необязательные данные профиля."""

    consent: bool
    profile: dict[str, str] = Field(default_factory=dict, max_length=32)


class Refresh(BaseModel):
    """Проверяет формат одноразового токена обновления."""

    model_config = ConfigDict(extra="forbid", strict=True)
    refresh_token: str = Field(pattern=r"^[a-zA-Z0-9_-]{64}$")


def device_fingerprint(request: Request) -> bytes:
    """Проверяет один сертификат, переданный шлюзом через закрытый сокет."""
    values = request.headers.getlist("x-client-cert-der")
    if len(values) != 1 or len(values[0]) > 44000:
        raise IdentityError("missing device")
    try:
        der = b64decode(values[0], validate=True)
    except ValueError as exc:
        raise IdentityError("invalid DER") from exc
    return verify_device_certificate(der, request.app.state.root)


def bearer(request: Request) -> str:
    """Требует один заголовок авторизации с непрозрачным токеном."""
    values = request.headers.getlist("authorization")
    if len(values) != 1 or not re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}", values[0], re.ASCII | re.IGNORECASE):
        raise IdentityError("missing token")
    return values[0][7:]


async def current_subject(request: Request) -> UUID:
    """Возвращает владельца актуальной сессии для пользовательских операций."""
    return await request.app.state.sessions.authenticate(device_fingerprint(request), bearer(request))


T = TypeVar("T", bound=BaseModel)


def _parse(request: Request, model: type[T]) -> T:
    """Разбирает JSON с запретом лишних полей без отражения секретов в ответе."""
    try:
        return model.model_validate(request.state.payload)
    except ValidationError as exc:
        raise HTTPException(422, "invalid request") from exc


router = APIRouter(prefix="/user/v1")


@router.post("/register", status_code=201)
async def register(request: Request) -> dict[str, str]:
    """Регистрирует нового владельца на одобренном устройстве."""
    identity = device_fingerprint(request)
    details = _parse(request, Registration)
    if not details.consent:
        raise HTTPException(422, "consent required")
    state = request.app.state
    tokens = await state.sessions.register(identity, details.login, details.password, details.profile)
    # Восстановление находит профиль даже при остановке между фиксацией регистрации и созданием снимка.
    subject = await state.user_store.pool.fetchval(
        "SELECT subject FROM sessions WHERE access_hash=$1", token_hash(tokens["access_token"]),
    )
    if subject is None:
        raise IdentityError("invalid session")
    rid = await entitlements.prepare(state.user_store, subject)
    await entitlements.deliver(state.user_store, state.settings, rid)
    return tokens


@router.post("/login")
async def login(request: Request) -> dict[str, str]:
    """Проверяет пароль и соответствие устройства владельцу."""
    identity = device_fingerprint(request)
    details = _parse(request, Credentials)
    return await request.app.state.sessions.login(identity, details.login, details.password)


@router.post("/refresh")
async def refresh(request: Request) -> dict[str, str]:
    """Обновляет сессию только с исходного устройства."""
    identity = device_fingerprint(request)
    return await request.app.state.sessions.rotate(identity, _parse(request, Refresh).refresh_token)


@router.get("/profile")
async def profile(request: Request) -> dict:
    """Возвращает расшифрованный профиль текущего владельца."""
    subject = await current_subject(request)
    store = request.app.state.user_store
    encrypted = await store.pool.fetchval("SELECT profile_ciphertext FROM profiles WHERE subject=$1", subject)
    return {"subject": str(subject), "profile": store.unseal(encrypted, b"profile:" + subject.bytes)}


@router.post("/logout")
async def logout(request: Request) -> dict[str, bool]:
    """Закрывает текущую сессию вместе с токеном обновления."""
    await request.app.state.sessions.authenticate(device_fingerprint(request), bearer(request), logout=True)
    return {"logged_out": True}
