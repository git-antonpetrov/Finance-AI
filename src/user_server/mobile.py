"""Обрабатывает регистрацию, вход и сессии владельца."""
from __future__ import annotations
import base64
import re
from typing import TypeVar
from uuid import UUID
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from .identity import IdentityError, verify_device_certificate

class Credentials(BaseModel):
    """Проверяет логин и пароль."""
    model_config = ConfigDict(extra="forbid", strict=True)
    login: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=12, max_length=512)

class Registration(Credentials):
    """Проверяет регистрацию и явное согласие."""
    consent: bool
    profile: dict[str, str] = Field(default_factory=dict, max_length=32)

class Refresh(BaseModel):
    """Проверяет одноразовый токен обновления."""
    model_config = ConfigDict(extra="forbid", strict=True)
    refresh_token: str = Field(pattern=r"^[a-zA-Z0-9_-]{64}$")

def device_fingerprint(request: Request) -> bytes:
    """Проверяет единственный DER-сертификат устройства."""
    values = request.headers.getlist("x-client-cert-der")
    if len(values) != 1 or len(values[0]) > 44000:
        raise IdentityError("missing device")
    try:
        der = base64.b64decode(values[0], validate=True)
        return verify_device_certificate(der, request.app.state.root)
    except Exception as exc:
        raise IdentityError("invalid DER") from exc

def bearer(request: Request) -> str:
    """Извлекает один bearer-токен фиксированного формата."""
    values = request.headers.getlist("authorization")
    if len(values) != 1 or not re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}", values[0], re.ASCII):
        raise IdentityError("missing token")
    return values[0][7:]

async def current_subject(request: Request) -> UUID:
    """Возвращает владельца действующей сессии устройства."""
    return await request.app.state.sessions.authenticate(device_fingerprint(request), bearer(request))

T = TypeVar("T", bound=BaseModel)
def _parse(request: Request, model: type[T]) -> T:
    """Разбирает уже проверенное middleware JSON-тело."""
    try:
        return model.model_validate(request.state.payload)
    except ValidationError as exc:
        raise HTTPException(422, "invalid request") from exc

router = APIRouter(prefix="/user/v1")

@router.post("/register", status_code=201)
async def register(request: Request) -> dict[str, str]:
    """Регистрирует владельца на подтверждённом устройстве."""
    details = _parse(request, Registration)
    if details.consent is not True:
        raise HTTPException(422, "consent required")
    return await request.app.state.sessions.register(device_fingerprint(request), details.login, details.password, details.profile)

@router.post("/login")
async def login(request: Request) -> dict[str, str]:
    """Проверяет пароль и возвращает пару сессий."""
    details = _parse(request, Credentials)
    return await request.app.state.sessions.login(device_fingerprint(request), details.login, details.password)

@router.post("/refresh")
async def refresh(request: Request) -> dict[str, str]:
    """Ротирует refresh-сессию на том же устройстве."""
    return await request.app.state.sessions.rotate(device_fingerprint(request), _parse(request, Refresh).refresh_token)

@router.get("/profile")
async def profile(request: Request) -> dict:
    """Возвращает расшифрованный профиль текущего владельца."""
    subject = await current_subject(request)
    store = request.app.state.user_store
    encrypted = await store.pool.fetchval("SELECT profile_ciphertext FROM profiles WHERE subject=$1", subject)
    return {"subject": str(subject), "profile": store.unseal(encrypted, b"profile:" + subject.bytes)}

@router.post("/logout")
async def logout(request: Request) -> dict[str, bool]:
    """Отзывает текущую access-сессию."""
    await request.app.state.sessions.authenticate(device_fingerprint(request), bearer(request), logout=True)
    return {"logged_out": True}
