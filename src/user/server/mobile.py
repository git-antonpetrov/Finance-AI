"""Обрабатывает запросы профиля и сессий из отдельного сокета мобильного шлюза."""

from base64 import b64decode
import re
from typing import Annotated, Any, Literal, TypeVar
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from . import entitlements
from .account import GRANT_ACTIONS
from .factors import format_rfc3339
from .identity import IdentityError, verify_device_certificate
from .enrollment import complete_renewal, decode_csr, finish_issuance, verify_device_proof
from .runtime_client import RuntimeProtocolError, validate_request_id
from .sessions import SessionContext, request_digest, token_hash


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


_UUID4 = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
_STRICT = ConfigDict(extra="forbid", strict=True)


def _require_confirm_true(value: object) -> bool:
    """Принимает только явное булево true без числовой подмены."""
    if type(value) is not bool or value is not True:
        raise ValueError("confirm must be true")
    return True


class EmptyBody(BaseModel):
    """Принимает пустой JSON-объект без дополнительных полей."""

    model_config = _STRICT


class TotpProof(BaseModel):
    """Принимает шестизначный код TOTP."""

    model_config = _STRICT
    kind: Literal["totp"]
    code: str = Field(pattern=r"^[0-9]{6}$")


class PasskeyProof(BaseModel):
    """Принимает ответ WebAuthn без дополнительных полей верхнего уровня."""

    model_config = _STRICT
    kind: Literal["passkey"]
    credential: dict[str, Any]


Proof = Annotated[TotpProof | PasskeyProof, Field(discriminator="kind")]


class SessionVerify(BaseModel):
    """Проверяет challenge входа и доказательство второго фактора."""

    model_config = _STRICT
    challenge_id: str = Field(pattern=_UUID4)
    proof: Proof


class AccountReauth(BaseModel):
    """Запрашивает повторную аутентификацию для точного пути операции."""

    model_config = _STRICT
    action: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=12, max_length=512)


class AccountVerify(BaseModel):
    """Подтверждает challenge повторной аутентификации."""

    model_config = _STRICT
    challenge_id: str = Field(pattern=_UUID4)
    proof: Proof


class AccountPassword(BaseModel):
    """Принимает grant и новый пароль владельца."""

    model_config = _STRICT
    grant_id: str = Field(pattern=_UUID4)
    new_password: str = Field(min_length=12, max_length=512)


class ContactValue(BaseModel):
    """Описывает канал и значение контакта."""

    model_config = _STRICT
    channel: Literal["email", "sms"]
    value: str = Field(min_length=3, max_length=320)


class ContactStart(BaseModel):
    """Начинает смену контакта после выдачи grant."""

    model_config = _STRICT
    grant_id: str = Field(pattern=_UUID4)
    contact: ContactValue


class ContactVerify(BaseModel):
    """Подтверждает одноразовый код контакта."""

    model_config = _STRICT
    challenge_id: str = Field(pattern=_UUID4)
    code: str = Field(pattern=r"^[0-9]{6}$")


class FactorStart(BaseModel):
    """Начинает подготовку нового фактора."""

    model_config = _STRICT
    grant_id: str = Field(pattern=_UUID4)
    method: Literal["totp", "passkey"]


class FactorVerifyTotp(BaseModel):
    """Подтверждает подготовленный TOTP."""

    model_config = _STRICT
    setup_id: str = Field(pattern=_UUID4)
    code: str = Field(pattern=r"^[0-9]{6}$")


class FactorVerifyPasskey(BaseModel):
    """Подтверждает подготовленный passkey."""

    model_config = _STRICT
    setup_id: str = Field(pattern=_UUID4)
    credential: dict[str, Any]


class FactorRemove(BaseModel):
    """Удаляет фактор после явного подтверждения."""

    model_config = _STRICT
    grant_id: str = Field(pattern=_UUID4)
    factor_id: str = Field(pattern=_UUID4)
    confirm: bool

    @field_validator("confirm", mode="before")
    @classmethod
    def _confirm_true(cls, value: object) -> bool:
        """Отклоняет confirm, если это не булево true."""
        return _require_confirm_true(value)


class BackupRotate(BaseModel):
    """Запускает выпуск нового набора резервных кодов."""

    model_config = _STRICT
    grant_id: str = Field(pattern=_UUID4)
    confirm: bool

    @field_validator("confirm", mode="before")
    @classmethod
    def _confirm_true(cls, value: object) -> bool:
        """Отклоняет confirm, если это не булево true."""
        return _require_confirm_true(value)


class BackupConfirm(BaseModel):
    """Подтверждает выбранный резервный код."""

    model_config = _STRICT
    set_id: str = Field(pattern=_UUID4)
    number: int = Field(ge=1, le=10)
    code: str = Field(min_length=32, max_length=32, pattern=r"^[0-9a-f]{32}$")


class AccountCancel(BaseModel):
    """Отменяет незавершённую операцию владельца."""

    model_config = _STRICT
    pending_id: str = Field(pattern=_UUID4)


class DeviceRevoke(BaseModel):
    """Отзывает устройство после явного подтверждения."""

    model_config = _STRICT
    grant_id: str = Field(pattern=_UUID4)
    device_id: str = Field(pattern=_UUID4)
    confirm: bool

    @field_validator("confirm", mode="before")
    @classmethod
    def _confirm_true(cls, value: object) -> bool:
        """Отклоняет confirm, если это не булево true."""
        return _require_confirm_true(value)


class DeviceRenew(BaseModel):
    """Принимает CSR для продления листа текущего устройства."""

    model_config = _STRICT
    attempt_id: str = Field(pattern=_UUID4)
    csr: str = Field(min_length=1, max_length=32768)


class DeviceStatus(BaseModel):
    """Запрашивает состояние продления без повторной выдачи секрета."""

    model_config = _STRICT
    attempt_id: str = Field(pattern=_UUID4)


def device_fingerprint(request: Request) -> bytes:
    """Проверяет один сертификат, переданный шлюзом через закрытый сокет."""
    values = request.headers.getlist("x-client-cert-der")
    if len(values) != 1 or len(values[0]) > 44000:
        raise IdentityError("missing device")
    try:
        der = b64decode(values[0], validate=True)
    except ValueError as exc:
        raise IdentityError("invalid DER") from exc
    settings = getattr(request.app.state, "settings", None)
    issuers = settings.trusted_issuers if settings is not None else (request.app.state.root,)
    return verify_device_certificate(der, issuers)


def bearer(request: Request) -> str:
    """Требует один заголовок авторизации с непрозрачным токеном."""
    values = request.headers.getlist("authorization")
    if len(values) != 1 or not re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}", values[0], re.ASCII | re.IGNORECASE):
        raise IdentityError("missing token")
    return values[0][7:]


async def current_subject(request: Request) -> UUID:
    """Возвращает владельца актуальной сессии для пользовательских операций."""
    return await request.app.state.sessions.authenticate(device_fingerprint(request), bearer(request))


async def current_context(request: Request) -> SessionContext:
    """Возвращает полный контекст сессии для операций аккаунта."""
    return await request.app.state.sessions.authenticate_context(device_fingerprint(request), bearer(request))


def require_request_id(request: Request) -> UUID:
    """Требует канонический UUIDv4 в заголовке X-Request-ID."""
    values = request.headers.getlist("x-request-id")
    if len(values) != 1:
        raise HTTPException(400, "invalid_request")
    try:
        return UUID(validate_request_id(values[0]))
    except RuntimeProtocolError as exc:
        raise HTTPException(400, "invalid_request") from exc


def bound_request_hash(request: Request, fingerprint: bytes, access_hash: bytes | None = None) -> bytes:
    """Строит хеш повтора по методу, пути, телу, устройству и сессии."""
    return request_digest(
        request.method,
        request.scope["path"],
        request.state.raw_body or b"",
        fingerprint,
        access_hash,
    )


T = TypeVar("T", bound=BaseModel)


def _parse(request: Request, model: type[T]) -> T:
    """Разбирает JSON с запретом лишних полей без отражения секретов в ответе."""
    try:
        return model.model_validate(request.state.payload)
    except ValidationError as exc:
        raise HTTPException(422, "invalid_request") from exc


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


@router.post("/session/start")
async def session_start(request: Request) -> JSONResponse:
    """Открывает сессию без MFA либо возвращает challenge второго фактора."""
    identity = device_fingerprint(request)
    details = _parse(request, Credentials)
    request_id = require_request_id(request)
    status, body = await request.app.state.sessions.start_session(
        identity,
        details.login,
        details.password,
        request_id,
        bound_request_hash(request, identity),
    )
    return JSONResponse(body, status_code=status)


@router.post("/session/verify")
async def session_verify(request: Request) -> dict[str, str]:
    """Выдаёт пару токенов после проверки TOTP или passkey."""
    identity = device_fingerprint(request)
    details = _parse(request, SessionVerify)
    request_id = require_request_id(request)
    return await request.app.state.sessions.verify_session(
        identity,
        UUID(details.challenge_id),
        details.proof.model_dump(),
        request_id,
        bound_request_hash(request, identity),
    )


@router.post("/account/get")
async def account_get(request: Request) -> dict[str, Any]:
    """Возвращает состояние аккаунта текущего владельца."""
    _parse(request, EmptyBody)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    return await request.app.state.account.get_account(
        ctx, request_id, bound_request_hash(request, ctx.fingerprint, ctx.access_hash)
    )


@router.post("/account/reauth")
async def account_reauth(request: Request) -> JSONResponse:
    """Проверяет пароль и выдаёт grant либо challenge MFA."""
    details = _parse(request, AccountReauth)
    if details.action not in GRANT_ACTIONS:
        raise HTTPException(422, "invalid_request")
    ctx = await current_context(request)
    request_id = require_request_id(request)
    status, body = await request.app.state.account.reauth(
        ctx,
        details.action,
        details.password,
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )
    return JSONResponse(body, status_code=status)


@router.post("/account/verify")
async def account_verify(request: Request) -> dict[str, Any]:
    """Выдаёт grant после проверки второго фактора."""
    details = _parse(request, AccountVerify)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    return await request.app.state.account.verify_reauth(
        ctx,
        UUID(details.challenge_id),
        details.proof.model_dump(),
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )


@router.post("/account/password")
async def account_password(request: Request) -> dict[str, bool]:
    """Меняет пароль и отзывает все сессии владельца."""
    details = _parse(request, AccountPassword)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    return await request.app.state.account.change_password(
        ctx,
        UUID(details.grant_id),
        details.new_password,
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )


@router.post("/account/contact/start")
async def account_contact_start(request: Request) -> JSONResponse:
    """Начинает проверку нового контакта и ставит доставку в outbox."""
    details = _parse(request, ContactStart)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    body = await request.app.state.account.start_contact(
        ctx,
        UUID(details.grant_id),
        details.contact.channel,
        details.contact.value,
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )
    return JSONResponse(body, status_code=202)


@router.post("/account/contact/verify")
async def account_contact_verify(request: Request) -> dict[str, bool]:
    """Подтверждает код и сохраняет новый контакт канала."""
    details = _parse(request, ContactVerify)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    return await request.app.state.account.verify_contact(
        ctx,
        UUID(details.challenge_id),
        details.code,
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )


@router.post("/account/factors/start")
async def account_factors_start(request: Request) -> JSONResponse:
    """Готовит новый фактор и однократно возвращает setup."""
    details = _parse(request, FactorStart)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    body = await request.app.state.account.start_factor(
        ctx,
        UUID(details.grant_id),
        details.method,
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )
    return JSONResponse(body, status_code=200)


@router.post("/account/factors/verify")
async def account_factors_verify(request: Request) -> JSONResponse:
    """Проверяет setup и возвращает фактор либо набор резервных кодов."""
    payload = request.state.payload if isinstance(request.state.payload, dict) else {}
    if "code" in payload:
        details = _parse(request, FactorVerifyTotp)
        setup_id, code, credential = UUID(details.setup_id), details.code, None
    elif "credential" in payload:
        parsed = _parse(request, FactorVerifyPasskey)
        setup_id, code, credential = UUID(parsed.setup_id), None, parsed.credential
    else:
        raise HTTPException(422, "invalid_request")
    ctx = await current_context(request)
    request_id = require_request_id(request)
    status, body = await request.app.state.account.verify_factor(
        ctx,
        setup_id,
        code=code,
        credential=credential,
        request_id=request_id,
        request_hash=bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )
    return JSONResponse(body, status_code=status)


@router.post("/account/factors/remove")
async def account_factors_remove(request: Request) -> dict[str, bool]:
    """Удаляет фактор, сохраняя хотя бы один обязательный метод MFA."""
    details = _parse(request, FactorRemove)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    return await request.app.state.account.remove_factor(
        ctx,
        UUID(details.grant_id),
        UUID(details.factor_id),
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )


@router.post("/account/backup/rotate")
async def account_backup_rotate(request: Request) -> JSONResponse:
    """Готовит новый набор резервных кодов и однократно возвращает его."""
    details = _parse(request, BackupRotate)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    body = await request.app.state.account.rotate_backup(
        ctx,
        UUID(details.grant_id),
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )
    return JSONResponse(body, status_code=202)


@router.post("/account/backup/confirm")
async def account_backup_confirm(request: Request) -> dict[str, int]:
    """Подтверждает набор резервных кодов и активирует связанный фактор."""
    details = _parse(request, BackupConfirm)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    return await request.app.state.account.confirm_backup(
        ctx,
        UUID(details.set_id),
        details.number,
        details.code,
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )


@router.post("/account/cancel")
async def account_cancel(request: Request) -> dict[str, bool]:
    """Отменяет свой незавершённый challenge, setup или набор."""
    details = _parse(request, AccountCancel)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    return await request.app.state.account.cancel_pending(
        ctx,
        UUID(details.pending_id),
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )


@router.post("/devices/revoke")
async def devices_revoke(request: Request) -> dict[str, bool]:
    """Отзывает устройство владельца и все его сессии."""
    details = _parse(request, DeviceRevoke)
    ctx = await current_context(request)
    request_id = require_request_id(request)
    return await request.app.state.account.revoke_device(
        ctx,
        UUID(details.grant_id),
        UUID(details.device_id),
        request_id,
        bound_request_hash(request, ctx.fingerprint, ctx.access_hash),
    )


@router.post("/devices/renew")
async def devices_renew(request: Request) -> JSONResponse:
    """Продлевает лист текущего устройства и сохраняет прежний сертификат до нового входа."""
    details = _parse(request, DeviceRenew)
    context = await current_context(request)
    raw, _csr, key = decode_csr(details.csr)
    proofs = request.headers.getlist("x-device-proof")
    if len(proofs) != 1 or not proofs[0]:
        raise HTTPException(403, "proof_required")
    request_id = str(require_request_id(request))
    verify_device_proof(key, "/user/v1/devices/renew", request_id, request.state.raw_body, proofs[0])
    status, body = await complete_renewal(
        request, UUID(details.attempt_id), details.csr, request_id, context,
    )
    return JSONResponse(body, status_code=status)


@router.post("/devices/status", response_model=None)
async def devices_status(request: Request) -> dict | JSONResponse:
    """Возвращает состояние собственного продления либо квитанцию bound без токенов."""
    details = _parse(request, DeviceStatus)
    context = await current_context(request)
    request_id = str(require_request_id(request))
    row = await request.app.state.user_store.pool.fetchrow(
        "SELECT state,expires_at FROM enrollments WHERE attempt_id=$1 AND subject=$2 AND purpose='renew'",
        UUID(details.attempt_id), context.subject,
    )
    if not row:
        raise HTTPException(404, "not_found")
    if row["state"] in {"issuing", "bound"}:
        status, body = await finish_issuance(
            request, UUID(details.attempt_id), request_id, reconcile_first=True,
        )
        return JSONResponse(body, status_code=status)
    return {
        "attempt_id": details.attempt_id,
        "state": row["state"],
        "expires_at": format_rfc3339(row["expires_at"]),
    }
