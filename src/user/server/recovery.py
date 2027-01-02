"""Реализует вспомогательные примитивы восстановления доступа и постановки доставки для B2."""

from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
import secrets
from typing import Any
from uuid import UUID

import asyncpg

from .factors import (
    WebAuthnConfig,
    active_factor_methods,
    active_passkey_credential_ids,
    build_passkey_creation_options,
    build_totp_uri,
    generate_backup_codes,
    generate_otp_code,
    generate_totp_secret,
    normalize_contact,
    verify_enrolled_factor,
    verify_passkey_registration,
    verify_totp_code,
)
from .identity import IdentityError
from .storage import IdentityTransaction, ProofScope, UserStore

CONTACT_RESEND_INTERVAL = timedelta(seconds=60)


async def enqueue_contact_challenge(
    tx: IdentityTransaction,
    scope: ProofScope,
    channel: str,
    value: str,
    *,
    payload: dict[str, Any] | None = None,
) -> tuple[UUID, datetime, datetime]:
    """Создаёт challenge контакта и зашифрованное задание outbox без возврата кода наружу.

    Аргументы:
        tx: Открытая транзакция идентификации.
        scope: Контекст challenge с purpose в ('register', 'recover', 'contact') и contact_hash.
        channel: Канал доставки ('email' или 'sms').
        value: Ненормализованный адрес или номер получателя.
        payload: Дополнительные метаданные challenge без секретов.

    Возвращает:
        Кортеж (challenge_id, expires_at, resend_at).
    """
    normalized = normalize_contact(channel, value)
    expected_hash = tx.store.digest("contact:" + channel, normalized.encode())
    if scope.contact_hash != expected_hash:
        raise IdentityError("invalid contact")
    code = generate_otp_code()
    challenge_payload = {**(payload or {}), "channel": channel, "value": normalized}
    delivery_payload = {"channel": channel, "value": normalized}
    challenge_id = await tx.challenge(scope, challenge_payload, code=code, delivery=delivery_payload)
    row = await tx.db.fetchrow("SELECT created_at, expires_at FROM challenges WHERE challenge_id=$1", challenge_id)
    resend_at = row["created_at"] + CONTACT_RESEND_INTERVAL
    return challenge_id, row["expires_at"], resend_at


async def verify_contact_challenge(
    tx: IdentityTransaction,
    challenge_id: UUID,
    scope: ProofScope,
    code: str,
) -> dict[str, Any] | None:
    """Проверяет одноразовый код контакта и при совпадении погашает challenge."""
    return await tx.consume(challenge_id, scope, code=code)


async def build_recovery_factor_options(
    db: asyncpg.Connection,
    store: UserStore,
    subject: UUID,
    webauthn: WebAuthnConfig,
) -> tuple[list[str], dict[str, Any] | None, str | None]:
    """Возвращает доступные при восстановлении методы MFA, включая резервный код при наличии."""
    methods, options, challenge = await active_factor_methods(db, store, subject, webauthn)
    has_backup = await db.fetchval(
        """SELECT 1 FROM backup_sets b JOIN backup_codes c USING(set_id)
           WHERE b.subject=$1 AND b.activated_at IS NOT NULL AND b.revoked_at IS NULL
             AND c.consumed_at IS NULL LIMIT 1""",
        subject,
    )
    if has_backup:
        methods.append("backup")
    return methods, options, challenge


async def consume_backup_code(
    tx: IdentityTransaction,
    attempt_id: UUID,
    csr_sha256: bytes,
    code: str,
) -> bool:
    """Атомарно расходует резервный код и закрепляет замену факторов за данной попыткой."""
    if not isinstance(code, str) or not code:
        return False
    return await tx.recover_code(attempt_id, csr_sha256, code)


async def verify_recovery_factor(
    tx: IdentityTransaction,
    attempt_id: UUID,
    csr_sha256: bytes,
    proof: dict[str, Any],
    webauthn: WebAuthnConfig,
    *,
    expected_webauthn_challenge: str | None = None,
    now: float | None = None,
) -> str:
    """Проверяет равносильное доказательство фактора при восстановлении утраченного устройства.

    Возвращает:
        Новое состояние попытки ('ready' для TOTP/passkey или 'replacement' для резервного кода).

    Вызывает:
        IdentityError: Если попытка не в состоянии 'factor' или доказательство недействительно.
    """
    row = await tx.attempt(attempt_id, csr_sha256)
    if row["purpose"] != "recover" or row["state"] != "factor" or row["subject"] is None:
        raise IdentityError("invalid recovery")
    kind = proof.get("kind")
    if kind == "backup":
        code = proof.get("code")
        if not isinstance(code, str) or not await consume_backup_code(tx, attempt_id, csr_sha256, code):
            raise IdentityError("invalid_proof")
        return "replacement"
    if kind in ("totp", "passkey"):
        ok = await verify_enrolled_factor(
            tx.db,
            tx.store,
            row["subject"],
            proof,
            webauthn,
            expected_webauthn_challenge=expected_webauthn_challenge,
            now=now,
        )
        if not ok:
            raise IdentityError("invalid_proof")
        await tx.advance(attempt_id, csr_sha256, "factor", "ready")
        return "ready"
    raise IdentityError("invalid_proof")


async def prepare_password_reset(
    new_password: str,
    derive: Callable[[str, bytes], Awaitable[bytes]],
) -> tuple[bytes, bytes]:
    """Вычисляет соль и хеш нового пароля вне транзакции БД с проверкой длины в Unicode-скалярах."""
    if not isinstance(new_password, str) or not 12 <= len(new_password) <= 512:
        raise IdentityError("invalid password")
    salt = secrets.token_bytes(16)
    digest = await derive(new_password, salt)
    return salt, digest


async def admit_factor_preserving_recovery(
    tx: IdentityTransaction,
    attempt_id: UUID,
    csr_sha256: bytes,
    request_id: UUID,
    password_material: tuple[bytes, bytes],
    payload: dict[str, Any] | None = None,
) -> None:
    """Фиксирует допуск восстановления с новым паролем и сохранением действующих факторов при bind."""
    row = await tx.attempt(attempt_id, csr_sha256)
    if row["purpose"] != "recover" or row["state"] != "ready":
        raise IdentityError("invalid recovery")
    await tx.admit(
        attempt_id,
        csr_sha256,
        request_id,
        "recover",
        payload or {},
        new_password=password_material,
    )


async def start_recovery_replacement_setup(
    tx: IdentityTransaction,
    attempt_id: UUID,
    csr_sha256: bytes,
    method: str,
    webauthn: WebAuthnConfig,
    account_label: str,
) -> dict[str, Any]:
    """Переводит восстановление по резервному коду из replacement в setup и готовит новый фактор."""
    row = await tx.attempt(attempt_id, csr_sha256)
    if row["purpose"] != "recover" or row["state"] != "replacement" or row["subject"] is None:
        raise IdentityError("invalid recovery")
    subject = row["subject"]
    scope = ProofScope("setup", subject, row["security_version"], attempt_id=attempt_id, csr_sha256=csr_sha256)
    await tx.advance(attempt_id, csr_sha256, "replacement", "setup")
    if method == "totp":
        secret_b32 = generate_totp_secret()
        setup_id = await tx.challenge(scope, {"method": "totp", "secret": secret_b32})
        expires_at = await tx.db.fetchval("SELECT expires_at FROM challenges WHERE challenge_id=$1", setup_id)
        return {
            "setup_id": setup_id,
            "method": "totp",
            "expires_at": expires_at,
            "uri": build_totp_uri(secret_b32, account_label),
        }
    if method == "passkey":
        excluded = await active_passkey_credential_ids(tx.db, tx.store, subject)
        options, challenge_b64 = build_passkey_creation_options(webauthn, subject, account_label, excluded)
        setup_id = await tx.challenge(scope, {"method": "passkey", "webauthn_challenge": challenge_b64})
        expires_at = await tx.db.fetchval("SELECT expires_at FROM challenges WHERE challenge_id=$1", setup_id)
        return {
            "setup_id": setup_id,
            "method": "passkey",
            "expires_at": expires_at,
            "options": options,
        }
    raise IdentityError("unsupported method")


async def activate_recovery_replacement_setup(
    tx: IdentityTransaction,
    attempt_id: UUID,
    csr_sha256: bytes,
    setup_id: UUID,
    *,
    code: str | None = None,
    credential: dict[str, Any] | None = None,
    webauthn: WebAuthnConfig,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Проверяет новый фактор замены и подготавливает новый набор из десяти резервных кодов."""
    row = await tx.attempt(attempt_id, csr_sha256)
    if row["purpose"] != "recover" or row["state"] != "setup" or row["subject"] is None:
        raise IdentityError("invalid recovery")
    subject = row["subject"]
    version = row["security_version"]
    setup_scope = ProofScope("setup", subject, version, attempt_id=attempt_id, csr_sha256=csr_sha256)
    challenge_row = await tx.db.fetchrow(
        """SELECT payload_ciphertext FROM challenges
           WHERE challenge_id=$1 AND attempt_id=$2 AND subject=$3 AND purpose='setup'
             AND consumed_at IS NULL AND cancelled_at IS NULL AND attempts<5
             AND expires_at>clock_timestamp() FOR UPDATE""",
        setup_id,
        attempt_id,
        subject,
    )
    if challenge_row is None or challenge_row["payload_ciphertext"] is None:
        raise IdentityError("invalid setup")
    details = tx.store.unseal(challenge_row["payload_ciphertext"], b"challenge:" + setup_id.bytes)
    method = details["method"]
    factor_payload: dict[str, Any]
    cred_hash: bytes | None = None
    last_step: int | None = None
    sign_count: int | None = None
    if method == "totp":
        if code is None or credential is not None:
            raise IdentityError("invalid_proof")
        matched_step = verify_totp_code(details["secret"], code, now=now)
        if matched_step is None:
            await tx.consume(setup_id, setup_scope, verified=False)
            return None
        factor_payload = {"secret": details["secret"]}
        last_step = matched_step
    elif method == "passkey":
        if credential is None or code is not None:
            raise IdentityError("invalid_proof")
        try:
            reg = verify_passkey_registration(credential, details["webauthn_challenge"], webauthn)
        except IdentityError:
            await tx.consume(setup_id, setup_scope, verified=False)
            return None
        factor_payload = {
            "credential_id": reg.credential_id,
            "public_key_der_b64": reg.public_key_der_b64,
            "algorithm": reg.algorithm,
        }
        cred_hash = reg.credential_hash
        sign_count = reg.sign_count
    else:
        raise IdentityError("invalid setup")
    await tx.consume(setup_id, setup_scope, verified=True)
    factor_id = await tx.stage_factor(setup_id, subject, method, factor_payload, credential_hash=cred_hash)
    if last_step is not None:
        await tx.db.execute("UPDATE factors SET last_step=$2 WHERE factor_id=$1", factor_id, last_step)
    if sign_count is not None:
        await tx.db.execute("UPDATE factors SET sign_count=$2 WHERE factor_id=$1", factor_id, sign_count)
    await tx.advance(attempt_id, csr_sha256, "setup", "backup_pending")
    codes = generate_backup_codes()
    backup_scope = ProofScope("backup", subject, version, attempt_id=attempt_id, csr_sha256=csr_sha256)
    set_id, verify_number = await tx.stage_codes(backup_scope, codes, factor_id=factor_id)
    expires_at = await tx.db.fetchval("SELECT expires_at FROM challenges WHERE challenge_id=$1", set_id)
    return {
        "set_id": set_id,
        "codes": [{"number": idx, "code": item} for idx, item in enumerate(codes, 1)],
        "verify_number": verify_number,
        "expires_at": expires_at,
    }


async def confirm_recovery_backup_set(
    tx: IdentityTransaction,
    attempt_id: UUID,
    csr_sha256: bytes,
    set_id: UUID,
    number: int,
    code: str,
) -> bool:
    """Подтверждает новый набор резервных кодов и переводит восстановление в ready."""
    row = await tx.attempt(attempt_id, csr_sha256)
    if row["purpose"] != "recover" or row["state"] != "backup_pending" or row["subject"] is None:
        raise IdentityError("invalid recovery")
    backup_scope = ProofScope(
        "backup",
        row["subject"],
        row["security_version"],
        attempt_id=attempt_id,
        csr_sha256=csr_sha256,
    )
    return await tx.confirm_codes(set_id, backup_scope, number, code)


async def restart_recovery_setup(tx: IdentityTransaction, attempt_id: UUID, csr_sha256: bytes) -> None:
    """Отменяет подготовленные материалы замены и возвращает попытку в состояние replacement."""
    row = await tx.attempt(attempt_id, csr_sha256)
    if row["purpose"] != "recover" or row["state"] not in ("setup", "backup_pending") or row["subject"] is None:
        raise IdentityError("invalid recovery")
    await tx.db.execute(
        """UPDATE challenges SET cancelled_at=clock_timestamp(), payload_ciphertext=NULL
           WHERE attempt_id=$1 AND purpose IN ('setup', 'backup')
             AND consumed_at IS NULL AND cancelled_at IS NULL""",
        attempt_id,
    )
    await tx.db.execute(
        """UPDATE backup_sets b SET revoked_at=clock_timestamp()
           FROM challenges c WHERE c.challenge_id=b.set_id AND c.attempt_id=$1
             AND b.activated_at IS NULL AND b.revoked_at IS NULL""",
        attempt_id,
    )
    await tx.db.execute(
        """UPDATE factors f SET revoked_at=clock_timestamp(), payload_ciphertext=NULL
           FROM challenges c WHERE c.challenge_id=f.setup_id AND c.attempt_id=$1
             AND f.activated_at IS NULL AND f.revoked_at IS NULL""",
        attempt_id,
    )
    await tx.db.execute("UPDATE enrollments SET state='replacement' WHERE attempt_id=$1", attempt_id)
