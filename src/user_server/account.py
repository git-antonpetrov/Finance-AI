"""Управляет настройками владельца, повторной аутентификацией и одноразовыми разрешениями."""

from datetime import timedelta
import hmac
import secrets
from typing import Any
from uuid import UUID

import asyncpg

from .factors import (
    active_factor_methods,
    active_passkey_credential_ids,
    build_passkey_creation_options,
    build_totp_uri,
    format_rfc3339,
    generate_backup_codes,
    generate_totp_secret,
    normalize_contact,
    verify_enrolled_factor,
    verify_passkey_registration,
    verify_totp_code,
)
from .identity import IdentityError
from .recovery import CONTACT_RESEND_INTERVAL, enqueue_contact_challenge, verify_contact_challenge
from .sessions import SessionContext, SessionExpired, SessionService, _map_receipt_error
from .storage import (
    IdentityTransaction,
    ProofScope,
    Throttled,
    UserStore,
    fail_locked_challenge,
    lock_device,
    lock_owner,
)

GRANT_ACTIONS = frozenset(
    {
        "/account/password",
        "/account/contact/start",
        "/account/factors/start",
        "/account/factors/remove",
        "/account/backup/rotate",
        "/devices/revoke",
    }
)
ACCOUNT_THROTTLE_LIMIT = 10
ACCOUNT_THROTTLE_WINDOW = timedelta(minutes=5)


class StateConflict(Exception):
    """Указывает на конфликт текущего состояния защиты или незавершённой операции."""


class ResourceMissing(Exception):
    """Указывает на отсутствие ресурса у текущего владельца."""


def owner_scope(
    ctx: SessionContext,
    purpose: str,
    *,
    action: str | None = None,
    contact_hash: bytes | None = None,
) -> ProofScope:
    """Собирает привязку доказательства к субъекту, сессии, устройству и версии защиты."""
    return ProofScope(
        purpose,
        ctx.subject,
        ctx.security_version,
        fingerprint=ctx.fingerprint,
        access_hash=ctx.access_hash,
        action=action,
        contact_hash=contact_hash,
    )


class AccountService:
    """Выполняет чтение аккаунта, выдачу grant и изменения факторов под блокировкой владельца."""

    def __init__(self, store: UserStore, sessions: SessionService) -> None:
        """Связывает хранилище, проверку пароля и параметры WebAuthn."""
        self.store = store
        self.sessions = sessions
        self.webauthn = sessions.webauthn

    async def _throttle(self, ctx: SessionContext, extra: dict[str, bytes] | None = None) -> None:
        """Учитывает попытки по устройству и владельцу до изменения состояния."""
        buckets = {"account_device": ctx.fingerprint, "account_owner": ctx.subject.bytes}
        if extra:
            buckets.update(extra)
        await self.store.throttle(buckets, ACCOUNT_THROTTLE_LIMIT, ACCOUNT_THROTTLE_WINDOW)

    async def _enforce_contact_resend(self, db: asyncpg.Connection, subject: UUID, channel: str) -> None:
        """Запрещает повторную отправку кода того же канала раньше чем через 60 секунд."""
        rows = await db.fetch(
            """SELECT challenge_id, payload_ciphertext, created_at FROM challenges
               WHERE subject=$1 AND purpose='contact'
                 AND created_at > clock_timestamp() - $2::interval
               ORDER BY created_at DESC""",
            subject,
            CONTACT_RESEND_INTERVAL,
        )
        now = await db.fetchval("SELECT clock_timestamp()")
        for row in rows:
            if row["payload_ciphertext"] is None:
                continue
            details = self.store.unseal(row["payload_ciphertext"], b"challenge:" + row["challenge_id"].bytes)
            if details.get("channel") != channel:
                continue
            retry = int((row["created_at"] + CONTACT_RESEND_INTERVAL - now).total_seconds())
            raise Throttled(max(1, retry))

    async def _begin(
        self,
        db: asyncpg.Connection,
        ctx: SessionContext,
        request_id: UUID,
        request_hash: bytes,
    ) -> tuple[IdentityTransaction, dict[str, Any] | None]:
        """Открывает квитанцию повтора и сверяет актуальную версию защиты."""
        tx = IdentityTransaction(self.store, db)
        try:
            cached = await tx.request(request_id, request_hash)
        except IdentityError as exc:
            raise _map_receipt_error(exc) from exc
        if cached is not None:
            return tx, cached
        if await lock_device(db, ctx.fingerprint) != ctx.subject:
            raise IdentityError("invalid_proof")
        await tx.owner(ctx.subject, ctx.security_version)
        return tx, None

    async def _account_label(self, db: asyncpg.Connection, subject: UUID) -> str:
        """Возвращает восстановимый логин либо нейтральную метку без обращения хеша."""
        encrypted = await db.fetchval("SELECT login_ciphertext FROM profiles WHERE subject=$1", subject)
        if not encrypted:
            return "user"
        return self.store.unseal(encrypted, b"login:" + subject.bytes)["login"]

    async def get_account(self, ctx: SessionContext, request_id: UUID, request_hash: bytes) -> dict[str, Any]:
        """Возвращает логин, контакты, факторы, остаток резервных кодов и устройства владельца."""
        await self._throttle(ctx)
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            login = None
            encrypted_login = await db.fetchval("SELECT login_ciphertext FROM profiles WHERE subject=$1", ctx.subject)
            if encrypted_login:
                login = self.store.unseal(encrypted_login, b"login:" + ctx.subject.bytes)["login"]
            contacts = []
            for row in await db.fetch(
                """SELECT channel, contact_hash, contact_ciphertext FROM verified_contacts
                   WHERE subject=$1 ORDER BY channel""",
                ctx.subject,
            ):
                value = self.store.unseal(
                    row["contact_ciphertext"],
                    b"contact:" + ctx.subject.bytes + row["contact_hash"],
                )["value"]
                contacts.append({"channel": row["channel"], "value": value, "verified": True})
            factors = [
                {
                    "factor_id": str(row["factor_id"]),
                    "method": row["method"],
                    "created_at": format_rfc3339(row["created_at"]),
                }
                for row in await db.fetch(
                    """SELECT factor_id, method, created_at FROM factors
                       WHERE subject=$1 AND activated_at IS NOT NULL AND revoked_at IS NULL
                       ORDER BY created_at, factor_id""",
                    ctx.subject,
                )
            ]
            remaining = await db.fetchval(
                """SELECT count(*) FROM backup_codes c JOIN backup_sets b USING(set_id)
                   WHERE b.subject=$1 AND b.activated_at IS NOT NULL AND b.revoked_at IS NULL
                     AND c.consumed_at IS NULL""",
                ctx.subject,
            )
            devices = []
            for row in await db.fetch(
                """SELECT device_id, fingerprint, enrolled_at, not_after FROM devices
                   WHERE subject=$1 AND revoked_at IS NULL
                     AND (not_after IS NULL OR not_after>clock_timestamp())
                     AND (overlap_until IS NULL OR overlap_until>clock_timestamp())
                   ORDER BY enrolled_at, device_id""",
                ctx.subject,
            ):
                devices.append(
                    {
                        "device_id": str(row["device_id"]),
                        "current": row["fingerprint"] == ctx.fingerprint,
                        "created_at": format_rfc3339(row["enrolled_at"]),
                        "not_after": format_rfc3339(row["not_after"]) if row["not_after"] else None,
                    }
                )
            body = {
                "subject": str(ctx.subject),
                "login": login,
                "contacts": contacts,
                "factors": factors,
                "backup_remaining": int(remaining or 0),
                "devices": devices,
            }
            await tx.finish_request(request_id, request_hash, {"status": 200, "body": body})
            return body

    async def _issue_grant(
        self,
        tx: IdentityTransaction,
        ctx: SessionContext,
        action: str,
    ) -> dict[str, Any]:
        """Создаёт одноразовое разрешение на точный путь операции сроком пять минут."""
        grant_id = await tx.challenge(owner_scope(ctx, "grant", action=action), {"action": action})
        expires_at = await tx.db.fetchval("SELECT expires_at FROM challenges WHERE challenge_id=$1", grant_id)
        return {"grant_id": str(grant_id), "expires_at": format_rfc3339(expires_at)}

    async def reauth(
        self,
        ctx: SessionContext,
        action: str,
        password: str,
        request_id: UUID,
        request_hash: bytes,
    ) -> tuple[int, dict[str, Any]]:
        """Проверяет пароль и выдаёт grant либо challenge второго фактора."""
        if action not in GRANT_ACTIONS:
            raise IdentityError("invalid_request")
        await self._throttle(ctx)
        row = await self.store.pool.fetchrow(
            "SELECT password_salt, password_hash FROM profiles WHERE subject=$1",
            ctx.subject,
        )
        digest = await self.sessions.derive_password(password, row["password_salt"] if row else secrets.token_bytes(16))
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return int(cached["status"]), cached["body"]
            current = await db.fetchrow(
                "SELECT password_hash FROM profiles WHERE subject=$1 FOR SHARE",
                ctx.subject,
            )
            if not current or not hmac.compare_digest(digest, current["password_hash"]):
                raise IdentityError("invalid_proof")
            methods, options, webauthn_challenge = await active_factor_methods(
                db, self.store, ctx.subject, self.webauthn
            )
            if not methods:
                body = await self._issue_grant(tx, ctx, action)
                await tx.finish_request(request_id, request_hash, {"status": 200, "body": body})
                return 200, body
            payload: dict[str, Any] = {"methods": methods, "action": action}
            if webauthn_challenge is not None:
                payload["webauthn_challenge"] = webauthn_challenge
            challenge_id = await tx.challenge(owner_scope(ctx, "reauth", action=action), payload)
            expires_at = await db.fetchval("SELECT expires_at FROM challenges WHERE challenge_id=$1", challenge_id)
            body = {
                "challenge_id": str(challenge_id),
                "methods": methods,
                "expires_at": format_rfc3339(expires_at),
            }
            if options is not None:
                body["options"] = options
            await tx.finish_request(request_id, request_hash, {"status": 202, "body": body})
            return 202, body

    async def verify_reauth(
        self,
        ctx: SessionContext,
        challenge_id: UUID,
        proof: dict[str, Any],
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, Any]:
        """Выдаёт grant после проверки TOTP или passkey по challenge повторной аутентификации."""
        await self._throttle(ctx, {"account_challenge": challenge_id.bytes})
        failed_challenge = False
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            challenge = await db.fetchrow("SELECT * FROM challenges WHERE challenge_id=$1 FOR UPDATE", challenge_id)
            if (
                challenge is None
                or challenge["purpose"] != "reauth"
                or challenge["subject"] != ctx.subject
                or challenge["fingerprint"] != ctx.fingerprint
                or challenge["access_hash"] != ctx.access_hash
                or challenge["security_version"] != ctx.security_version
                or challenge["consumed_at"] is not None
                or challenge["cancelled_at"] is not None
                or challenge["attempts"] >= 5
            ):
                raise IdentityError("invalid_proof")
            if not await db.fetchval("SELECT clock_timestamp() < $1::timestamptz", challenge["expires_at"]):
                raise SessionExpired
            details = self.store.unseal(challenge["payload_ciphertext"], b"challenge:" + challenge_id.bytes)
            ok = await verify_enrolled_factor(
                db,
                self.store,
                ctx.subject,
                proof,
                self.webauthn,
                expected_webauthn_challenge=details.get("webauthn_challenge"),
            )
            if not ok:
                await fail_locked_challenge(db, challenge_id)
                failed_challenge = True
            else:
                await tx.consume(challenge_id, owner_scope(ctx, "reauth", action=challenge["action"]), verified=True)
                body = await self._issue_grant(tx, ctx, challenge["action"])
                await tx.finish_request(request_id, request_hash, {"status": 200, "body": body})
                return body
        if failed_challenge:
            raise IdentityError("invalid_proof")
        raise IdentityError("invalid_proof")

    async def _consume_grant(self, tx: IdentityTransaction, ctx: SessionContext, grant_id: UUID, action: str) -> None:
        """Погашает grant только для заявленного пути, сессии и версии защиты."""
        grant = await tx.db.fetchrow(
            "SELECT expires_at, consumed_at, cancelled_at FROM challenges WHERE challenge_id=$1 FOR UPDATE",
            grant_id,
        )
        if grant and grant["consumed_at"] is None and grant["cancelled_at"] is None:
            if not await tx.db.fetchval("SELECT clock_timestamp() < $1::timestamptz", grant["expires_at"]):
                raise SessionExpired
        details = await tx.consume(grant_id, owner_scope(ctx, "grant", action=action), verified=True)
        if details is None:
            raise IdentityError("invalid_proof")

    async def change_password(
        self,
        ctx: SessionContext,
        grant_id: UUID,
        new_password: str,
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, bool]:
        """Меняет пароль, повышает версию защиты и отзывает все сессии владельца."""
        if not isinstance(new_password, str) or not 12 <= len(new_password) <= 512:
            raise IdentityError("invalid_request")
        await self._throttle(ctx)
        salt = secrets.token_bytes(16)
        digest = await self.sessions.derive_password(new_password, salt)
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            await self._consume_grant(tx, ctx, grant_id, "/account/password")
            await db.execute(
                "UPDATE profiles SET password_salt=$2, password_hash=$3 WHERE subject=$1",
                ctx.subject,
                salt,
                digest,
            )
            await tx.invalidate(ctx.subject, ctx.security_version)
            body = {"changed": True}
            await tx.finish_request(request_id, request_hash, {"status": 200, "body": body})
            return body

    async def start_contact(
        self,
        ctx: SessionContext,
        grant_id: UUID,
        channel: str,
        value: str,
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, Any]:
        """Создаёт challenge смены контакта и ставит зашифрованную доставку в outbox."""
        try:
            normalized = normalize_contact(channel, value)
        except ValueError as exc:
            raise IdentityError("invalid_request") from exc
        contact_hash = self.store.digest("contact:" + channel, normalized.encode())
        await self._throttle(ctx, {"account_contact": contact_hash})
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            occupied = await db.fetchval(
                "SELECT subject FROM verified_contacts WHERE contact_hash=$1",
                contact_hash,
            )
            if occupied is not None and occupied != ctx.subject:
                raise StateConflict
            await self._consume_grant(tx, ctx, grant_id, "/account/contact/start")
            await self._enforce_contact_resend(db, ctx.subject, channel)
            scope = owner_scope(ctx, "contact", contact_hash=contact_hash)
            challenge_id, expires_at, resend_at = await enqueue_contact_challenge(tx, scope, channel, normalized)
            body = {
                "challenge_id": str(challenge_id),
                "expires_at": format_rfc3339(expires_at),
                "resend_at": format_rfc3339(resend_at),
            }
            await tx.finish_request(request_id, request_hash, {"status": 202, "body": body})
            return body

    async def verify_contact(
        self,
        ctx: SessionContext,
        challenge_id: UUID,
        code: str,
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, bool]:
        """Подтверждает код и заменяет контакт канала только после успешной проверки."""
        await self._throttle(ctx, {"account_challenge": challenge_id.bytes})
        failed_challenge = False
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            challenge = await db.fetchrow("SELECT * FROM challenges WHERE challenge_id=$1 FOR UPDATE", challenge_id)
            if (
                challenge is None
                or challenge["purpose"] != "contact"
                or challenge["subject"] != ctx.subject
                or challenge["fingerprint"] != ctx.fingerprint
                or challenge["access_hash"] != ctx.access_hash
                or challenge["security_version"] != ctx.security_version
            ):
                raise IdentityError("invalid_proof")
            if challenge["consumed_at"] is not None or challenge["cancelled_at"] is not None:
                raise IdentityError("invalid_proof")
            if not await db.fetchval("SELECT clock_timestamp() < $1::timestamptz", challenge["expires_at"]):
                raise SessionExpired
            scope = owner_scope(ctx, "contact", contact_hash=challenge["contact_hash"])
            details = await verify_contact_challenge(tx, challenge_id, scope, code)
            if details is None:
                failed_challenge = True
            else:
                try:
                    await tx.verified_contact(ctx.subject, details["channel"], details["value"])
                except asyncpg.UniqueViolationError as exc:
                    raise StateConflict from exc
                await tx.invalidate(ctx.subject, ctx.security_version, ctx.access_hash)
                await db.execute(
                    """UPDATE challenges SET cancelled_at=clock_timestamp(), payload_ciphertext=NULL
                       WHERE subject=$1 AND consumed_at IS NULL AND cancelled_at IS NULL""",
                    ctx.subject,
                )
                body = {"verified": True}
                await tx.finish_request(request_id, request_hash, {"status": 200, "body": body})
                return body
        if failed_challenge:
            raise IdentityError("invalid_proof")
        raise IdentityError("invalid_proof")

    async def start_factor(
        self,
        ctx: SessionContext,
        grant_id: UUID,
        method: str,
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, Any]:
        """Готовит setup TOTP или passkey и однократно возвращает секретные параметры."""
        if method not in ("totp", "passkey"):
            raise IdentityError("invalid_request")
        await self._throttle(ctx)
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            await self._consume_grant(tx, ctx, grant_id, "/account/factors/start")
            pending = await db.fetchval(
                """SELECT 1 FROM challenges WHERE subject=$1 AND purpose IN ('setup', 'backup')
                   AND consumed_at IS NULL AND cancelled_at IS NULL AND expires_at>clock_timestamp() LIMIT 1""",
                ctx.subject,
            )
            if pending:
                raise StateConflict
            label = await self._account_label(db, ctx.subject)
            scope = owner_scope(ctx, "setup")
            if method == "totp":
                secret_b32 = generate_totp_secret()
                setup_id = await tx.challenge(scope, {"method": "totp", "secret": secret_b32})
                expires_at = await db.fetchval("SELECT expires_at FROM challenges WHERE challenge_id=$1", setup_id)
                body = {
                    "setup_id": str(setup_id),
                    "method": "totp",
                    "expires_at": format_rfc3339(expires_at),
                    "uri": build_totp_uri(secret_b32, label),
                }
            else:
                excluded = await active_passkey_credential_ids(db, self.store, ctx.subject)
                options, challenge_b64 = build_passkey_creation_options(self.webauthn, ctx.subject, label, excluded)
                setup_id = await tx.challenge(scope, {"method": "passkey", "webauthn_challenge": challenge_b64})
                expires_at = await db.fetchval("SELECT expires_at FROM challenges WHERE challenge_id=$1", setup_id)
                body = {
                    "setup_id": str(setup_id),
                    "method": "passkey",
                    "expires_at": format_rfc3339(expires_at),
                    "options": options,
                }
            await tx.finish_request(request_id, request_hash, None)
            return body

    async def verify_factor(
        self,
        ctx: SessionContext,
        setup_id: UUID,
        *,
        code: str | None,
        credential: dict[str, Any] | None,
        request_id: UUID,
        request_hash: bytes,
    ) -> tuple[int, dict[str, Any]]:
        """Проверяет новый фактор: для первого готовит резервный набор, иначе активирует фактор."""
        await self._throttle(ctx, {"account_challenge": setup_id.bytes})
        failed_challenge = False
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return int(cached["status"]), cached["body"]
            challenge = await db.fetchrow("SELECT * FROM challenges WHERE challenge_id=$1 FOR UPDATE", setup_id)
            if (
                challenge is None
                or challenge["purpose"] != "setup"
                or challenge["subject"] != ctx.subject
                or challenge["fingerprint"] != ctx.fingerprint
                or challenge["access_hash"] != ctx.access_hash
                or challenge["security_version"] != ctx.security_version
                or challenge["consumed_at"] is not None
                or challenge["cancelled_at"] is not None
                or challenge["attempts"] >= 5
            ):
                raise IdentityError("invalid_proof")
            if not await db.fetchval("SELECT clock_timestamp() < $1::timestamptz", challenge["expires_at"]):
                raise SessionExpired
            details = self.store.unseal(challenge["payload_ciphertext"], b"challenge:" + setup_id.bytes)
            method = details["method"]
            factor_payload: dict[str, Any]
            cred_hash: bytes | None = None
            last_step: int | None = None
            sign_count: int | None = None
            if method == "totp":
                if code is None or credential is not None:
                    raise IdentityError("invalid_request")
                matched = verify_totp_code(details["secret"], code)
                if matched is None:
                    await fail_locked_challenge(db, setup_id)
                    failed_challenge = True
                else:
                    factor_payload = {"secret": details["secret"]}
                    last_step = matched
            elif method == "passkey":
                if credential is None or code is not None:
                    raise IdentityError("invalid_request")
                try:
                    registered = verify_passkey_registration(credential, details["webauthn_challenge"], self.webauthn)
                except IdentityError:
                    await fail_locked_challenge(db, setup_id)
                    failed_challenge = True
                else:
                    factor_payload = {
                        "credential_id": registered.credential_id,
                        "public_key_der_b64": registered.public_key_der_b64,
                        "algorithm": registered.algorithm,
                    }
                    cred_hash = registered.credential_hash
                    sign_count = registered.sign_count
            else:
                raise IdentityError("invalid_proof")
            if not failed_challenge:
                await tx.consume(setup_id, owner_scope(ctx, "setup"), verified=True)
                factor_id = await tx.stage_factor(
                    setup_id, ctx.subject, method, factor_payload, credential_hash=cred_hash
                )
                if last_step is not None:
                    await db.execute("UPDATE factors SET last_step=$2 WHERE factor_id=$1", factor_id, last_step)
                if sign_count is not None:
                    await db.execute("UPDATE factors SET sign_count=$2 WHERE factor_id=$1", factor_id, sign_count)
                has_active = await db.fetchval(
                    """SELECT 1 FROM factors WHERE subject=$1 AND activated_at IS NOT NULL
                       AND revoked_at IS NULL LIMIT 1""",
                    ctx.subject,
                )
                if not has_active:
                    codes = generate_backup_codes()
                    set_id, verify_number = await tx.stage_codes(
                        owner_scope(ctx, "backup"),
                        codes,
                        factor_id=factor_id,
                    )
                    expires_at = await db.fetchval("SELECT expires_at FROM challenges WHERE challenge_id=$1", set_id)
                    body = {
                        "set_id": str(set_id),
                        "codes": [{"number": index, "code": item} for index, item in enumerate(codes, 1)],
                        "verify_number": verify_number,
                        "expires_at": format_rfc3339(expires_at),
                    }
                    await tx.finish_request(request_id, request_hash, None)
                    return 202, body
                await db.execute(
                    "UPDATE factors SET activated_at=clock_timestamp() WHERE factor_id=$1 AND activated_at IS NULL",
                    factor_id,
                )
                await tx.invalidate(ctx.subject, ctx.security_version, ctx.access_hash)
                body = {"factor_id": str(factor_id)}
                await tx.finish_request(request_id, request_hash, {"status": 200, "body": body})
                return 200, body
        if failed_challenge:
            raise IdentityError("invalid_proof")
        raise IdentityError("invalid_proof")

    async def remove_factor(
        self,
        ctx: SessionContext,
        grant_id: UUID,
        factor_id: UUID,
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, bool]:
        """Отзывает фактор, запрещая удаление последнего обязательного метода MFA."""
        await self._throttle(ctx)
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            await self._consume_grant(tx, ctx, grant_id, "/account/factors/remove")
            await lock_owner(db, ctx.subject)
            active = await db.fetch(
                """SELECT factor_id FROM factors WHERE subject=$1 AND activated_at IS NOT NULL
                   AND revoked_at IS NULL FOR UPDATE""",
                ctx.subject,
            )
            identifiers = {row["factor_id"] for row in active}
            if factor_id not in identifiers:
                raise ResourceMissing
            if len(identifiers) <= 1:
                raise StateConflict
            await db.execute(
                """UPDATE factors SET revoked_at=clock_timestamp(), payload_ciphertext=NULL
                   WHERE factor_id=$1 AND subject=$2 AND revoked_at IS NULL""",
                factor_id,
                ctx.subject,
            )
            await tx.invalidate(ctx.subject, ctx.security_version, ctx.access_hash)
            body = {"removed": True}
            await tx.finish_request(request_id, request_hash, {"status": 200, "body": body})
            return body

    async def rotate_backup(
        self,
        ctx: SessionContext,
        grant_id: UUID,
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, Any]:
        """Готовит новый набор резервных кодов и однократно возвращает их владельцу."""
        await self._throttle(ctx)
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            await self._consume_grant(tx, ctx, grant_id, "/account/backup/rotate")
            has_factor = await db.fetchval(
                """SELECT 1 FROM factors WHERE subject=$1 AND activated_at IS NOT NULL
                   AND revoked_at IS NULL LIMIT 1""",
                ctx.subject,
            )
            if not has_factor:
                raise StateConflict
            await db.execute(
                """UPDATE backup_sets b SET revoked_at=clock_timestamp()
                   FROM challenges c
                   WHERE c.challenge_id=b.set_id AND b.subject=$1
                     AND b.activated_at IS NULL AND b.revoked_at IS NULL
                     AND c.expires_at<=clock_timestamp()""",
                ctx.subject,
            )
            await db.execute(
                """UPDATE challenges SET cancelled_at=clock_timestamp(), payload_ciphertext=NULL
                   WHERE subject=$1 AND purpose='backup' AND consumed_at IS NULL AND cancelled_at IS NULL
                     AND expires_at<=clock_timestamp()""",
                ctx.subject,
            )
            pending = await db.fetchval(
                """SELECT 1 FROM backup_sets b JOIN challenges c ON c.challenge_id=b.set_id
                   WHERE b.subject=$1 AND b.activated_at IS NULL AND b.revoked_at IS NULL
                     AND c.expires_at>clock_timestamp() LIMIT 1""",
                ctx.subject,
            )
            if pending:
                raise StateConflict
            codes = generate_backup_codes()
            set_id, verify_number = await tx.stage_codes(owner_scope(ctx, "backup"), codes)
            expires_at = await db.fetchval("SELECT expires_at FROM challenges WHERE challenge_id=$1", set_id)
            body = {
                "set_id": str(set_id),
                "codes": [{"number": index, "code": item} for index, item in enumerate(codes, 1)],
                "verify_number": verify_number,
                "expires_at": format_rfc3339(expires_at),
            }
            await tx.finish_request(request_id, request_hash, None)
            return body

    async def confirm_backup(
        self,
        ctx: SessionContext,
        set_id: UUID,
        number: int,
        code: str,
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, int]:
        """Подтверждает выбранный код, активирует набор и при первом MFA отзывает все сессии."""
        await self._throttle(ctx, {"account_challenge": set_id.bytes})
        failed_challenge = False
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            challenge = await db.fetchrow("SELECT * FROM challenges WHERE challenge_id=$1 FOR UPDATE", set_id)
            if (
                challenge is None
                or challenge["purpose"] != "backup"
                or challenge["subject"] != ctx.subject
                or challenge["fingerprint"] != ctx.fingerprint
                or challenge["access_hash"] != ctx.access_hash
            ):
                raise IdentityError("invalid_proof")
            if not await db.fetchval("SELECT clock_timestamp() < $1::timestamptz", challenge["expires_at"]):
                raise SessionExpired
            confirmed = await tx.confirm_codes(set_id, owner_scope(ctx, "backup"), number, code)
            if not confirmed:
                failed_challenge = True
            else:
                remaining = await db.fetchval(
                    """SELECT count(*) FROM backup_codes WHERE set_id=$1 AND consumed_at IS NULL""",
                    set_id,
                )
                body = {"backup_remaining": int(remaining or 0)}
                await tx.finish_request(request_id, request_hash, {"status": 200, "body": body})
                return body
        if failed_challenge:
            raise IdentityError("invalid_proof")
        raise IdentityError("invalid_proof")

    async def cancel_pending(
        self,
        ctx: SessionContext,
        pending_id: UUID,
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, bool]:
        """Отменяет свой незавершённый challenge, setup или набор резервных кодов."""
        await self._throttle(ctx)
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            row = await db.fetchrow(
                """SELECT * FROM challenges WHERE challenge_id=$1 AND subject=$2 AND fingerprint=$3
                   AND (access_hash IS NULL OR access_hash=$4) FOR UPDATE""",
                pending_id,
                ctx.subject,
                ctx.fingerprint,
                ctx.access_hash,
            )
            if row is None or row["consumed_at"] is not None or row["cancelled_at"] is not None:
                raise ResourceMissing
            pending_factor = None
            if row["purpose"] == "backup" and row["payload_ciphertext"]:
                pending_factor = self.store.unseal(row["payload_ciphertext"], b"challenge:" + pending_id.bytes).get(
                    "factor_id"
                )
            await db.execute(
                """UPDATE challenges SET cancelled_at=clock_timestamp(), payload_ciphertext=NULL
                   WHERE challenge_id=$1""",
                pending_id,
            )
            await db.execute(
                """UPDATE delivery_outbox SET state='cancelled', payload_ciphertext=NULL
                   WHERE challenge_id=$1 AND state IN ('queued', 'pending', 'unknown')""",
                pending_id,
            )
            await db.execute(
                """UPDATE backup_sets SET revoked_at=clock_timestamp()
                   WHERE set_id=$1 AND activated_at IS NULL AND revoked_at IS NULL""",
                pending_id,
            )
            await db.execute(
                """UPDATE factors SET revoked_at=clock_timestamp(), payload_ciphertext=NULL
                   WHERE setup_id=$1 AND activated_at IS NULL AND revoked_at IS NULL""",
                pending_id,
            )
            if pending_factor:
                await db.execute(
                    """UPDATE factors SET revoked_at=clock_timestamp(), payload_ciphertext=NULL
                       WHERE factor_id=$1 AND subject=$2 AND activated_at IS NULL AND revoked_at IS NULL""",
                    UUID(pending_factor),
                    ctx.subject,
                )
            body = {"cancelled": True}
            await tx.finish_request(request_id, request_hash, {"status": 200, "body": body})
            return body

    async def revoke_device(
        self,
        ctx: SessionContext,
        grant_id: UUID,
        device_id: UUID,
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, bool]:
        """Отзывает все листы устройства и его сессии после погашения grant."""
        await self._throttle(ctx)
        async with self.store.pool.acquire() as db, db.transaction():
            tx, cached = await self._begin(db, ctx, request_id, request_hash)
            if cached is not None:
                return cached["body"]
            await self._consume_grant(tx, ctx, grant_id, "/devices/revoke")
            owned = await db.fetchval(
                "SELECT 1 FROM devices WHERE subject=$1 AND device_id=$2 AND revoked_at IS NULL",
                ctx.subject,
                device_id,
            )
            if not owned:
                raise ResourceMissing
            await tx.revoke(ctx.subject, device_id)
            body = {"revoked": True}
            await tx.finish_request(request_id, request_hash, {"status": 200, "body": body})
            return body
