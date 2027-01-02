"""Управляет пулом PostgreSQL, привязками устройств и зашифрованным состоянием."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import hmac
import json
import secrets
import ssl
from uuid import UUID, uuid4

import asyncpg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .identity import IdentityError
from .settings import Settings


class Throttled(Exception):
    """Указывает на превышение числа попыток входа."""


async def open_pool(settings: Settings) -> asyncpg.Pool:
    """Подключается только к базе пользователей с проверкой имени и цепочки TLS."""
    context = ssl.create_default_context(cafile=str(settings.ca_file))
    return await asyncpg.create_pool(
        host="postgres-db",
        port=5432,
        database="user_db",
        user="user_app",
        password=settings.password,
        ssl=context,
        min_size=1,
        max_size=12,
        timeout=5,
        command_timeout=10,
    )


async def supported_schema(pool: asyncpg.Pool) -> bool:
    """Проверяет всю последовательность миграций до запуска сервиса или команды."""
    return await pool.fetchval("SELECT array_agg(version ORDER BY version) FROM schema_migrations") == [1, 2, 3, 4]


class UserStore:
    """Хранит общее состояние владельцев в схеме user_service."""

    def __init__(self, pool: asyncpg.Pool, settings: Settings) -> None:
        """Связывает пул и ключ с одним экземпляром сервиса."""
        self.pool = pool
        self.settings = settings
        self._cipher = AESGCM(settings.state_key)

    def seal(self, value: dict, context: bytes) -> bytes:
        """Шифрует JSON с привязкой к назначению и субъекту."""
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        nonce = secrets.token_bytes(12)
        return nonce + self._cipher.encrypt(nonce, raw, context)

    def unseal(self, data: bytes, context: bytes) -> dict:
        """Проверяет подлинность и привязку до разбора JSON."""
        return json.loads(self._cipher.decrypt(data[:12], data[12:], context))

    def digest(self, domain: str, value: bytes) -> bytes:
        """Разделяет проверочные значения по назначению и защищает короткие коды от перебора по дампу."""
        return hmac.digest(self.settings.verifier_key, domain.encode("ascii") + b"\0" + value, "sha256")

    async def throttle(self, buckets: dict[str, bytes], limit: int, window: timedelta) -> None:
        """Учитывает все ограничения запроса в отдельной транзакции, включая отклонённые попытки."""
        if not buckets or not 0 < limit < 2**31 - 1 or window <= timedelta(0):
            raise ValueError("invalid throttle")
        keys = sorted(self.digest("throttle:" + name, value) for name, value in buckets.items())
        async with self.pool.acquire() as db, db.transaction():
            rows = await db.fetch(
                """INSERT INTO throttles(bucket_hash, attempts, expires_at)
                   SELECT key, 1, clock_timestamp() + $2::interval FROM unnest($1::bytea[]) key ORDER BY key
                   ON CONFLICT (bucket_hash) DO UPDATE SET
                       attempts = CASE WHEN throttles.expires_at <= clock_timestamp() THEN 1
                                       ELSE LEAST(throttles.attempts + 1, $3) END,
                       expires_at = CASE WHEN throttles.expires_at <= clock_timestamp() THEN excluded.expires_at
                                         ELSE throttles.expires_at END
                   RETURNING attempts, ceil(extract(epoch FROM expires_at-clock_timestamp()))::int AS retry""",
                keys,
                window,
                limit + 1,
            )
        if any(row["attempts"] > limit for row in rows):
            raise Throttled(max(1, max(row["retry"] for row in rows if row["attempts"] > limit)))

    async def enroll_device(self, fingerprint: bytes, subject: UUID | None = None) -> None:
        """Регистрирует устройство по решению оператора без отмены отзыва и смены владельца."""
        async with self.pool.acquire() as db, db.transaction():
            await db.execute(
                "INSERT INTO devices(fingerprint, subject) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                fingerprint,
                subject,
            )
            if await lock_device(db, fingerprint) != subject:
                raise IdentityError("device ownership conflict")

    async def revoke_device(self, fingerprint: bytes) -> None:
        """Атомарно отзывает устройство и закрывает все его сессии.

        Блокировка владельца упорядочивает отзыв с выпуском и проверкой доказательств.
        """
        async with self.pool.acquire() as db, db.transaction():
            subject = await db.fetchval("SELECT subject FROM devices WHERE fingerprint=$1", fingerprint)
            if subject is not None:
                await lock_owner(db, subject)
            await db.execute(
                "UPDATE devices SET revoked_at=now() WHERE fingerprint=$1 AND revoked_at IS NULL", fingerprint
            )
            await db.execute(
                "UPDATE sessions SET revoked_at=now() WHERE fingerprint=$1 AND revoked_at IS NULL", fingerprint
            )

    async def count_attempt(self, fingerprint: bytes) -> None:
        """Фиксирует попытку до проверки пароля в отдельной транзакции на пять минут."""
        async with self.pool.acquire() as db, db.transaction():
            await lock_device(db, fingerprint)
            attempts = await db.fetchval(
                """INSERT INTO throttles(bucket_hash, attempts, expires_at)
                   VALUES ($1, 1, now() + interval '5 minutes')
                   ON CONFLICT (bucket_hash) DO UPDATE SET
                       attempts = CASE WHEN throttles.expires_at <= now() THEN 1
                                       ELSE LEAST(throttles.attempts + 1, 11) END,
                       expires_at = CASE WHEN throttles.expires_at <= now() THEN excluded.expires_at
                                         ELSE throttles.expires_at END
                   RETURNING attempts""",
                fingerprint,
            )
        if attempts > 10:
            raise Throttled

    async def record_challenge_failure(self, challenge_id: UUID) -> None:
        """Блокирует challenge и учитывает отказ в отдельной транзакции."""
        async with self.pool.acquire() as db, db.transaction():
            await db.fetchval("SELECT challenge_id FROM challenges WHERE challenge_id=$1 FOR UPDATE", challenge_id)
            await fail_locked_challenge(db, challenge_id)


async def fail_locked_challenge(db: asyncpg.Connection, challenge_id: UUID) -> int:
    """Увеличивает attempts под уже взятой блокировкой и закрывает challenge после пятой ошибки.

    Возвращает:
        Актуальное число неудачных попыток, не больше 5.
    """
    attempts = await db.fetchval(
        """UPDATE challenges SET attempts=attempts+1
           WHERE challenge_id=$1 AND consumed_at IS NULL AND cancelled_at IS NULL AND attempts<5
           RETURNING attempts""",
        challenge_id,
    )
    if attempts is None:
        current = await db.fetchval("SELECT attempts FROM challenges WHERE challenge_id=$1", challenge_id)
        return int(current or 5)
    if attempts >= 5:
        await db.execute(
            """UPDATE challenges SET cancelled_at=clock_timestamp(), payload_ciphertext=NULL
               WHERE challenge_id=$1 AND consumed_at IS NULL AND cancelled_at IS NULL""",
            challenge_id,
        )
        await db.execute(
            """UPDATE delivery_outbox SET state='cancelled', payload_ciphertext=NULL
               WHERE challenge_id=$1 AND state IN ('queued', 'pending', 'unknown')""",
            challenge_id,
        )
    return int(attempts)


async def lock_owner(db: asyncpg.Connection, subject: UUID) -> None:
    """Сериализует проверки, смену тарифа, изменение полномочий и отзыв устройств владельца."""
    if not await db.fetchval("SELECT subject FROM profiles WHERE subject=$1 FOR UPDATE", subject):
        raise ValueError("unknown subject")


async def close_renewal_overlap(db: asyncpg.Connection, fingerprint: bytes) -> None:
    """Отзывает прежний лист того же устройства после первого успешного входа новым сертификатом."""
    row = await db.fetchrow(
        "SELECT device_id, subject FROM devices WHERE fingerprint=$1 AND revoked_at IS NULL",
        fingerprint,
    )
    if row is None or row["subject"] is None:
        return
    previous = await db.fetch(
        """UPDATE devices SET revoked_at=clock_timestamp()
           WHERE device_id=$1 AND subject=$2 AND fingerprint<>$3 AND overlap_until IS NOT NULL
             AND revoked_at IS NULL
           RETURNING fingerprint""",
        row["device_id"],
        row["subject"],
        fingerprint,
    )
    if previous:
        await db.execute(
            """UPDATE sessions SET revoked_at=clock_timestamp()
               WHERE fingerprint=ANY($1::bytea[]) AND revoked_at IS NULL""",
            [item["fingerprint"] for item in previous],
        )


async def lock_device(db: asyncpg.Connection, fingerprint: bytes) -> UUID | None:
    """Блокирует устройство перед сессией и возвращает привязку или отказ."""
    subject = await db.fetchval("SELECT subject FROM devices WHERE fingerprint=$1", fingerprint)
    if subject is not None:
        await lock_owner(db, subject)
    row = await db.fetchrow(
        "SELECT subject FROM devices WHERE fingerprint=$1 AND revoked_at IS NULL "
        "AND (not_after IS NULL OR not_after>clock_timestamp()) "
        "AND (overlap_until IS NULL OR overlap_until>clock_timestamp()) FOR UPDATE",
        fingerprint,
    )
    if row is None:
        raise IdentityError("device not enrolled")
    return row["subject"]


@dataclass(frozen=True, slots=True)
class ProofScope:
    """Задаёт точную привязку доказательства к попытке или сессии."""

    purpose: str
    subject: UUID | None = None
    security_version: int | None = None
    attempt_id: UUID | None = None
    csr_sha256: bytes | None = None
    fingerprint: bytes | None = None
    access_hash: bytes | None = None
    action: str | None = None
    contact_hash: bytes | None = None


class IdentityTransaction:
    """Объединяет изменения защиты в транзакции вызывающего кода.

    Вызывающий код проверяет подписи и политику переходов. При конфликте откатывает транзакцию.
    Отрицательный результат проверки кода фиксирует вместе со счётчиком попыток.
    """

    def __init__(self, store: UserStore, db: asyncpg.Connection) -> None:
        """Исключает случайную запись нескольких связанных изменений с автоподтверждением."""
        if not db.is_in_transaction():
            raise RuntimeError("identity transaction required")
        self.store = store
        self.db = db

    async def advance(self, attempt_id: UUID, csr_sha256: bytes, expected: str, target: str) -> None:
        """Фиксирует проверенный маршрутом переход, исключая повтор и обход допуска."""
        row = await self.attempt(attempt_id, csr_sha256)
        transitions = {
            "contact": ("factor", "ready"),
            "password": ("factor", "ready"),
            "factor": ("ready",),
            "replacement": ("setup",),
            "setup": ("backup_pending",),
        }
        if expected == "contact" and row["purpose"] == "register" and target != "ready":
            raise IdentityError("invalid registration transition")
        if row["state"] != expected or target not in transitions.get(expected, ()):
            raise IdentityError("invalid transition")
        if expected == "contact" and not await self.db.fetchval(
            """SELECT 1 FROM challenges WHERE attempt_id=$1 AND purpose=$2 AND contact_hash=$3
               AND consumed_at IS NOT NULL AND verifier_hash IS NOT NULL""",
            attempt_id,
            row["purpose"],
            row["contact_hash"],
        ):
            raise IdentityError("contact proof required")
        if (
            expected in ("contact", "password")
            and row["subject"]
            and target == "ready"
            and await self.db.fetchval(
                "SELECT 1 FROM factors WHERE subject=$1 AND activated_at IS NOT NULL AND revoked_at IS NULL",
                row["subject"],
            )
        ):
            raise IdentityError("factor required")
        await self.db.execute("UPDATE enrollments SET state=$2 WHERE attempt_id=$1", attempt_id, target)

    async def owner(self, subject: UUID, version: int) -> None:
        """Сериализует изменения защиты и отклоняет устаревшее доказательство."""
        if (
            await self.db.fetchval("SELECT security_version FROM profiles WHERE subject=$1 FOR UPDATE", subject)
            != version
        ):
            raise IdentityError("stale security version")

    async def invalidate(self, subject: UUID, version: int, keep_access: bytes | None = None) -> int:
        """Повышает версию и отзывает сессии, кроме явно сохранённой текущей пары."""
        await self.owner(subject, version)
        await self.db.execute("UPDATE profiles SET security_version=security_version+1 WHERE subject=$1", subject)
        await self.db.execute(
            """UPDATE sessions SET revoked_at=clock_timestamp()
               WHERE subject=$1 AND revoked_at IS NULL AND
                 (access_hash IS DISTINCT FROM $2 OR security_version<>$3)""",
            subject,
            keep_access,
            version,
        )
        if keep_access is not None:
            await self.db.execute(
                """UPDATE sessions SET security_version=security_version+1
                   WHERE subject=$1 AND access_hash=$2 AND revoked_at IS NULL""",
                subject,
                keep_access,
            )
        return version + 1

    async def verified_contact(self, subject: UUID, channel: str, value: str) -> None:
        """Заменяет канал после подтверждения нормализованного адреса в той же транзакции."""
        digest = self.store.digest("contact:" + channel, value.encode())
        encrypted = self.store.seal({"value": value}, b"contact:" + subject.bytes + digest)
        await self.db.execute(
            """INSERT INTO verified_contacts(subject,channel,contact_hash,contact_ciphertext)
               VALUES ($1,$2,$3,$4) ON CONFLICT (subject,channel) DO UPDATE SET
               contact_hash=excluded.contact_hash,contact_ciphertext=excluded.contact_ciphertext,
               verified_at=clock_timestamp()""",
            subject,
            channel,
            digest,
            encrypted,
        )

    async def start(
        self,
        attempt_id: UUID,
        purpose: str,
        login_hash: bytes,
        csr_sha256: bytes,
        key_hash: bytes,
        payload: dict,
        *,
        subject: UUID | None = None,
        version: int | None = None,
        contact_hash: bytes | None = None,
        source: bytes | None = None,
        decoy: bool = False,
    ) -> None:
        """Резервирует неизменяемую привязку попытки на пятнадцать минут без повторного назначения ID."""
        if subject is not None:
            if version is None:
                raise IdentityError("missing security version")
            await self.owner(subject, version)
            if not await self.db.fetchval(
                "SELECT 1 FROM profiles WHERE subject=$1 AND login_hash=$2",
                subject,
                login_hash,
            ):
                raise IdentityError("invalid owner")
            if purpose == "recover" and not await self.db.fetchval(
                "SELECT 1 FROM verified_contacts WHERE subject=$1 AND contact_hash=$2",
                subject,
                contact_hash,
            ):
                raise IdentityError("invalid contact")
        if not decoy and (purpose == "register") != (subject is None):
            raise IdentityError("invalid enrollment")
        state = {"register": "contact", "recover": "contact", "add": "password", "renew": "ready"}[purpose]
        await self.db.execute(
            """INSERT INTO enrollments(attempt_id,purpose,login_hash,csr_sha256,key_hash,payload_ciphertext,
                   subject,security_version,contact_hash,source_fingerprint,is_decoy,state,expires_at)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now()+interval '15 minutes')""",
            attempt_id,
            purpose,
            login_hash,
            csr_sha256,
            key_hash,
            self.store.seal(payload, b"enrollment:" + attempt_id.bytes + csr_sha256),
            subject,
            version,
            contact_hash,
            source,
            decoy,
            state,
        )

    async def attempt(self, attempt_id: UUID, csr_sha256: bytes) -> asyncpg.Record:
        """Блокирует попытку и проверяет срок, ключ и актуальную версию владельца."""
        row = await self.db.fetchrow(
            """SELECT * FROM enrollments WHERE attempt_id=$1 AND csr_sha256=$2 FOR UPDATE""",
            attempt_id,
            csr_sha256,
        )
        if not row or row["is_decoy"] or row["state"] in ("bound", "expired", "cancelled", "conflict"):
            raise IdentityError("invalid attempt")
        if row["subject"]:
            await self.owner(row["subject"], row["security_version"])
        if not await self.db.fetchval("SELECT clock_timestamp() < $1::timestamptz", row["expires_at"]):
            raise IdentityError("expired attempt")
        return row

    async def _scope(self, scope: ProofScope) -> datetime | None:
        """Проверяет контекст и возвращает верхнюю границу срока доказательства."""
        if scope.attempt_id:
            if not scope.csr_sha256:
                raise IdentityError("missing CSR")
            row = await self.attempt(scope.attempt_id, scope.csr_sha256)
            if (row["subject"], row["security_version"]) != (scope.subject, scope.security_version):
                raise IdentityError("invalid attempt owner")
            if scope.purpose != row["purpose"] and not (
                row["purpose"] == "recover" and scope.purpose in ("setup", "backup")
            ):
                raise IdentityError("invalid purpose")
            if scope.purpose in ("register", "recover") and scope.contact_hash != row["contact_hash"]:
                raise IdentityError("invalid contact")
            return row["expires_at"]
        if not scope.subject or not scope.security_version or not scope.fingerprint or scope.csr_sha256:
            raise IdentityError("missing device")
        await self.owner(scope.subject, scope.security_version)
        if await lock_device(self.db, scope.fingerprint) != scope.subject:
            raise IdentityError("invalid device")
        if scope.access_hash is None:
            return None
        expires = await self.db.fetchval(
            """SELECT access_expires_at FROM sessions WHERE access_hash=$1 AND subject=$2 AND fingerprint=$3
               AND security_version=$4 AND revoked_at IS NULL AND access_expires_at>clock_timestamp() FOR UPDATE""",
            scope.access_hash,
            scope.subject,
            scope.fingerprint,
            scope.security_version,
        )
        if not expires:
            raise IdentityError("invalid session")
        return expires

    async def challenge(
        self, scope: ProofScope, payload: dict, *, code: str | None = None, delivery: dict | None = None
    ) -> UUID:
        """Создаёт одноразовое доказательство и при необходимости зашифрованное задание доставки."""
        deadline = await self._scope(scope)
        identifier = uuid4()
        verifier = self.store.digest("proof", identifier.bytes + code.encode()) if code else None
        if delivery is not None:
            if not verifier or scope.purpose not in ("register", "recover", "contact") or not scope.contact_hash:
                raise IdentityError("invalid delivery")
            if self.store.digest("contact:" + delivery["channel"], delivery["value"].encode()) != scope.contact_hash:
                raise IdentityError("invalid destination")
            if scope.attempt_id and not await self.db.fetchval(
                """UPDATE enrollments SET resend_at=clock_timestamp()+interval '60 seconds'
                   WHERE attempt_id=$1 AND state='contact' AND (resend_at IS NULL OR resend_at<=clock_timestamp())
                   RETURNING true""",
                scope.attempt_id,
            ):
                raise Throttled
            previous = await self.db.fetch(
                """UPDATE challenges SET cancelled_at=clock_timestamp(),payload_ciphertext=NULL
                   WHERE purpose=$1 AND attempt_id IS NOT DISTINCT FROM $2 AND subject IS NOT DISTINCT FROM $3
                   AND cancelled_at IS NULL AND consumed_at IS NULL RETURNING challenge_id""",
                scope.purpose,
                scope.attempt_id,
                scope.subject,
            )
            await self.db.execute(
                """UPDATE delivery_outbox SET state='cancelled',payload_ciphertext=NULL
                   WHERE challenge_id=ANY($1::uuid[]) AND state IN ('queued','pending','unknown')""",
                [row["challenge_id"] for row in previous],
            )
        expiry = await self.db.fetchval(
            """INSERT INTO challenges(challenge_id,purpose,subject,security_version,attempt_id,fingerprint,
                   access_hash,action,contact_hash,verifier_hash,payload_ciphertext,expires_at)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,least($12::timestamptz,now()+$13::interval))
               RETURNING expires_at""",
            identifier,
            scope.purpose,
            scope.subject,
            scope.security_version,
            scope.attempt_id,
            scope.fingerprint,
            scope.access_hash,
            scope.action,
            scope.contact_hash,
            verifier,
            self.store.seal(payload, b"challenge:" + identifier.bytes),
            deadline,
            timedelta(minutes=10 if scope.purpose == "backup" else 5),
        )
        if delivery is not None:
            delivery_id = uuid4()
            encrypted = self.store.seal(
                {**delivery, "code": code, "purpose": scope.purpose},
                b"delivery:" + delivery_id.bytes + identifier.bytes,
            )
            await self.db.execute(
                """INSERT INTO delivery_outbox(delivery_id,challenge_id,payload_ciphertext,expires_at)
                   VALUES ($1,$2,$3,$4)""",
                delivery_id,
                identifier,
                encrypted,
                expiry,
            )
        return identifier

    async def consume(
        self, identifier: UUID, scope: ProofScope, *, code: str | None = None, verified: bool = False
    ) -> dict | None:
        """Погашает код или внешнее доказательство, при отказе учитывает попытку и возвращает None."""
        await self._scope(scope)
        row = await self.db.fetchrow(
            """SELECT * FROM challenges WHERE challenge_id=$1 AND consumed_at IS NULL AND cancelled_at IS NULL
               AND attempts<5 AND expires_at>clock_timestamp() FOR UPDATE""",
            identifier,
        )
        if not row or any(
            row[key] != getattr(scope, key)
            for key in (
                "purpose",
                "subject",
                "security_version",
                "attempt_id",
                "fingerprint",
                "access_hash",
                "action",
                "contact_hash",
            )
        ):
            raise IdentityError("invalid challenge")
        if row["verifier_hash"] is not None:
            verified = code is not None and hmac.compare_digest(
                row["verifier_hash"],
                self.store.digest("proof", identifier.bytes + code.encode()),
            )
        if not verified:
            await fail_locked_challenge(self.db, identifier)
            return None
        await self.db.execute(
            """UPDATE challenges SET consumed_at=clock_timestamp(),
            payload_ciphertext=CASE WHEN purpose='backup' THEN payload_ciphertext END WHERE challenge_id=$1""",
            identifier,
        )
        await self.db.execute(
            """UPDATE delivery_outbox SET state='cancelled',payload_ciphertext=NULL
               WHERE challenge_id=$1 AND state IN ('queued','pending','unknown')""",
            identifier,
        )
        return self.store.unseal(row["payload_ciphertext"], b"challenge:" + identifier.bytes)

    async def stage_factor(
        self, setup_id: UUID, subject: UUID, method: str, payload: dict, credential_hash: bytes | None = None
    ) -> UUID:
        """Сохраняет проверенный фактор до активации вместе с резервным набором."""
        factor_id = uuid4()
        if not await self.db.fetchval(
            """INSERT INTO factors(factor_id,subject,setup_id,method,credential_hash,payload_ciphertext)
               SELECT $1,subject,challenge_id,$4,$5,$6 FROM challenges WHERE challenge_id=$2 AND subject=$3
               AND purpose='setup' AND consumed_at IS NOT NULL AND expires_at>clock_timestamp() RETURNING true""",
            factor_id,
            setup_id,
            subject,
            method,
            credential_hash,
            self.store.seal(payload, b"factor:" + subject.bytes + factor_id.bytes),
        ):
            raise IdentityError("invalid setup")
        return factor_id

    async def stage_codes(self, scope: ProofScope, codes: list[str], factor_id: UUID | None = None) -> tuple[UUID, int]:
        """Хранит только проверочные значения и случайно выбирает номер для подтверждения."""
        if (
            scope.purpose != "backup"
            or not scope.subject
            or len(codes) != 10
            or len(set(codes)) != 10
            or not all(codes)
        ):
            raise IdentityError("invalid backup set")
        number = secrets.randbelow(10) + 1
        identifier = await self.challenge(
            scope,
            {"factor_id": str(factor_id) if factor_id else None},
            code=codes[number - 1],
        )
        await self.db.execute(
            "INSERT INTO backup_sets(set_id,subject,verify_number) VALUES ($1,$2,$3)",
            identifier,
            scope.subject,
            number,
        )
        await self.db.executemany(
            "INSERT INTO backup_codes(set_id,subject,number,verifier_hash) VALUES ($1,$2,$3,$4)",
            [
                (identifier, scope.subject, index, self.store.digest("backup", identifier.bytes + code.encode()))
                for index, code in enumerate(codes, 1)
            ],
        )
        return identifier, number

    async def confirm_codes(self, identifier: UUID, scope: ProofScope, number: int, code: str) -> bool:
        """Погашает проверочный код, откладывая активацию при восстановлении до привязки листа."""
        if scope.purpose != "backup" or not scope.subject or not scope.security_version:
            raise IdentityError("invalid purpose")
        expected = await self.db.fetchval(
            "SELECT verify_number FROM backup_sets WHERE subject=$1 AND set_id=$2 AND revoked_at IS NULL",
            scope.subject,
            identifier,
        )
        details = await self.consume(identifier, scope, code=code if expected == number else None)
        if details is None:
            return False
        await self.db.execute("UPDATE backup_sets SET confirmed_at=clock_timestamp() WHERE set_id=$1", identifier)
        await self.db.execute(
            "UPDATE backup_codes SET consumed_at=clock_timestamp() WHERE set_id=$1 AND number=$2",
            identifier,
            number,
        )
        if scope.attempt_id:
            if not await self.db.fetchval(
                """UPDATE enrollments SET state='ready' WHERE attempt_id=$1 AND state='backup_pending'
                   RETURNING true""",
                scope.attempt_id,
            ):
                raise IdentityError("invalid recovery")
        else:
            await self._activate_codes(scope.subject, identifier, None)
            await self.invalidate(
                scope.subject, scope.security_version, None if details["factor_id"] else scope.access_hash
            )
        return True

    async def _activate_codes(self, subject: UUID, identifier: UUID, attempt_id: UUID | None) -> None:
        """Атомарно заменяет набор и активирует подготовленный фактор той же операции."""
        await lock_owner(self.db, subject)
        details = await self.db.fetchval(
            """SELECT c.payload_ciphertext FROM backup_sets b JOIN challenges c ON c.challenge_id=b.set_id
               JOIN profiles p ON p.subject=b.subject AND p.security_version=c.security_version
               WHERE b.set_id=$1 AND b.subject=$2 AND c.attempt_id IS NOT DISTINCT FROM $3
               AND b.revoked_at IS NULL AND b.confirmed_at IS NOT NULL AND b.activated_at IS NULL
               AND c.expires_at>clock_timestamp()""",
            identifier,
            subject,
            attempt_id,
        )
        if not details:
            raise IdentityError("invalid backup set")
        factor_id = self.store.unseal(details, b"challenge:" + identifier.bytes)["factor_id"]
        if attempt_id:
            if not factor_id or not await self.db.fetchval(
                """SELECT 1 FROM backup_codes WHERE attempt_id=$1 AND subject=$2""",
                attempt_id,
                subject,
            ):
                raise IdentityError("missing replacement")
            await self.db.execute(
                """UPDATE factors SET revoked_at=clock_timestamp(),payload_ciphertext=NULL
                   WHERE subject=$1 AND activated_at IS NOT NULL AND revoked_at IS NULL""",
                subject,
            )
        if factor_id and not await self.db.fetchval(
            """UPDATE factors f SET activated_at=clock_timestamp() FROM challenges c, challenges b
               WHERE f.factor_id=$1 AND f.subject=$2 AND f.activated_at IS NULL AND f.revoked_at IS NULL
               AND c.challenge_id=f.setup_id AND b.challenge_id=$3 AND c.security_version=b.security_version
               AND c.attempt_id IS NOT DISTINCT FROM b.attempt_id
               AND c.access_hash IS NOT DISTINCT FROM b.access_hash RETURNING true""",
            UUID(factor_id),
            subject,
            identifier,
        ):
            raise IdentityError("invalid factor")
        if not await self.db.fetchval(
            "SELECT 1 FROM factors WHERE subject=$1 AND activated_at IS NOT NULL AND revoked_at IS NULL",
            subject,
        ):
            raise IdentityError("missing factor")
        await self.db.execute("UPDATE challenges SET payload_ciphertext=NULL WHERE challenge_id=$1", identifier)
        await self.db.execute(
            """UPDATE backup_sets SET revoked_at=clock_timestamp()
               WHERE subject=$1 AND activated_at IS NOT NULL AND revoked_at IS NULL""",
            subject,
        )
        await self.db.execute("UPDATE backup_sets SET activated_at=clock_timestamp() WHERE set_id=$1", identifier)

    async def recover_code(self, attempt_id: UUID, csr_sha256: bytes, code: str) -> bool:
        """Расходует один код только после проверки контакта и закрепляет восстановление за попыткой."""
        row = await self.attempt(attempt_id, csr_sha256)
        if row["purpose"] != "recover" or row["state"] != "factor":
            raise IdentityError("invalid recovery")
        identifier = await self.db.fetchval(
            """SELECT set_id FROM backup_sets WHERE subject=$1 AND activated_at IS NOT NULL
               AND revoked_at IS NULL FOR UPDATE""",
            row["subject"],
        )
        if not identifier or not await self.db.fetchval(
            """UPDATE backup_codes SET consumed_at=clock_timestamp(),attempt_id=$1
               WHERE set_id=$2 AND verifier_hash=$3 AND consumed_at IS NULL RETURNING true""",
            attempt_id,
            identifier,
            self.store.digest("backup", identifier.bytes + code.encode()),
        ):
            return False
        await self.db.execute("UPDATE enrollments SET state='replacement' WHERE attempt_id=$1", attempt_id)
        return True

    async def _replacement(self, subject: UUID, device_id: UUID | None) -> None:
        """Проверяет активность заменяемого устройства при допуске и перед привязкой."""
        if not device_id or not await self.db.fetchval(
            """SELECT 1 FROM devices WHERE subject=$1 AND device_id=$2 AND revoked_at IS NULL
               AND (not_after IS NULL OR not_after>clock_timestamp())
               AND (overlap_until IS NULL OR overlap_until>clock_timestamp()) FOR UPDATE""",
            subject,
            device_id,
        ):
            raise IdentityError("invalid replacement")

    async def admit(
        self,
        attempt_id: UUID,
        csr_sha256: bytes,
        request_id: UUID,
        mode: str,
        payload: dict,
        replace_device_id: UUID | None = None,
        *,
        new_password: tuple[bytes, bytes] | None = None,
    ) -> None:
        """Фиксирует допуск и параметры до обращения к подписанту."""
        row = await self.attempt(attempt_id, csr_sha256)
        modes = {"register": ("first",), "recover": ("recover",), "add": ("add", "replace"), "renew": ("renew",)}
        if row["state"] != "ready" or mode not in modes[row["purpose"]]:
            raise IdentityError("invalid admission")
        if (mode == "recover") != (new_password is not None):
            raise IdentityError("invalid password change")
        if new_password:
            salt, digest = new_password
            if len(salt) < 16 or len(digest) < 32:
                raise IdentityError("invalid password hash")
            payload = {**payload, "password_salt": salt.hex(), "password_hash": digest.hex()}
        if mode == "replace":
            await self._replacement(row["subject"], replace_device_id)
        if mode == "renew" and await lock_device(self.db, row["source_fingerprint"]) != row["subject"]:
            raise IdentityError("invalid renewal")
        if mode == "first" and await self.db.fetchval(
            """SELECT EXISTS(SELECT FROM profiles WHERE login_hash=$1)
               OR EXISTS(SELECT FROM verified_contacts WHERE contact_hash=$2)""",
            row["login_hash"],
            row["contact_hash"],
        ):
            raise IdentityError("registration conflict")
        await self.db.execute("UPDATE enrollments SET state='issuing' WHERE attempt_id=$1", attempt_id)
        await self.db.execute(
            """INSERT INTO issuance_admissions(attempt_id,csr_sha256,request_id,mode,replace_device_id,
                   payload_ciphertext,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)""",
            attempt_id,
            csr_sha256,
            request_id,
            mode,
            replace_device_id,
            self.store.seal(payload, b"admission:" + attempt_id.bytes + request_id.bytes),
            row["expires_at"],
        )

    async def record_leaf(self, attempt_id: UUID, csr_sha256: bytes, certificate: bytes, not_after: datetime) -> bytes:
        """Записывает проверенный подписантом DER без перезаписи квитанции при повторе."""
        fingerprint = hashlib.sha256(certificate).digest()
        await self.db.execute(
            """INSERT INTO issuance_receipts(attempt_id,fingerprint,certificate,not_after)
               SELECT attempt_id,$3,$4,$5 FROM issuance_admissions WHERE attempt_id=$1 AND csr_sha256=$2
               AND consumed_at IS NULL AND expires_at>clock_timestamp() ON CONFLICT (attempt_id) DO NOTHING""",
            attempt_id,
            csr_sha256,
            fingerprint,
            certificate,
            not_after,
        )
        if not await self.db.fetchval(
            """SELECT 1 FROM issuance_receipts JOIN issuance_admissions USING(attempt_id)
               WHERE attempt_id=$1 AND csr_sha256=$2 AND fingerprint=$3 AND not_after=$4""",
            attempt_id,
            csr_sha256,
            fingerprint,
            not_after,
        ):
            raise IdentityError("issuance conflict")
        return fingerprint

    async def bind(self, attempt_id: UUID, csr_sha256: bytes, subject: UUID) -> UUID:
        """Привязывает квитанцию в транзакции создания профиля или смены защиты без выдачи токенов."""
        row = await self.attempt(attempt_id, csr_sha256)
        if row["state"] != "issuing" or row["subject"] not in (subject, None):
            raise IdentityError("invalid binding")
        leaf = await self.db.fetchrow(
            """SELECT * FROM issuance_admissions JOIN issuance_receipts USING(attempt_id)
               WHERE attempt_id=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp()
               AND not_after>clock_timestamp()""",
            attempt_id,
        )
        if not leaf:
            raise IdentityError("missing receipt")
        if leaf["mode"] == "first" and not await self.db.fetchval(
            """SELECT 1 FROM profiles p JOIN verified_contacts c USING(subject)
               WHERE subject=$1 AND p.login_hash=$2 AND contact_hash=$3 AND consent_at IS NOT NULL
               AND security_version=1 AND NOT EXISTS(SELECT FROM devices WHERE subject=$1) FOR UPDATE""",
            subject,
            row["login_hash"],
            row["contact_hash"],
        ):
            raise IdentityError("invalid registration")
        device_id = uuid4()
        if leaf["mode"] == "renew":
            source = row["source_fingerprint"]
            if await lock_device(self.db, source) != subject:
                raise IdentityError("invalid source")
            device_id = await self.db.fetchval(
                """UPDATE devices SET overlap_until=least(not_after,clock_timestamp()+interval '24 hours')
                   WHERE fingerprint=$1 AND overlap_until IS NULL RETURNING device_id""",
                source,
            )
            if not device_id:
                raise IdentityError("already renewed")
        if leaf["mode"] == "recover" and await self.db.fetchval(
            "SELECT 1 FROM backup_codes WHERE attempt_id=$1",
            attempt_id,
        ):
            identifier = await self.db.fetchval(
                """SELECT b.set_id FROM backup_sets b JOIN challenges c ON c.challenge_id=b.set_id
                   WHERE c.attempt_id=$1 AND b.confirmed_at IS NOT NULL AND b.revoked_at IS NULL""",
                attempt_id,
            )
            if not identifier:
                raise IdentityError("missing replacement")
            await self._activate_codes(subject, identifier, attempt_id)
        if leaf["mode"] == "replace":
            await self._replacement(subject, leaf["replace_device_id"])
        if leaf["mode"] in ("replace", "recover"):
            await self.revoke(subject, leaf["replace_device_id"])
        if leaf["mode"] == "recover":
            details = self.store.unseal(
                leaf["payload_ciphertext"],
                b"admission:" + attempt_id.bytes + leaf["request_id"].bytes,
            )
            await self.db.execute(
                "UPDATE profiles SET password_salt=$2,password_hash=$3 WHERE subject=$1",
                subject,
                bytes.fromhex(details["password_salt"]),
                bytes.fromhex(details["password_hash"]),
            )
            await self.invalidate(subject, row["security_version"])
        await self.db.execute(
            """INSERT INTO devices(fingerprint,subject,device_id,not_after) VALUES ($1,$2,$3,$4)""",
            leaf["fingerprint"],
            subject,
            device_id,
            leaf["not_after"],
        )
        if not await self.db.fetchval(
            """UPDATE issuance_admissions SET consumed_at=clock_timestamp(),payload_ciphertext=NULL
               WHERE attempt_id=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp() RETURNING true""",
            attempt_id,
        ):
            raise IdentityError("expired admission")
        await self.db.execute(
            """UPDATE challenges SET cancelled_at=clock_timestamp(),payload_ciphertext=NULL
               WHERE attempt_id=$1 AND consumed_at IS NULL AND cancelled_at IS NULL""",
            attempt_id,
        )
        await self.db.execute(
            """UPDATE enrollments SET state='bound',subject=$2,security_version=coalesce(security_version,1),
               payload_ciphertext=NULL WHERE attempt_id=$1""",
            attempt_id,
            subject,
        )
        return device_id

    async def revoke(self, subject: UUID, device_id: UUID | None) -> None:
        """Отзывает все листы устройства либо все устройства при восстановлении."""
        await lock_owner(self.db, subject)
        affected = await self.db.fetch(
            """UPDATE devices SET revoked_at=clock_timestamp() WHERE subject=$1 AND revoked_at IS NULL
               AND ($2::uuid IS NULL OR device_id=$2) RETURNING fingerprint""",
            subject,
            device_id,
        )
        if device_id and not affected:
            raise IdentityError("invalid device")
        await self.db.execute(
            """UPDATE sessions SET revoked_at=clock_timestamp() WHERE subject=$1 AND revoked_at IS NULL
               AND fingerprint=ANY($2::bytea[])""",
            subject,
            [item["fingerprint"] for item in affected],
        )

    async def request(self, request_id: UUID, request_hash: bytes) -> dict | None:
        """Сериализует повторы до фиксации эффекта и исключает повторную выдачу секрета."""
        if await self.db.fetchval(
            """INSERT INTO request_receipts(request_id,request_hash) VALUES ($1,$2)
               ON CONFLICT DO NOTHING RETURNING true""",
            request_id,
            request_hash,
        ):
            return None
        row = await self.db.fetchrow(
            "SELECT * FROM request_receipts WHERE request_id=$1 FOR UPDATE",
            request_id,
        )
        if row["request_hash"] != request_hash:
            raise IdentityError("request_conflict")
        if row["secret_issued"]:
            raise IdentityError("secret_already_issued")
        if not row["response_ciphertext"]:
            raise IdentityError("incomplete receipt")
        return self.store.unseal(row["response_ciphertext"], b"request:" + request_id.bytes + request_hash)

    async def finish_request(self, request_id: UUID, request_hash: bytes, response: dict | None) -> None:
        """Сохраняет ответ либо только отметку выдачи секрета при response=None."""
        encrypted = (
            None if response is None else self.store.seal(response, b"request:" + request_id.bytes + request_hash)
        )
        if not await self.db.fetchval(
            """UPDATE request_receipts SET response_ciphertext=$3,secret_issued=$4
               WHERE request_id=$1 AND request_hash=$2 AND NOT secret_issued AND response_ciphertext IS NULL
               RETURNING true""",
            request_id,
            request_hash,
            encrypted,
            response is None,
        ):
            raise IdentityError("request_conflict")

    async def submit_decision(
        self, subject: UUID, revision: bytes, request_id: UUID, request_hash: bytes, payload: dict
    ) -> bool:
        """Разрешает отправку только создателю записи, при повторе оставляет лишь сверку."""
        context = b"decision:" + subject.bytes + revision + request_id.bytes + request_hash
        if await self.db.fetchval(
            """INSERT INTO decision_submissions(subject,revision_hash,request_id,request_hash,payload_ciphertext)
               VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING true""",
            subject,
            revision,
            request_id,
            request_hash,
            self.store.seal(payload, context),
        ):
            return True
        if not await self.db.fetchval(
            """SELECT 1 FROM decision_submissions WHERE subject=$1 AND revision_hash=$2
               AND request_id=$3 AND request_hash=$4""",
            subject,
            revision,
            request_id,
            request_hash,
        ):
            raise IdentityError("request_conflict")
        return False

    async def decisions(self, subject: UUID) -> list[dict]:
        """Читает нерешённые записи владельца независимо от сессии и страницы истории."""
        rows = await self.db.fetch(
            """SELECT * FROM decision_submissions WHERE subject=$1 AND reconciled_at IS NULL
               ORDER BY created_at,request_id""",
            subject,
        )
        result = []
        for row in rows:
            context = (
                b"decision:" + subject.bytes + row["revision_hash"] + row["request_id"].bytes + row["request_hash"]
            )
            result.append(
                {
                    "request_id": row["request_id"],
                    "task_id": row["task_id"],
                    "payload": self.store.unseal(row["payload_ciphertext"], context),
                }
            )
        return result

    async def reconcile(self, subject: UUID, request_id: UUID, task_id: UUID, receipt: dict, *, final: bool) -> None:
        """Закрепляет задачу ядра и исключает завершённую запись из очереди сверки."""
        encrypted = self.store.seal(receipt, b"receipt:" + subject.bytes + request_id.bytes + task_id.bytes)
        if not await self.db.fetchval(
            """UPDATE decision_submissions SET task_id=$3,receipt_ciphertext=$4,
               reconciled_at=CASE WHEN $5 THEN clock_timestamp() END WHERE subject=$1 AND request_id=$2
               AND reconciled_at IS NULL AND (task_id IS NULL OR task_id=$3) RETURNING true""",
            subject,
            request_id,
            task_id,
            encrypted,
            final,
        ):
            raise IdentityError("decision conflict")

    async def take_delivery(self) -> dict | None:
        """Резервирует отправку один раз. Вызывающий код фиксирует транзакцию до обращения к каналу."""
        row = await self.db.fetchrow(
            """UPDATE delivery_outbox SET state='pending',attempted_at=clock_timestamp() WHERE delivery_id=(
                   SELECT d.delivery_id FROM delivery_outbox d JOIN challenges c USING(challenge_id)
                   LEFT JOIN profiles p ON p.subject=c.subject
                   WHERE d.state='queued' AND d.expires_at>clock_timestamp()
                     AND c.cancelled_at IS NULL AND c.consumed_at IS NULL AND c.attempts<5
                     AND c.security_version IS NOT DISTINCT FROM p.security_version
                   ORDER BY d.created_at LIMIT 1 FOR UPDATE OF d SKIP LOCKED)
               RETURNING delivery_id,challenge_id,payload_ciphertext,expires_at"""
        )
        if not row:
            return None
        context = b"delivery:" + row["delivery_id"].bytes + row["challenge_id"].bytes
        return {
            **self.store.unseal(row["payload_ciphertext"], context),
            "delivery_id": row["delivery_id"],
            "expires_at": row["expires_at"],
        }

    async def delivery_result(self, delivery_id: UUID, state: str) -> None:
        """Фиксирует состояние без повторной постановки при неопределённом ответе."""
        if state not in ("accepted", "rejected", "unknown", "pending"):
            raise ValueError("invalid delivery result")
        await self.db.execute(
            """UPDATE delivery_outbox SET state=$2,payload_ciphertext=NULL
               WHERE delivery_id=$1 AND state IN ('pending','unknown')""",
            delivery_id,
            state,
        )

    async def expire(self) -> None:
        """Освобождает просроченные резервы и уничтожает подготовленные секреты."""
        await self.db.execute(
            """UPDATE enrollments SET state='expired',payload_ciphertext=NULL
               WHERE expires_at<=clock_timestamp() AND state NOT IN ('bound','expired','cancelled','conflict')"""
        )
        await self.db.execute(
            """UPDATE issuance_admissions SET payload_ciphertext=NULL
               WHERE expires_at<=clock_timestamp() AND payload_ciphertext IS NOT NULL"""
        )
        await self.db.execute(
            """UPDATE challenges SET payload_ciphertext=NULL
               WHERE expires_at<=clock_timestamp() AND payload_ciphertext IS NOT NULL"""
        )
        await self.db.execute(
            """UPDATE delivery_outbox SET state='expired',payload_ciphertext=NULL
               WHERE expires_at<=clock_timestamp() AND state IN ('queued','pending','unknown')"""
        )
        await self.db.execute(
            """UPDATE factors f SET revoked_at=clock_timestamp(),payload_ciphertext=NULL
               FROM challenges c WHERE f.setup_id=c.challenge_id AND f.activated_at IS NULL AND f.revoked_at IS NULL
               AND c.expires_at+interval '10 minutes'<=clock_timestamp()"""
        )
