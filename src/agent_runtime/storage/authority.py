"""Хранит полномочия доверенного издателя, остановки, резервы и журнал решений."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime
from decimal import Decimal, localcontext
import json
import re
from typing import Annotated, Self
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.common.wire.connector import DelegationClaims

from ..privacy import PrivacyError
from ..privacy.store import StateCipher
from . import postgres
from .entitlements import ACTIONS, ActionRegistry

Identifier = Annotated[str, Field(min_length=1, max_length=160, pattern=r"^[^\s|\x00]+$")]


class AuthorityError(ValueError):
    """Сообщает об отказе без содержимого запроса."""


def money(value: object) -> Decimal:
    """Принимает положительную точную сумму до 20 целых и 8 дробных цифр."""
    if isinstance(value, Decimal) and value.is_finite() and -8 <= value.as_tuple().exponent <= 19:
        value = format(value, "f")
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,20}(?:\.[0-9]{1,8})?", value):
        raise AuthorityError("Недопустимая сумма.")
    amount = Decimal(value)
    if amount <= 0:
        raise AuthorityError("Требуется положительная сумма.")
    return amount


class StrictRecord(BaseModel):
    """Исключает преобразования типов и неописанные поля."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)


class Account(StrictRecord):
    """Различает счета разных провайдеров и подключений."""

    provider: Identifier
    connection: Identifier
    account: Identifier


class Scope(StrictRecord):
    """Задаёт точные условия одного действия без подстановочных значений."""

    action: Identifier
    agent_id: Identifier
    instrument: Identifier
    source: Account
    destination: Account | None = None
    payee: Identifier
    risk: Identifier
    currency: str = Field(pattern="^[A-Z]{3}$")


class Grant(Scope):
    """Закрепляет область полномочия и лимиты в одной валюте."""

    grant_id: Identifier
    grant_version: int = Field(default=1, gt=0)
    valid_from: str
    expires_at: str
    per_operation: str
    per_day: str
    per_month: str

    @model_validator(mode="after")
    def validate_terms(self) -> Self:
        """Проверяет границы действия и точность всех лимитов."""
        try:
            start, end = datetime.fromisoformat(self.valid_from), datetime.fromisoformat(self.expires_at)
        except ValueError:
            start = end = None
        if start is None or end is None:
            raise ValueError("Недопустимый период.")
        if start.utcoffset() is None or end.utcoffset() is None or start >= end:
            raise ValueError("Недопустимый период.")
        for amount in (self.per_operation, self.per_day, self.per_month):
            money(amount)
        if self.grant_id.startswith("stop:"):
            raise ValueError("Зарезервированный идентификатор.")
        return self


class Stop(StrictRecord):
    """Останавливает все действия владельца либо их пересечение с заданной областью."""

    stop_id: Identifier
    agent_id: Identifier | None = None
    action: Identifier | None = None

    def matches(self, grant: Grant) -> bool:
        """Сопоставляет только указанные ограничения."""
        return self.agent_id in (None, grant.agent_id) and self.action in (None, grant.action)


class AuthorityStore:
    """Работает в контексте проверенного владельца. Запись доступна службе подписанных запросов."""

    def __init__(
        self, db: postgres.Connection, cipher: StateCipher, owner: str, registry: ActionRegistry = ACTIONS
    ) -> None:
        """Связывает все запросы с одним субъектом и реестром."""
        if not isinstance(owner, str) or not owner.strip() or "\x00" in owner:
            raise AuthorityError("Нет владельца.")
        self.db, self.cipher, self.owner, self.registry = db, cipher, owner, registry

    @contextmanager
    def atomic(self) -> Iterator[None]:
        """Сериализует изменения с синхронизацией прав и сохраняет внешнюю транзакцию.

        Требует READ COMMITTED для чтения актуальных данных после ожидания блокировки.
        Выбрасывает обезличенную ошибку вне обработчика исходного исключения.
        """
        db = self.db
        if not db.core_available:
            raise postgres.OperationalError("Требуется схема версии 3.")
        nested = db.in_transaction
        db.execute("SAVEPOINT authority_write" if nested else "BEGIN")
        try:
            if db.execute("SHOW transaction_isolation").fetchone()[0] != "read committed":
                raise postgres.OperationalError()
            db.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':entitlements:' || %s, 0))",
                (self.owner,),
            )
            yield
            db.execute("RELEASE SAVEPOINT authority_write" if nested else "COMMIT")
            return
        except BaseException as exc:
            db.execute("ROLLBACK TO SAVEPOINT authority_write" if nested else "ROLLBACK")
            if nested:
                db.execute("RELEASE SAVEPOINT authority_write")
            if isinstance(exc, (postgres.PostgresError, PrivacyError)):
                error = postgres.OperationalError("Хранилище полномочий недоступно.")
            elif isinstance(exc, (ValueError, TypeError, LookupError, ArithmeticError, RecursionError)):
                error = AuthorityError("Операция с полномочиями отклонена.")
            else:
                raise
        # contextlib повторно передаёт исключение вызывающего кода в генератор.
        try:
            raise error
        finally:
            error.__context__ = None

    def _seal(self, table: str, key: str, data: dict) -> bytes:
        """Привязывает шифротекст к таблице, ключу и владельцу."""
        return self.cipher.encrypt_bytes(
            json.dumps(data, allow_nan=False).encode(), table=table, row_key=key, client_id=self.owner
        )

    def _read(self, table: str, key: str, payload: bytes) -> dict:
        """Скрывает повреждённые данные и контекст ошибки разбора."""
        try:
            data = json.loads(self.cipher.decrypt_bytes(payload, table=table, row_key=key, client_id=self.owner))
            if isinstance(data, dict):
                return data
        except (PrivacyError, ValueError, TypeError, RecursionError):
            pass
        raise postgres.OperationalError("Недоступна защищённая запись.")

    def issue(self, data: dict) -> str:
        """Сохраняет подписанные условия один раз, без восстановления отозванных прав."""
        with self.atomic():
            grant = Grant.model_validate(data)
            if grant.action not in self.registry.actions:
                raise AuthorityError()
            key = grant.grant_id
            existing = self._existing(key)
            if existing is not None:
                if Grant.model_validate(existing) != grant:
                    raise AuthorityError()
                return key
            if datetime.fromisoformat(grant.expires_at) <= self.now():
                raise AuthorityError()
            self.db.execute(
                """INSERT INTO authority_grants (client_id,grant_id,agent_id,payload,valid_from,expires_at)
                   VALUES (%s,%s,%s,%s,%s,%s)""",
                (
                    self.owner,
                    key,
                    grant.agent_id,
                    self._seal("authority_grants", key, grant.model_dump()),
                    datetime.fromisoformat(grant.valid_from),
                    datetime.fromisoformat(grant.expires_at),
                ),
            )
            self.db.execute(
                "INSERT INTO limit_buckets (client_id,grant_id,bucket_id,payload) VALUES (%s,%s,'total',%s)",
                (self.owner, key, self._seal("limit_buckets", key, {"currency": grant.currency})),
            )
            return key

    def _existing(self, key: str) -> dict | None:
        """Читает исходные условия независимо от последующего отзыва."""
        row = self.db.execute(
            "SELECT payload FROM authority_grants WHERE client_id=%s AND grant_id=%s FOR UPDATE",
            (self.owner, key),
        ).fetchone()
        return self._read("authority_grants", key, row[0]) if row else None

    def stop(self, data: dict, *, active: bool) -> None:
        """Создаёт бессрочный запрет или снимает именно этот запрет без повторной активации."""
        with self.atomic():
            stop = Stop.model_validate(data)
            key = "stop:" + stop.stop_id
            existing = self._existing(key)
            if type(active) is not bool or (existing is not None and existing != stop.model_dump()):
                raise AuthorityError()
            if not active:
                self._revoke(key)
            elif existing is None:
                self.db.execute(
                    """INSERT INTO authority_grants (client_id,grant_id,agent_id,payload,expires_at)
                       VALUES (%s,%s,'stop',%s,'infinity')""",
                    (self.owner, key, self._seal("authority_grants", key, stop.model_dump())),
                )
            elif (
                self.db.execute(
                    "SELECT revoked_at FROM authority_grants WHERE client_id=%s AND grant_id=%s", (self.owner, key)
                ).fetchone()[0]
                is not None
            ):
                raise AuthorityError()

    def _revoke(self, key: str) -> None:
        """Сохраняет время первого отзыва."""
        if not self.db.execute(
            """UPDATE authority_grants SET revoked_at=coalesce(revoked_at,clock_timestamp())
               WHERE client_id=%s AND grant_id=%s""",
            (self.owner, key),
        ).rowcount:
            raise AuthorityError()

    def revoke(self, grant_id: str) -> None:
        """Отзывает полномочие без права снять остановку."""
        with self.atomic():
            if not isinstance(grant_id, str) or grant_id.startswith("stop:"):
                raise AuthorityError()
            self._revoke(grant_id)

    def records(self) -> list[dict]:
        """Возвращает условия владельца с признаком отзыва."""
        with self.atomic():
            result = []
            for key, payload, revoked in self.db.execute(
                "SELECT grant_id,payload,revoked_at FROM authority_grants WHERE client_id=%s ORDER BY grant_id",
                (self.owner,),
            ):
                model = Stop if key.startswith("stop:") else Grant
                record = model.model_validate(self._read("authority_grants", key, payload))
                result.append({**record.model_dump(), "revoked": revoked is not None})
            return result

    def now(self) -> datetime:
        """Возвращает время базы после получения блокировок."""
        return self.db.execute("SELECT clock_timestamp()").fetchone()[0]

    def active(self, key: str) -> Grant:
        """Проверяет полномочие и все остановки под блокировкой владельца."""
        with self.atomic():
            return self._active(key)

    def _active(self, key: str) -> Grant:
        """Читает область и лимит после блокировки владельца."""
        if not isinstance(key, str) or key.startswith("stop:") or self._existing(key) is None:
            raise AuthorityError()
        row = self.db.lock_limit_bucket(self.owner, key, "total")
        grant = Grant.model_validate(self._read("authority_grants", key, row["grant_payload"]))
        bucket = self._read("limit_buckets", key, row["bucket_payload"])
        if (
            row["revoked_at"] is not None
            or grant.grant_id != key
            or grant.agent_id != row["agent_id"]
            or row["valid_from"] != datetime.fromisoformat(grant.valid_from)
            or row["expires_at"] != datetime.fromisoformat(grant.expires_at)
            or bucket != {"currency": grant.currency}
            or grant.action not in self.registry.actions
            or not datetime.fromisoformat(grant.valid_from) <= self.now() < datetime.fromisoformat(grant.expires_at)
        ):
            raise AuthorityError()
        self.check_stops(action=grant.action, agent_id=grant.agent_id)
        return grant

    def check_stops(self, *, action: str | None = None, agent_id: str | None = None) -> None:
        """Запрещает пересечение с активной остановкой даже без выданного полномочия."""
        with self.atomic():
            for key, payload in self.db.execute(
                """SELECT grant_id,payload FROM authority_grants
                   WHERE client_id=%s AND starts_with(grant_id,'stop:') AND revoked_at IS NULL""",
                (self.owner,),
            ):
                stop = Stop.model_validate(self._read("authority_grants", key, payload))
                if (action is None or stop.action in (None, action)) and (
                    agent_id is None or stop.agent_id in (None, agent_id)
                ):
                    raise AuthorityError()

    def is_active(self, claims: DelegationClaims) -> bool:
        """Проверяет область и версию подписанного полномочия перед вызовом."""
        if not isinstance(claims, DelegationClaims) or claims.sub != self.owner:
            return False
        try:
            with self.atomic():
                grant = self._active(claims.grant_id)
                return (
                    grant.grant_version == claims.grant_version and grant.action == claims.action
                    and grant.instrument == claims.instrument and grant.source.provider == claims.provider_id
                    and grant.source.connection == claims.connection_id and claims.expires_at > self.now().timestamp()
                )
        except (AuthorityError, postgres.PostgresError):
            return False

    def headroom(self, grant_id: str) -> Decimal:
        """Возвращает доступную сумму следующей операции без создания резерва."""
        with self.atomic(), localcontext() as ctx:
            ctx.prec = 60
            grant = self._active(grant_id)
            day = self.db.execute("SELECT (clock_timestamp() AT TIME ZONE 'Europe/Moscow')::date").fetchone()[0]
            return self._remaining(grant, day)

    def _remaining(self, grant: Grant, day: date) -> Decimal:
        """Вычитает расходы и открытые резервы текущего дня и месяца."""
        daily = monthly = Decimal(0)
        for reservation, payload, booked in self.db.execute(
            """SELECT reservation_id,payload,(created_at AT TIME ZONE 'Europe/Moscow')::date
               FROM limit_reservations WHERE client_id=%s AND grant_id=%s AND status<>'released'
               AND created_at >= %s::timestamp AT TIME ZONE 'Europe/Moscow'""",
            (self.owner, grant.grant_id, day.replace(day=1)),
        ):
            data = self._read("limit_reservations", reservation, payload)
            if data["grant_id"] != grant.grant_id:
                raise AuthorityError()
            used = money(data["amount"])
            monthly += used
            if booked == day:
                daily += used
        return max(Decimal(0), min(
            money(grant.per_operation), money(grant.per_day) - daily, money(grant.per_month) - monthly,
        ))

    def reserve(self, grant_id: str, key: str, amount: Decimal | str, fingerprint: str = "") -> str:
        """Возвращает совместимый статус без признака новой записи."""
        return self.reserve_once(grant_id, key, amount, fingerprint)[0]

    def reserve_once(
        self, grant_id: str, key: str, amount: Decimal | str, fingerprint: str = "",
    ) -> tuple[str, bool]:
        """Резервирует сумму операции в московских сутках и месяце под блокировкой.

        Возвращает исходный статус при совпадении ключа и всех параметров.
        Освобождённый резерв не используется повторно.
        """
        with self.atomic(), localcontext() as ctx:
            ctx.prec = 60
            value = money(amount)
            if not isinstance(key, str) or not key.strip() or "|" in key or len(key) > 256:
                raise AuthorityError()
            previous = self.db.execute(
                """SELECT grant_id,status,payload FROM limit_reservations
                   WHERE client_id=%s AND reservation_id=%s FOR UPDATE""",
                (self.owner, key),
            ).fetchone()
            if previous:
                data = self._read("limit_reservations", key, previous["payload"])
                if (
                    previous["grant_id"] != grant_id
                    or data["grant_id"] != grant_id
                    or money(data["amount"]) != value
                    or data["fingerprint"] != fingerprint
                ):
                    raise AuthorityError()
                return previous["status"], False
            grant = self._active(grant_id)
            created, day = self.db.execute(
                "SELECT t, (t AT TIME ZONE 'Europe/Moscow')::date FROM clock_timestamp() AS t"
            ).fetchone()
            if value > self._remaining(grant, day):
                raise AuthorityError()
            payload = self._seal(
                "limit_reservations", key, {"grant_id": grant_id, "amount": str(value), "fingerprint": fingerprint}
            )
            self.db.execute(
                """INSERT INTO limit_reservations
                   (client_id,grant_id,bucket_id,reservation_id,idempotency_key,status,payload,created_at)
                   VALUES (%s,%s,'total',%s,%s,'reserved',%s,%s)""",
                (self.owner, grant_id, key, key, payload, created),
            )
            return "reserved", True

    def finalize(self, key: str, *, committed: bool) -> bool:
        """Подтверждает расход или освобождает резерв после сверки. Повтор возвращает False."""
        with self.atomic():
            row = self.db.execute(
                "SELECT status FROM limit_reservations WHERE client_id=%s AND reservation_id=%s FOR UPDATE",
                (self.owner, key),
            ).fetchone()
            if row is None or type(committed) is not bool:
                raise AuthorityError()
            target = "committed" if committed else "released"
            if row[0] == target:
                return False
            if row[0] != "reserved":
                raise AuthorityError()
            self.db.execute(
                "UPDATE limit_reservations SET status=%s WHERE client_id=%s AND reservation_id=%s",
                (target, self.owner, key),
            )
            return True

    def record(self, decision: dict) -> str:
        """Добавляет неизменяемую запись, включая отказы без существующего полномочия."""
        with self.atomic():
            key = str(uuid4())
            self.db.execute(
                "INSERT INTO decision_records (client_id,decision_id,payload) VALUES (%s,%s,%s)",
                (self.owner, key, self._seal("decision_records", key, decision)),
            )
            return key
