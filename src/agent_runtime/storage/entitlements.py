"""Хранит доверенные настройки владельца и резервы бесплатных консультаций."""

from __future__ import annotations

from base64 import urlsafe_b64encode
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
import hmac
import json
from typing import TYPE_CHECKING, Any

from .postgres import Connection, OperationalError, Row

if TYPE_CHECKING:
    from ..privacy.store import StateCipher

FREE_DAILY_LIMIT = 5
_TIERS = {"Free", "Pro", "Max", "Ultra"}
_MODES = {"disabled", "manual", "automatic"}


class EntitlementError(ValueError):
    """Сообщает о недействительных настройках или конфликте запроса."""


class QuotaExceeded(EntitlementError):
    """Сообщает о заполнении квоты до следующей московской полуночи."""

    def __init__(self, reset_at: datetime) -> None:
        """Сохраняет момент сброса исходного дня запроса."""
        super().__init__("Лимит бесплатных консультаций исчерпан.")
        self.reset_at = reset_at


@dataclass(frozen=True)
class Entitlements:
    """Описывает версию настроек, полученную исключительно из доверенной синхронизации."""

    snapshot_id: str
    version: int
    expires_at: datetime
    tier: str
    modes: Mapping[str, str]

    def mode(self, action: str) -> str:
        """Запрещает действие без явного режима в снимке."""
        return self.modes.get(action, "disabled")


def _identifier(value: str) -> None:
    """Отклоняет пустой идентификатор до обращения к хранилищу."""
    if not isinstance(value, str) or not value.strip():
        raise EntitlementError("Требуется непустой идентификатор.")


def _check(db: Connection, client_id: str) -> None:
    """Требует отдельного владельца и транзакции вызывающего кода."""
    _identifier(client_id)
    if not db.entitlements_available or not db.in_transaction:
        raise OperationalError("Для настроек и квот требуется схема версии 4 и открытая транзакция.")


def _validate(db: Connection, settings: Entitlements) -> None:
    """Проверяет формат и срок действия по часам PostgreSQL."""
    _identifier(settings.snapshot_id)
    if type(settings.version) is not int or not 0 < settings.version < 2**63:
        raise EntitlementError("Недопустимая версия настроек.")
    if not isinstance(settings.tier, str) or settings.tier not in _TIERS or not isinstance(settings.modes, Mapping):
        raise EntitlementError("Недопустимый тариф или набор режимов.")
    for action, mode in settings.modes.items():
        _identifier(action)
        if not isinstance(mode, str) or mode not in _MODES:
            raise EntitlementError("Недопустимый режим действия.")
    expiry = settings.expires_at
    if not isinstance(expiry, datetime) or expiry.utcoffset() is None:
        raise EntitlementError("Требуется срок действия с часовым поясом.")
    if expiry <= db.execute("SELECT clock_timestamp()").fetchone()[0]:
        raise EntitlementError("Срок действия настроек истёк.")


def _row_key(client_id: str, version: int, snapshot_id: str) -> str:
    """Кодирует составной ключ без разделителя полей AAD."""
    key = json.dumps([client_id, version, snapshot_id], separators=(",", ":"))
    return urlsafe_b64encode(key.encode()).decode("ascii")


def _latest(db: Connection, cipher: StateCipher, client_id: str) -> Entitlements | None:
    """Читает только последнюю версию, исключая возврат к устаревшим правам."""
    row = db.execute(
        """SELECT snapshot_id, version, payload FROM entitlement_versions
           WHERE client_id=%s ORDER BY version DESC LIMIT 1""",
        (client_id,),
    ).fetchone()
    if row is None:
        return None
    snapshot_id, version, payload = row
    data = json.loads(
        cipher.decrypt_bytes(
            payload,
            table="entitlement_versions",
            row_key=_row_key(client_id, version, snapshot_id),
            client_id=client_id,
        )
    )
    return Entitlements(snapshot_id, version, datetime.fromisoformat(data["expires_at"]), data["tier"], data["modes"])


def save_trusted_entitlements(db: Connection, cipher: StateCipher, client_id: str, settings: Entitlements) -> bool:
    """Добавляет снимок после проверки источника доверенной службой синхронизации.

    Возвращает:
        False при идентичном повторе актуальной версии, True после вставки.

    Вызывает:
        EntitlementError при откате версии, конфликте или истечении срока.

    Побочные эффекты:
        Сериализует обновления владельца до конца внешней транзакции READ COMMITTED.
    """
    _check(db, client_id)
    db.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':entitlements:' || %s, 0))",
        (client_id,),
    )
    _validate(db, settings)
    latest = _latest(db, cipher, client_id)
    if latest == settings:
        return False
    if latest and settings.version <= latest.version:
        raise EntitlementError("Версия настроек устарела или конфликтует с сохранённой.")
    body = json.dumps(
        {
            "tier": settings.tier,
            "modes": dict(settings.modes),
            "expires_at": settings.expires_at.astimezone(UTC).isoformat(),
        }
    ).encode()
    payload = cipher.encrypt_bytes(
        body,
        table="entitlement_versions",
        row_key=_row_key(client_id, settings.version, settings.snapshot_id),
        client_id=client_id,
    )
    inserted = db.execute(
        """INSERT INTO entitlement_versions (client_id, version, snapshot_id, payload)
           VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING""",
        (client_id, settings.version, settings.snapshot_id, payload),
    ).rowcount
    if not inserted:
        raise EntitlementError("Идентификатор снимка или версия уже использованы.")
    return True


def current_entitlements(db: Connection, cipher: StateCipher, client_id: str) -> Entitlements:
    """Возвращает действующий снимок владельца или отклоняет доступ до синхронизации."""
    _check(db, client_id)
    settings = _latest(db, cipher, client_id)
    if settings is None:
        raise EntitlementError("Настройки владельца отсутствуют.")
    _validate(db, settings)
    return settings


@dataclass(frozen=True)
class Consultation:
    """Связывает деловой запрос с задачей и поколением её аренды."""

    client_id: str
    request_id: str
    fingerprint: bytes
    task_id: str
    fence: int


@dataclass(frozen=True)
class ClaimedJobContext:
    """Передаёт подтверждённый контекст захваченной задачи между очередью и исполнителем."""

    owner: str
    task_id: str
    request_digest: str
    fingerprint: str
    fencing_generation: int

    def to_wire(self) -> dict[str, Any]:
        """Сериализует контекст задачи в JSON-совместимый словарь для передачи по IPC."""
        return {
            "owner": self.owner,
            "task_id": self.task_id,
            "request_digest": self.request_digest,
            "fingerprint": self.fingerprint,
            "fencing_generation": self.fencing_generation,
        }

    @classmethod
    def from_wire(cls, raw: Mapping[str, Any]) -> ClaimedJobContext:
        """Проверяет строгий формат контекста задачи, полученного из доверенного канала."""
        if not isinstance(raw, Mapping):
            raise EntitlementError("Требуется словарь контекста задачи.")
        expected = {"owner", "task_id", "request_digest", "fingerprint", "fencing_generation"}
        if set(raw.keys()) != expected:
            raise EntitlementError("Недопустимый набор полей контекста задачи.")
        owner = raw["owner"]
        task_id = raw["task_id"]
        request_digest = raw["request_digest"]
        fingerprint = raw["fingerprint"]
        fence = raw["fencing_generation"]
        _identifier(owner)
        _identifier(task_id)
        _identifier(request_digest)
        if not isinstance(fingerprint, str) or len(fingerprint) != 64:
            raise EntitlementError("Требуется 64-символьный hex-отпечаток запроса.")
        try:
            fp_bytes = bytes.fromhex(fingerprint)
        except ValueError as exc:
            raise EntitlementError("Недопустимый hex-отпечаток запроса.") from exc
        if len(fp_bytes) != 32:
            raise EntitlementError("Требуется 32-байтный отпечаток запроса.")
        if type(fence) is not int or fence <= 0:
            raise EntitlementError("Недопустимое поколение задачи.")
        return cls(owner, task_id, request_digest, fingerprint.lower(), fence)

    def to_consultation(self) -> Consultation:
        """Преобразует контекст задачи в запрос резерва консультации."""
        return Consultation(
            client_id=self.owner,
            request_id=self.request_digest,
            fingerprint=bytes.fromhex(self.fingerprint),
            task_id=self.task_id,
            fence=self.fencing_generation,
        )


def verify_claimed_job(db: Connection, context: ClaimedJobContext) -> None:
    """Проверяет действующую аренду, владельца, поколение и отпечаток задачи в PostgreSQL."""
    if not db.core_available:
        raise OperationalError("Для проверки аренды задачи требуется схема версии 3.")
    row = db.execute(
        """SELECT st.status, st.fence, st.lease_until, st.dedup_key,
                  jt.status AS job_status, jt.fingerprint AS job_fingerprint, jt.request_id AS job_request_id
           FROM scheduled_tasks AS st
           JOIN job_tasks AS jt ON jt.task_id = st.task_id
           WHERE st.client_id=%s AND st.task_id=%s""",
        (context.owner, context.task_id),
    ).fetchone()
    if (
        row is None
        or row["dedup_key"] != context.request_digest
        or row["fence"] != context.fencing_generation
        or row["job_status"] != "running"
    ):
        raise EntitlementError("Контекст задачи не подтверждён в хранилище.")
    if not hmac.compare_digest(bytes(row["job_request_id"]).hex(), context.request_digest):
        raise EntitlementError("Контекст задачи не подтверждён в хранилище.")
    if not hmac.compare_digest(bytes(row["job_fingerprint"]), bytes.fromhex(context.fingerprint)):
        raise EntitlementError("Контекст задачи не подтверждён в хранилище.")
    _require_lease(db, row)


@dataclass(frozen=True)
class Reservation:
    """Разрешает начать обработку только при acquired=True, включая смену поколения."""

    status: str
    quota_day: date
    reset_at: datetime
    acquired: bool


def _lock_quota(db: Connection, request: Consultation) -> tuple[Row, Row | None, Row]:
    """Блокирует задачу, исходные сутки владельца и резерв в неизменном порядке."""
    owner = request.client_id
    _check(db, owner)
    _identifier(request.task_id)
    _identifier(request.request_id)
    if not isinstance(request.fingerprint, bytes) or len(request.fingerprint) != 32:
        raise EntitlementError("Требуется 32-байтный отпечаток запроса.")
    if type(request.fence) is not int or request.fence <= 0:
        raise EntitlementError("Недопустимое поколение задачи.")
    task = db.execute(
        "SELECT status, fence, lease_until FROM scheduled_tasks WHERE client_id=%s AND task_id=%s FOR UPDATE",
        (owner, request.task_id),
    ).fetchone()
    if task is None or task["fence"] != request.fence:
        raise EntitlementError("Задача отсутствует или поколение устарело.")
    identity = (owner, request.request_id)
    # Сериализует один запрос даже при конкуренции разных задач по разные стороны полуночи.
    db.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':consultation:' || %s, 0))",
        (json.dumps(identity),),
    )
    if db.execute(
        "SELECT 1 FROM consultation_reservations WHERE client_id=%s AND task_id=%s AND request_id<>%s",
        (owner, request.task_id, request.request_id),
    ).fetchone():
        raise EntitlementError("Задача уже связана с другим запросом.")
    # День неизменяем, поэтому для выбора счётчика достаточно чтения без блокировки.
    day = db.execute(
        """SELECT COALESCE((SELECT quota_day FROM consultation_reservations WHERE client_id=%s AND request_id=%s),
                           (clock_timestamp() AT TIME ZONE 'Europe/Moscow')::date)""",
        identity,
    ).fetchone()[0]
    db.execute(
        "INSERT INTO consultation_counters (client_id, quota_day) VALUES (%s, %s) ON CONFLICT DO NOTHING",
        (owner, day),
    )
    counter = db.execute(
        """SELECT quota_day, reserved, consumed, (quota_day + 1)::timestamp AT TIME ZONE 'Europe/Moscow' AS reset_at
           FROM consultation_counters WHERE client_id=%s AND quota_day=%s FOR UPDATE""",
        (owner, day),
    ).fetchone()
    previous = db.execute(
        """SELECT task_id, fingerprint, quota_day, fence, status FROM consultation_reservations
           WHERE client_id=%s AND request_id=%s FOR UPDATE""",
        identity,
    ).fetchone()
    if previous and (previous["task_id"], previous["fingerprint"], previous["quota_day"]) != (
        request.task_id,
        request.fingerprint,
        day,
    ):
        raise EntitlementError("Запрос уже связан с другими параметрами.")
    return counter, previous, task


def _require_lease(db: Connection, task: Row) -> None:
    """После ожидания блокировок проверяет срок аренды по часам базы."""
    if task["status"] != "running" or task["lease_until"] <= db.execute("SELECT clock_timestamp()").fetchone()[0]:
        raise EntitlementError("Нет действующей аренды задачи.")


def reserve_free_consultation(db: Connection, cipher: StateCipher, request: Consultation) -> Reservation:
    """Резервирует один ответ Free в короткой транзакции до запуска модели.

    Возвращает:
        Состояние исходного резерва и признак права начать обработку после фиксации.

    Вызывает:
        QuotaExceeded при исчерпании лимита, EntitlementError при конфликте или отсутствии прав.
    """
    counter, previous, task = _lock_quota(db, request)
    day, reset = counter["quota_day"], counter["reset_at"]
    if previous and previous["status"] != "reserved":
        return Reservation(previous["status"], day, reset, False)
    _require_lease(db, task)
    if previous:
        if previous["fence"] > request.fence:
            raise EntitlementError("Поколение резерва устарело.")
        if previous["fence"] == request.fence:
            return Reservation("reserved", day, reset, False)
        db.execute(
            "UPDATE consultation_reservations SET fence=%s WHERE client_id=%s AND request_id=%s",
            (request.fence, request.client_id, request.request_id),
        )
        try:
            free = current_entitlements(db, cipher, request.client_id).tier == "Free"
        except EntitlementError:
            free = False
        return Reservation("reserved", day, reset, free)
    else:
        if current_entitlements(db, cipher, request.client_id).tier != "Free":
            raise EntitlementError("Резерв предназначен только для тарифа Free.")
        if counter["reserved"] + counter["consumed"] >= FREE_DAILY_LIMIT:
            raise QuotaExceeded(reset)
        inserted = db.execute(
            """INSERT INTO consultation_reservations (client_id, request_id, fingerprint, task_id, quota_day, fence)
               VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING""",
            (request.client_id, request.request_id, request.fingerprint, request.task_id, day, request.fence),
        )
        if not inserted.rowcount:
            raise EntitlementError("Запрос или задача уже связаны с другим резервом.")
        db.execute(
            "UPDATE consultation_counters SET reserved=reserved+1 WHERE client_id=%s AND quota_day=%s",
            (request.client_id, day),
        )
    return Reservation("reserved", day, reset, True)


def finalize_consultation(db: Connection, request: Consultation, *, delivered: bool) -> bool:
    """Списывает ответ или освобождает резерв при подтверждённой неудаче, включая отмену задачи.

    Возвращает:
        True при переходе, False при повторе того же результата без права повторной выдачи.

    Побочные эффекты:
        Меняет исходный счётчик в транзакции вызывающего кода вместе с результатом задачи.
        При неопределённом исходе вызов запрещён, резерв остаётся до сверки.
    """
    if type(delivered) is not bool:
        raise EntitlementError("Требуется подтверждённый результат.")
    counter, previous, task = _lock_quota(db, request)
    failed = not delivered and task["status"] in ("failed", "cancelled")
    if not previous or previous["fence"] > request.fence or (previous["fence"] != request.fence and not failed):
        raise EntitlementError("Нет резерва текущего поколения.")
    status = "consumed" if delivered else "released"
    if previous["status"] == status:
        return False
    if previous["status"] != "reserved":
        raise EntitlementError("Резерв уже завершён с другим результатом.")
    if not failed:
        _require_lease(db, task)
    elif previous["fence"] < request.fence:
        db.execute(
            "UPDATE consultation_reservations SET fence=%s WHERE client_id=%s AND request_id=%s",
            (request.fence, request.client_id, request.request_id),
        )
    db.execute(
        """UPDATE consultation_counters SET reserved=reserved-1, consumed=consumed+%s
           WHERE client_id=%s AND quota_day=%s""",
        (int(delivered), request.client_id, counter["quota_day"]),
    )
    db.execute(
        "UPDATE consultation_reservations SET status=%s WHERE client_id=%s AND request_id=%s",
        (status, request.client_id, request.request_id),
    )
    return True


@dataclass(frozen=True)
class ActionRegistry:
    """Фиксирует перечень действий для одной версии протокола."""

    version: int = 1
    actions: frozenset[str] = frozenset({
        "transfer_self", "transfer_third_party", "payment", "balance_distribution", "investment"
    })

    def register(self, action: str) -> ActionRegistry:
        """Возвращает новую версию без изменения действующих правил."""
        _identifier(action)
        if action in self.actions:
            raise EntitlementError("Действие уже зарегистрировано.")
        return ActionRegistry(self.version + 1, self.actions | {action})


ACTIONS = ActionRegistry()


def execution_mode(settings: Entitlements, action: str, registry: ActionRegistry = ACTIONS) -> str:
    """Ограничивает режим тарифом, сохраняя запрет для неизвестных действий."""
    if action not in registry.actions or settings.tier not in {"Pro", "Max", "Ultra"}:
        return "disabled"
    mode = settings.mode(action)
    if mode not in _MODES or mode == "disabled":
        return "disabled"
    return "manual" if settings.tier == "Pro" else mode


def permits_activity(settings: Entitlements, activity: str) -> bool:
    """Проверяет возможности без исполнения. Квоту консультаций проверяет отдельный резерв."""
    if settings.tier not in _TIERS:
        return False
    if activity in {"analytics", "consultation"}:
        return True
    if activity == "requested_planning":
        return settings.tier in {"Pro", "Max", "Ultra"}
    if activity in {"forecasting", "alerting", "monitoring", "proposals", "approved_plans"}:
        return settings.tier in {"Max", "Ultra"}
    return settings.tier == "Ultra" and activity in {"independent_strategy", "replanning"}
