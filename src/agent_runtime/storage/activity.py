"""Хранит зашифрованные события вызовов и завершения задач в журнале владельца."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal, localcontext
import json
from typing import Any
from uuid import uuid4

from src.common.wire.rag import REPORT_SUBGRAPHS

from ..privacy.store import StateCipher
from .entitlements import FREE_DAILY_LIMIT, EntitlementError, current_entitlements
from .postgres import Connection, Row

_AGENTS = (*REPORT_SUBGRAPHS, "supervisor")
_SAFE_REASONS = frozenset({
    "access_denied", "invalid_request", "privacy_rejected", "branch_unavailable",
    "consultation_quota_exhausted", "plan_limit", "model_error", "lease_expired",
    "execution_timeout", "result_too_large", "rag_error", "bank_error", "invest_error", "digital_error",
    "analytics_error", "reconciliation_required", "plan_abstained", "plan_error",
})


@dataclass(frozen=True)
class Activity:
    """Привязывает журнал к доверенному владельцу и ключу состояния рантайма."""

    db: Connection
    cipher: StateCipher
    owner: str

    @contextmanager
    def _write_tx(self) -> Iterator[None]:
        """Открывает транзакцию или ограничивает откат точкой сохранения вызывающего кода."""
        if not self.db.in_transaction:
            with self.db:
                yield
            return
        self.db.execute("SAVEPOINT activity_write")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK TO SAVEPOINT activity_write")
            raise
        finally:
            self.db.execute("RELEASE SAVEPOINT activity_write")

    def _append(self, key: str, task: str | None, event: dict[str, Any]) -> None:
        """Добавляет запись без изменения прежних событий и без сохранения текста запроса."""
        payload = self.cipher.encrypt_bytes(
            json.dumps(event, allow_nan=False).encode(), table="usage_records", row_key=key, client_id=self.owner,
        )
        self.db.execute(
            """INSERT INTO usage_records (client_id, usage_id, task_id, recorded_at, payload)
               VALUES (%s, %s, %s, clock_timestamp(), %s)""",
            (self.owner, key, task, payload),
        )

    def _read(self, row: Row) -> dict[str, Any]:
        """Проверяет привязку к владельцу и идентификатору события."""
        return json.loads(self.cipher.decrypt_bytes(
            row["payload"], table="usage_records", row_key=row["usage_id"], client_id=self.owner,
        ))

    def running_task(self, thread: str) -> str | None:
        """Находит единственную активную задачу диалога, не предоставляя полномочий."""
        row = self.db.execute(
            """SELECT s.task_id FROM scheduled_tasks s JOIN job_tasks j USING (task_id)
               WHERE s.client_id=%s AND j.thread_id=%s AND j.status='running' AND s.status='running'""",
            (self.owner, thread),
        ).fetchone()
        return row[0] if row else None

    def terminal(self, task: str, status: str, reason: str | None, route: str | None = None) -> None:
        """Записывает безопасный итог в общей транзакции очереди и консультации."""
        self._append("terminal:" + task, task, {
            "kind": "terminal", "status": status, "reason": reason if reason in _SAFE_REASONS else status,
            "agent": route if route in REPORT_SUBGRAPHS else "supervisor",
        })

    def trace(self, task: str | None, level: str, reason: str, agent: str = "supervisor") -> None:
        """Отмечает решение без обращения к провайдеру."""
        self._append("trace:" + uuid4().hex, task, {
            "kind": "trace", "level": level, "reason": reason, "agent": agent,
            "input_tokens": 0, "output_tokens": 0, "cost": "0",
        })

    def reserve(self, task: str | None, level: str, agent: str, model: str, limit: int) -> str | None:
        """Сериализует попытки владельца за скользящую минуту, включая оборванные вызовы."""
        with self._write_tx():
            self.db.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':usage:' || %s, 0))",
                (self.owner,),
            )
            count = self.db.execute(
                """SELECT count(*) FROM usage_records WHERE client_id=%s AND usage_id LIKE 'call:%%'
                   AND recorded_at > clock_timestamp() - interval '1 minute'""", (self.owner,),
            ).fetchone()[0]
            if count >= limit:
                self.trace(task, level, "frequency_limit", agent)
                return None
            call = uuid4().hex
            self._append("call:" + call, task, {
                "kind": "call", "level": level, "agent": agent, "model": model, "reason": "pending",
                "cost": None, "input_tokens": None, "output_tokens": None,
            })
            return call

    def finish(self, task: str | None, call: str, reason: str, usage: dict[str, Any],
               cache_key: str | None = None, label: str | None = None) -> None:
        """Сохраняет результат отдельной записью даже при непригодном ответе модели."""
        self._append("result:" + call, task, {
            **usage, "reason": reason, "cache_key": cache_key, "label": label,
        })

    def cached_label(self, key: str) -> str | None:
        """Читает только недавнюю классификацию без текста, аргументов или планов."""
        rows = self.db.execute(
            """SELECT usage_id, payload FROM usage_records WHERE client_id=%s AND usage_id LIKE 'result:%%'
               AND recorded_at > clock_timestamp() - interval '10 minutes'
               ORDER BY recorded_at DESC LIMIT 64""", (self.owner,),
        )
        for row in rows:
            event = self._read(row)
            if event["cache_key"] == key and event["label"] in ("greeting", "thanks", "other"):
                return event["label"]
        return None

    def history(self, limit: int = 100) -> list[dict[str, Any]]:
        """Возвращает последние события владельца без ключей кеша и классификаций."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Недопустимый размер истории.")
        rows = self.db.execute(
            """SELECT u.*, r.usage_id AS result_id, r.payload AS result_payload
               FROM usage_records u LEFT JOIN usage_records r ON r.client_id=u.client_id
                 AND r.usage_id='result:' || substr(u.usage_id, 6) AND u.usage_id LIKE 'call:%%'
               WHERE u.client_id=%s AND u.usage_id NOT LIKE 'result:%%'
               ORDER BY u.recorded_at DESC, u.usage_id DESC LIMIT %s""", (self.owner, limit),
        )
        events = []
        for row in rows:
            event = self._read(row)
            if row["result_id"]:
                result = json.loads(self.cipher.decrypt_bytes(
                    row["result_payload"], table="usage_records", row_key=row["result_id"], client_id=self.owner,
                ))
                event.update({k: v for k, v in result.items() if k not in ("label", "cache_key")})
            events.append(dict(event, task_id=row["task_id"], recorded_at=row["recorded_at"].isoformat()))
        return events

    def aggregates(self, limit: int = 100) -> dict[str, Any]:
        """Группирует последние события по агенту, разделяя валюты и неизвестные величины."""
        totals = {agent: {"calls": 0, "unknown_cost": 0, "costs": {}, "input_tokens": 0, "output_tokens": 0}
                  for agent in _AGENTS}
        with localcontext() as context:
            context.prec = 64
            for event in self.history(limit):
                if event["kind"] != "call":
                    continue
                group = totals[event["agent"]]
                group["calls"] += 1
                for field in ("input_tokens", "output_tokens"):
                    if group[field] is not None:
                        group[field] = None if event[field] is None else group[field] + event[field]
                if event["cost"] is None:
                    group["unknown_cost"] += 1
                else:
                    costs = group["costs"]
                    currency = event["currency"]
                    costs[currency] = format(Decimal(costs.get(currency, "0")) + Decimal(event["cost"]), "f")
        return totals

    def free_quota(self) -> dict[str, Any] | None:
        """Читает расход, резерв, остаток Free и момент сброса в одной транзакции."""
        if not self.db.entitlements_available:
            return None
        with self._write_tx():
            try:
                if current_entitlements(self.db, self.cipher, self.owner).tier != "Free":
                    return None
            except EntitlementError:
                return None
            row = self.db.execute(
                """WITH today AS (SELECT (clock_timestamp() AT TIME ZONE 'Europe/Moscow')::date AS d)
                   SELECT COALESCE(consumed, 0), COALESCE(reserved, 0),
                          (d + 1)::timestamp AT TIME ZONE 'Europe/Moscow'
                   FROM today LEFT JOIN consultation_counters ON quota_day=d AND client_id=%s""",
                (self.owner,),
            ).fetchone()
            consumed, reserved, reset_at = int(row[0]), int(row[1]), row[2]
            return {
                "consumed": consumed,
                "reserved": reserved,
                "remaining": max(0, FREE_DAILY_LIMIT - (consumed + reserved)),
                "reset_at": reset_at.isoformat(),
            }

    def entitlement_summary(self) -> dict[str, Any] | None:
        """Возвращает тариф и режимы владельца или None при недоступных либо просроченных настройках."""
        if not self.db.entitlements_available:
            return None
        with self._write_tx():
            try:
                settings = current_entitlements(self.db, self.cipher, self.owner)
            except EntitlementError:
                return None
        return {"tier": settings.tier, "modes": dict(settings.modes)}
