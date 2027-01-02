"""Хранит зашифрованную переписку и сверяет решения с журналом коннектора."""

import base64
from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
import json
import re
from typing import Any
from uuid import uuid4

from src.common.wire.connector import BANK_PROVIDERS, canonical_json, decode_json, preview_digest

from ..agents.analytics.cards import cards_from_result, utc_stamp
from ..privacy.detector import PrivacyDetector
from ..privacy.errors import PrivacyStorageError
from ..privacy.store import StateCipher
from ..shared.models import validate_identifier
from ..storage import postgres


class HistoryError(Exception):
    """Передаёт безопасный код ошибки чтения или выбора редакции."""

    def __init__(self, status_code: int, code: str) -> None:
        """Сохраняет HTTP-статус и код без исходного запроса."""
        super().__init__(code)
        self.status_code = status_code
        self.code = code


def _text(value: Any) -> str:
    """Исключает секреты и управляющие символы из текста ответа."""
    if not isinstance(value, str) or PrivacyDetector().detect_auth_secrets(value):
        return ""
    return "".join(char for char in value if char.isprintable() or char in "\n\t")


def _terms(draft: dict) -> dict:
    """Берёт только известные условия из сохранённого проекта."""
    args = draft["arguments"]
    action = draft["tool_id"]
    if draft.get("verified_preparation") and draft.get("provider_id") in BANK_PROVIDERS:
        if args["intent_digest_value"] != preview_digest(args["snapshot"], args["ref"], args["preview"]):
            raise HistoryError(409, "incomplete_terms")
        intent = decode_json(args["preview"].encode())
        action, fields = intent["action"], intent["fields"]
        source = fields.get("source") or fields.get("source_account")
        recipient = fields.get("recipient") or fields.get("destination")
        if any(_text(value) != value for value in fields.values()):
            raise HistoryError(409, "incomplete_terms")
        args = dict(fields, recipient=recipient, conditions=f"Источник: {source}" if source else None)
    terms = {key: _text(args.get(key)) or None for key in (
        "recipient", "amount", "currency", "fee", "conditions", "risk",
    )}
    terms["action"] = _text(action)
    for key in ("amount", "fee"):
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", terms[key] or ""):
            terms[key] = None
    if not re.fullmatch("[A-Z]{3}", terms["currency"] or ""):
        terms["currency"] = None
    return terms


def _digest(value: Any) -> str:
    """Вычисляет идентификатор канонической редакции или среза."""
    return sha256(canonical_json(value)).hexdigest()


class DialogHistoryStore:
    """Использует транзакцию вызывающей стороны для записи очереди и переписки."""

    def __init__(self, db: postgres.Connection, cipher: StateCipher, client_id: str) -> None:
        """Привязывает экземпляр к одному владельцу и соединению."""
        self.db = db
        self.cipher = cipher
        self.client_id = client_id

    def _seal(self, table: str, key: str, value: dict) -> bytes:
        """Привязывает шифротекст к владельцу и ключу записи."""
        return self.cipher.encrypt_bytes(canonical_json(value), table=table, row_key=key, client_id=self.client_id)

    def _open(self, table: str, key: str, value: bytes) -> dict:
        """Проверяет привязку до разбора содержимого."""
        return json.loads(self.cipher.decrypt_bytes(value, table=table, row_key=key, client_id=self.client_id))

    def _operation(self, thread: str, operation: str, *, lock: bool = False) -> dict | None:
        """Читает журнал по той же области диалога, что и DynamicRuntime."""
        owner = _digest({"owner": self.client_id, "thread": thread})
        row = self.db.execute(
            "SELECT payload FROM runtime_connector_operations WHERE owner=%s AND operation_id=%s"
            + (" FOR UPDATE" if lock else ""), (owner, operation),
        ).fetchone()
        if not row:
            return None
        state = json.loads(self.cipher.decrypt_bytes(
            row[0], table="runtime_connector_operations", row_key=operation, client_id=owner,
        ))
        if state.get("delegated") or state["draft"]["operation_id"] != operation:
            return None
        return state

    def _save(self, decision: dict) -> None:
        """Обновляет единственный источник решения для истории и списка сверки."""
        key = decision["message_id"]
        self.db.execute(
            """UPDATE unresolved_decisions SET status=%s, task_id=%s, payload=%s
               WHERE client_id=%s AND decision_id=%s""",
            (decision["state"], decision["task_id"], self._seal("unresolved_decisions", key, decision),
             self.client_id, key),
        )

    def _publish(self, row: postgres.Row, confirmation: dict) -> None:
        """Публикует только проект из предметного журнала с совпадающим хешем."""
        operation = confirmation.get("operation_id")
        if not isinstance(operation, str):
            return
        state = self._operation(row["thread_id"], operation, lock=True)
        if not state or state["status"] != "draft" or validate_identifier(operation) != operation:
            return
        draft = state["draft"]
        revision = _digest(draft)
        if revision != confirmation.get("draft_hash") or not draft.get("expires_at"):
            return
        key = row["message_id"]
        decision = dict(
            thread_id=row["thread_id"], message_id=key, operation_id=operation, draft_hash=revision,
            created_at=utc_stamp(row["created_at"]), expires_at=utc_stamp(draft["expires_at"]),
            terms=_terms(draft), state="open", request_id=None, task_id=None, outcome=None,
        )
        self.db.execute(
            """INSERT INTO unresolved_decisions
               (client_id, decision_id, thread_id, revision, status, payload, created_at)
               VALUES (%s,%s,%s,%s,'open',%s,%s) ON CONFLICT (client_id,thread_id,revision) DO NOTHING""",
            (self.client_id, key, row["thread_id"], revision, self._seal("unresolved_decisions", key, decision),
             row["created_at"]),
        )

    def submit_decision(self, thread: str, params: dict, request_id: str, task_id: str) -> None:
        """Проверяет исходную редакцию под блокировкой до передачи задания обработчику."""
        row = self.db.execute(
            """SELECT decision_id, payload FROM unresolved_decisions
               WHERE client_id=%s AND thread_id=%s AND revision=%s AND status='open' FOR UPDATE""",
            (self.client_id, thread, params["draft_hash"]),
        ).fetchone()
        if not row:
            raise HistoryError(409, "decision_conflict")
        decision = self._open("unresolved_decisions", row[0], row[1])
        state = self._operation(thread, decision["operation_id"], lock=True)
        if (
            not state or state["status"] != "draft" or decision["operation_id"] != params["operation_id"]
            or _digest(state["draft"]) != params["draft_hash"]
            or datetime.fromisoformat(decision["expires_at"]) <= datetime.now(UTC)
        ):
            raise HistoryError(409, "decision_conflict")
        terms = decision["terms"]
        is_cancellation = bool(state["draft"].get("cancel_operation_id"))
        if params["approved"] and (
            (is_cancellation and not terms.get("action"))
            or (
                not is_cancellation
                and (
                    not all(terms[key] for key in ("action", "recipient", "amount", "currency", "fee"))
                    or Decimal(terms["amount"]) <= 0
                )
            )
        ):
            raise HistoryError(409, "incomplete_terms")
        decision.update(state="submitted", request_id=request_id, task_id=task_id)
        self._save(decision)

    def reconcile(self, owner: bytes, task_id: str | None = None) -> None:
        """Снимает неопределённость только по подтверждённому состоянию той же редакции."""
        rows = self.db.execute(
            """SELECT d.decision_id, d.payload, j.status FROM unresolved_decisions d
               LEFT JOIN job_tasks j ON j.task_id=d.task_id AND j.thread_id=d.thread_id AND j.owner=%s
               WHERE d.client_id=%s AND d.status IN ('open','submitted','unknown')"""
            + (" AND d.task_id=%s" if task_id else "") + " ORDER BY d.decision_id FOR UPDATE OF d",
            (owner, self.client_id, task_id) if task_id else (owner, self.client_id),
        ).fetchall()
        for key, encrypted, job_status in rows:
            decision = self._open("unresolved_decisions", key, encrypted)
            previous = decision["state"]
            state = self._operation(decision["thread_id"], decision["operation_id"])
            matches = state and _digest(state["draft"]) == decision["draft_hash"]
            if previous == "open":
                if not matches or state["status"] != "draft":
                    decision["state"] = "superseded"
                elif datetime.fromisoformat(decision["expires_at"]) <= datetime.now(UTC):
                    decision["state"] = "expired"
            elif matches and state["status"] in {"succeeded", "rejected", "cancelled"}:
                status = state["status"]
                texts = {"succeeded": "Операция выполнена.", "rejected": "Операция отклонена.",
                         "cancelled": "Операция отменена."}
                decision.update(state="resolved", outcome={"status": status, "text": texts[status]})
            elif job_status not in ("queued", "running"):
                decision["state"] = "unknown"
            if decision["state"] != previous:
                self._save(decision)

    def append(self, thread: str, task: str, request: bytes, kind: str, payload: dict) -> None:
        """Фиксирует сообщение и связанные данные без копирования служебного ответа."""
        key = str(uuid4())
        text = _text(payload.get("message"))
        if kind == "result" and (reply := _text(payload.get("model_text"))):
            text = f"{reply}\n\n{text}" if text and text != reply else reply
        if kind == "submission" and payload.get("approved") is not None:
            text = "Подтверждаю" if payload["approved"] else "Отклоняю"
        encrypted = self._seal("dialog_history", f"{thread}:{task}:{kind}:{key}", {"text": text})
        row = self.db.execute(
            """INSERT INTO dialog_history (client_id,thread_id,task_id,request_id,kind,message_id,payload)
               VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING thread_id,message_id,created_at""",
            (self.client_id, thread, task, request, kind, key, encrypted),
        ).fetchone()
        if kind != "result":
            return
        if payload.get("requires_confirmation") and isinstance(payload.get("confirmation"), dict):
            self._publish(row, payload["confirmation"])
        for report in cards_from_result(payload):
            card_id = str(uuid4())
            card = dict(version=1, card_id=card_id, thread_id=thread, message_id=key,
                        generated_at=utc_stamp(row["created_at"]), fallback=text or report["coverage_note"],
                        report=report)
            self.db.execute(
                """INSERT INTO cards (client_id,card_id,thread_id,message_id,payload,created_at)
                   VALUES (%s,%s,%s,%s,%s,%s)""",
                (self.client_id, card_id, thread, key, self._seal("cards", card_id, card), row["created_at"]),
            )

    def _message(self, row: postgres.Row) -> dict:
        """Связывает текст с текущей квитанцией, исходным решением и карточками."""
        thread, task, kind, key = (row[name] for name in ("thread_id", "task_id", "kind", "message_id"))
        text = self._open("dialog_history", f"{thread}:{task}:{kind}:{key}", row["payload"])["text"]
        decision = self.db.execute(
            "SELECT payload FROM unresolved_decisions WHERE client_id=%s AND thread_id=%s AND decision_id=%s",
            (self.client_id, thread, key),
        ).fetchone()
        cards = self.db.execute(
            "SELECT card_id,payload FROM cards WHERE client_id=%s AND thread_id=%s AND message_id=%s ORDER BY card_id",
            (self.client_id, thread, key),
        )
        return dict(
            message_id=key, thread_id=thread, task_id=task, status=row["status"], text=text,
            role="assistant" if kind == "result" else "user", created_at=utc_stamp(row["created_at"]),
            decision=self._open("unresolved_decisions", key, decision[0]) if decision else None,
            cards=[self._card(card) for card in cards],
        )

    def _card(self, row: postgres.Row) -> dict:
        """Оставляет только текстовую замену отчёта неизвестной версии."""
        card = self._open("cards", row["card_id"], row["payload"])
        if card["version"] != 1:
            card["report"] = None
        return card

    def _query(self, route: str, owner: bytes, thread: str | None, filters: dict) -> tuple[str, tuple]:
        """Выбирает стабильную сортировку и ограничивает каждую связь владельцем."""
        if route == "history":
            if not self.db.execute(
                "SELECT 1 FROM job_threads WHERE owner=%s AND thread_id=%s", (owner, thread),
            ).fetchone():
                raise HistoryError(404, "not_found")
            return (
                """SELECT h.*, j.status, h.message_id AS position FROM dialog_history h
                   JOIN job_tasks j ON j.task_id=h.task_id AND j.owner=%s AND j.thread_id=h.thread_id
                   WHERE h.client_id=%s AND h.thread_id=%s ORDER BY h.sequence_id DESC""",
                (owner, self.client_id, thread),
            )
        if route == "dialogs":
            return (
                """SELECT t.thread_id,h.task_id,h.kind,h.message_id,h.payload,
                          coalesce(h.created_at,t.created_at) AS updated_at,
                          coalesce(h.message_id,t.thread_id) AS position
                   FROM job_threads t LEFT JOIN LATERAL (
                       SELECT * FROM dialog_history WHERE thread_id=t.thread_id AND client_id=%s
                       ORDER BY sequence_id DESC LIMIT 1
                   ) h ON true WHERE t.owner=%s AND (h.message_id IS NOT NULL OR t.created_at IS NOT NULL)
                   ORDER BY updated_at DESC,t.thread_id DESC""", (self.client_id, owner),
            )
        if route == "unresolved":
            return (
                """SELECT decision_id AS position,payload FROM unresolved_decisions
                   WHERE client_id=%s AND status IN ('open','submitted','unknown')
                   ORDER BY created_at DESC,decision_id DESC""", (self.client_id,),
            )
        if route != "analytics":
            raise ValueError
        query = "SELECT card_id AS position,card_id,payload FROM cards WHERE client_id=%s"
        args = [self.client_id]
        for field, operator in (("from_at", ">="), ("to_at", "<")):
            if filters[field]:
                query += f" AND created_at {operator} %s"
                args.append(filters[field])
        return query + " ORDER BY created_at DESC,card_id DESC", tuple(args)

    def _item(self, route: str, row: postgres.Row, filters: dict) -> dict | None:
        """Проецирует одну запись в публичный ответ без содержимого служебных полей."""
        if route == "history":
            return self._message(row)
        if route == "unresolved":
            return self._open("unresolved_decisions", row["position"], row["payload"])
        if route == "dialogs":
            preview = ""
            if row["message_id"]:
                key = f"{row['thread_id']}:{row['task_id']}:{row['kind']}:{row['message_id']}"
                preview = self._open("dialog_history", key, row["payload"])["text"][:160]
            return dict(thread_id=row["thread_id"], updated_at=utc_stamp(row["updated_at"]), preview=preview)
        card = self._card(row)
        report = card["report"] or {}
        if filters["currency"] and not any(
            filters["currency"] in (report.get(group) or {})
            for group in ("totals_by_currency", "flows_by_currency", "market_revaluation", "non_completed_operations")
        ):
            return None
        return card

    def _decode(self, cursor: str) -> dict:
        """Отличает повреждённый курсор от корректного курсора другого владельца."""
        try:
            raw = base64.urlsafe_b64decode(cursor + "===")
            if base64.urlsafe_b64encode(raw).decode().rstrip("=") != cursor:
                raise ValueError
            return json.loads(self.cipher.decrypt_bytes(raw, table="history_cursor", row_key="v1"))
        except (ValueError, PrivacyStorageError):
            raise HistoryError(422, "invalid_request") from None

    def page(self, route: str, owner: bytes, limit: int, cursor: str | None,
             thread: str | None = None, *, reconcile: bool = True, **filters: Any) -> dict:
        """Ограничивает размер страницы и проверяет срез в согласованной транзакции."""
        if type(limit) is not int or not 1 <= limit <= 50:
            raise HistoryError(422, "invalid_request")
        scope = _digest([self.client_id, route, thread, filters])
        now = int(datetime.now(UTC).timestamp())
        token = self._decode(cursor) if cursor is not None else None
        if token and token["scope"] != scope:
            raise HistoryError(404, "not_found")
        if reconcile and route in ("unresolved", "history"):
            self.reconcile(owner)
        query, args = self._query(route, owner, thread, filters)
        snapshot = self.db.execute(
            f"SELECT count(*),max(position),bit_xor(hashtextextended(position,0)) FROM ({query}) AS entries", args,
        ).fetchone()
        stamp = _digest(list(snapshot))
        if token and (token["stamp"] != stamp or token["expires"] <= now):
            raise HistoryError(409, "cursor_stale")
        offset = token["offset"] if token else 0
        items = []
        size = 600
        while offset < snapshot[0]:
            rows = self.db.execute(query + " OFFSET %s LIMIT %s", (*args, offset, limit + 1)).fetchall()
            for row in rows:
                item = self._item(route, row, filters)
                if item is not None:
                    size += len(canonical_json(item)) + 1
                    if len(items) == limit or size > 4 * 1024 * 1024:
                        if not items:
                            raise HistoryError(503, "unavailable")
                        value = dict(scope=scope, stamp=stamp, offset=offset,
                                     expires=token["expires"] if token else now + 900)
                        raw = self.cipher.encrypt_bytes(canonical_json(value), table="history_cursor", row_key="v1")
                        return dict(items=items, next_cursor=base64.urlsafe_b64encode(raw).decode().rstrip("="))
                    items.append(item)
                offset += 1
        return dict(items=items, next_cursor=None)
