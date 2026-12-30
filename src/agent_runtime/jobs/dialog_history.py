"""Зашифрованная история диалогов, карточек аналитики и нерешённых решений."""

from __future__ import annotations

from datetime import UTC, datetime
import base64
import binascii
import json
from typing import Any

from ..privacy.store import StateCipher
from ..storage import postgres


def _json(value: Any) -> bytes:
    """Сериализует JSON без потери Unicode и плавающих значений."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _offset(cursor: str | int | None) -> int:
    """Декодирует bounded cursor без доверия к значению клиента."""
    if cursor is None:
        return 0
    try:
        raw = base64.urlsafe_b64decode(str(cursor) + "===").decode()
        return max(int(raw), 0)
    except (ValueError, UnicodeError, binascii.Error):
        try:
            return max(int(cursor), 0)
        except (TypeError, ValueError):
            return 0


def _cursor(offset: int) -> str:
    """Кодирует позицию страницы в opaque base64url cursor."""
    return base64.urlsafe_b64encode(str(offset).encode()).decode().rstrip("=")


class DialogNotFound(Exception):
    """Сигнализирует об отсутствующем или чужом диалоге."""


class DialogHistoryStore:
    """Сохраняет owner-scoped записи истории только в зашифрованном виде."""

    MAX_PAGE = 100

    def __init__(self, db: postgres.Connection, cipher: StateCipher, client_id: str) -> None:
        """Привязывает экземпляр к одному владельцу и соединению."""
        self.db = db
        self.cipher = cipher
        self.client_id = client_id

    def _seal(self, kind: str, key: str, payload: dict[str, Any]) -> bytes:
        """Шифрует содержимое записи с AAD владельца и ключа."""
        return self.cipher.encrypt_bytes(_json(payload), table=kind, row_key=key, client_id=self.client_id)

    def _open(self, kind: str, key: str, payload: bytes) -> dict[str, Any]:
        """Расшифровывает запись и проверяет её привязку."""
        return json.loads(self.cipher.decrypt_bytes(payload, table=kind, row_key=key, client_id=self.client_id))

    def append_submission(self, thread_id: str, task_id: str, request_id: bytes, payload: dict[str, Any]) -> None:
        """Идемпотентно сохраняет пользовательское сообщение или решение."""
        key = f"{thread_id}:{task_id}:submission"
        encrypted = self._seal("dialog_history", key, payload)
        self.db.execute(
            """INSERT INTO conversations.dialog_history
               (client_id, thread_id, task_id, request_id, kind, payload)
               VALUES (%s,%s,%s,%s,'submission',%s)
               ON CONFLICT (client_id, task_id, kind) DO NOTHING""",
            (self.client_id, thread_id, task_id, request_id, encrypted),
        )

    def append_result(self, thread_id: str, task_id: str, request_id: bytes, payload: dict[str, Any]) -> None:
        """Идемпотентно сохраняет результат задачи в той же транзакции."""
        key = f"{thread_id}:{task_id}:result"
        encrypted = self._seal("dialog_history", key, payload)
        self.db.execute(
            """INSERT INTO conversations.dialog_history
               (client_id, thread_id, task_id, request_id, kind, payload)
               VALUES (%s,%s,%s,%s,'result',%s)
               ON CONFLICT (client_id, task_id, kind) DO UPDATE SET payload=EXCLUDED.payload""",
            (self.client_id, thread_id, task_id, request_id, encrypted),
        )

    def list_dialogs(self, *, limit: int = 50, cursor: str | None = None) -> dict[str, Any]:
        """Возвращает bounded список диалогов и opaque cursor."""
        limit = min(max(int(limit), 1), self.MAX_PAGE)
        args: list[Any] = [self.client_id, _offset(cursor)]
        condition = "client_id=%s"
        rows = self.db.execute(
            f"""SELECT thread_id, max(created_at) AS updated_at, count(*) AS entries
                FROM conversations.dialog_history WHERE {condition}
                GROUP BY thread_id ORDER BY updated_at DESC OFFSET %s LIMIT %s""",
            (*args, limit + 1),
        ).fetchall()
        more = len(rows) > limit
        rows = rows[:limit]
        dialogs = [dict(thread_id=r["thread_id"], updated_at=r["updated_at"].isoformat(), entries=r["entries"], preview=None) for r in rows]
        return {"dialogs": dialogs, "items": dialogs, "next_cursor": _cursor(_offset(cursor) + len(rows)) if more else None}

    def history(self, thread_id: str, *, limit: int = 50, cursor: str | int | None = None) -> dict[str, Any]:
        """Возвращает bounded расшифрованную историю только указанного владельца."""
        limit = min(max(int(limit), 1), self.MAX_PAGE)
        if self.db.execute(
            "SELECT 1 FROM conversations.dialog_history WHERE client_id=%s AND thread_id=%s LIMIT 1",
            (self.client_id, thread_id),
        ).fetchone() is None:
            raise DialogNotFound
        rows = self.db.execute(
            """SELECT task_id, kind, payload, created_at FROM conversations.dialog_history
               WHERE client_id=%s AND thread_id=%s ORDER BY created_at, sequence_id
            OFFSET %s LIMIT %s""", (self.client_id, thread_id, _offset(cursor), limit + 1),
        ).fetchall()
        more = len(rows) > limit
        rows = rows[:limit]
        items = []
        for row in rows:
            key = f"{thread_id}:{row['task_id']}:{row['kind']}"
            items.append({"task_id": row["task_id"], "kind": row["kind"], "created_at": row["created_at"].isoformat(), "payload": self._open("dialog_history", key, row["payload"])})
        return {"thread_id": thread_id, "entries": items, "items": items, "next_cursor": _cursor(_offset(cursor) + len(items)) if more else None}

    def unresolved_decisions(self, *, limit: int = 50, cursor: str | int | None = None) -> dict[str, Any]:
        """Возвращает durable нерешённые решения владельца."""
        limit = min(max(int(limit), 1), self.MAX_PAGE)
        rows = self.db.execute(
            """SELECT decision_id, thread_id, payload, created_at FROM operations.unresolved_decisions
               WHERE client_id=%s AND status='unresolved' ORDER BY created_at OFFSET %s LIMIT %s""",
            (self.client_id, _offset(cursor), limit + 1),
        ).fetchall()
        more = len(rows) > limit
        rows = rows[:limit]
        decisions = [dict(decision_id=r["decision_id"], thread_id=r["thread_id"], created_at=r["created_at"].isoformat(), payload=self._open("unresolved_decisions", r["decision_id"], r["payload"])) for r in rows]
        return {"decisions": decisions, "items": decisions, "next_cursor": _cursor(_offset(cursor) + len(rows)) if more else None}

    def analytics(self, *, limit: int = 50, cursor: str | int | None = None, from_at: str | None = None,
                  to_at: str | None = None, currency: str | None = None) -> dict[str, Any]:
        """Возвращает сохранённые структурированные аналитические отчёты."""
        limit = min(max(int(limit), 1), self.MAX_PAGE)
        rows = self.db.execute(
            """SELECT thread_id, task_id, payload, created_at FROM conversations.dialog_history
               WHERE client_id=%s AND kind='result' ORDER BY created_at DESC, sequence_id DESC
               OFFSET %s LIMIT %s""", (self.client_id, _offset(cursor), limit + 1),
        ).fetchall()
        more = len(rows) > limit
        rows = rows[:limit]
        reports = []
        start = datetime.fromisoformat(from_at) if from_at else None
        end = datetime.fromisoformat(to_at) if to_at else None
        for row in rows:
            if start is not None and row["created_at"] < start:
                continue
            if end is not None and row["created_at"] >= end:
                continue
            payload = self._open("dialog_history", f"{row['thread_id']}:{row['task_id']}:result", row["payload"])
            report = payload.get("analytics_data")
            groups = (report.get("totals_by_currency", {}) | report.get("flows_by_currency", {})) if isinstance(report, dict) else {}
            if report is not None and (currency is None or currency in groups):
                reports.append({"thread_id": row["thread_id"], "task_id": row["task_id"], "created_at": row["created_at"].isoformat(), "report": report})
        return {"analytics": reports, "items": reports, "next_cursor": _cursor(_offset(cursor) + len(rows)) if more else None}

