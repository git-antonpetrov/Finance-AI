"""Хранит диалоги и ограниченную очередь запросов одного экземпляра внутреннего API."""

from collections.abc import Callable
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
import hmac
import json
import os
from pathlib import Path
import select
import stat
import threading
from threading import Condition, Event, Thread
import time
from typing import Any, Iterator
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.common.wire.rag import REPORT_SUBGRAPHS

from . import proactive, worker
from .proactive import DelegatedDispatch
from .scheduler import Scheduler
from ..privacy import sanitize_log_text
from ..privacy.detector import PrivacyDetector
from ..privacy.errors import PrivacyAuthSecretInputError, PrivacyStorageError
from ..storage import postgres
from ..storage.activity import Activity
from ..storage.entitlements import ClaimedJobContext, Consultation, finalize_consultation
from .dialog_history import DialogHistoryStore

_INTERACTIVE_BURST = 8
_MAX_DISPATCH_RECONCILIATION_ATTEMPTS = 3


class DispatchReconciliationPending(Exception):
    """Сигнализирует, что делегированная операция требует повторной сверки статуса."""

    def __init__(self, *, requires_manual_review: bool = False) -> None:
        """Различает допустимую автоматическую сверку и обязательный ручной разбор."""
        super().__init__("dispatch_reconciliation_pending")
        self.requires_manual_review = requires_manual_review


def _is_advisory_delivery(job_status: str, payload: dict[str, Any] | None) -> bool:
    """Определяет, завершена ли задача выдачей консультации для списания резерва Free."""
    if job_status != "succeeded" or not isinstance(payload, dict):
        return False
    return payload.get("status") in ("answer", "rag_results")


class JobError(Exception):
    """Содержит безопасный для API код отказа и статус HTTP."""

    def __init__(self, status_code: int, code: str) -> None:
        """Сохраняет код без входных данных и внутреннего текста ошибки."""
        super().__init__(code)
        self.status_code = status_code
        self.code = code


def _load_key(path: Path, *, first_start: bool) -> bytes:
    """Создаёт ключ только при первом запуске, отклоняет подмену обычного файла ссылкой."""
    if first_start and not path.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(os.urandom(32))
            stream.flush()
            os.fsync(stream.fileno())
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Некорректный файл ключа очереди.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != 32:
            raise ValueError("Некорректный файл ключа очереди.")
        if os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.geteuid()):
            raise PermissionError("Ключ очереди должен быть доступен только владельцу процесса.")
        key = stream.read(33)
        if len(key) != 32:
            raise ValueError("Изменился размер ключа очереди.")
        return key


def _json(value: Any) -> bytes:
    """Кодирует входные параметры однозначно для сравнения повторов и шифрования."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False).encode()


@dataclass
class _Totals:
    """Накапливает число и длительность завершённых заданий текущего процесса."""

    processed: int = 0
    errors: int = 0
    seconds: float = 0

    def record(self, status: str, duration: float) -> None:
        """Учитывает результат после фиксации в очереди."""
        self.processed += 1
        self.errors += int(status != "succeeded")
        self.seconds += duration

    def snapshot(self) -> dict[str, int | float | None]:
        """Оставляет среднее время неизвестным до первого результата."""
        return dict(processed=self.processed, errors=self.errors,
                    average_ms=round(self.seconds * 1000 / self.processed, 2) if self.processed else None)


class Jobs:
    """Сериализует доступ к очереди, сохраняя параллелизм между диалогами."""

    def __init__(
        self,
        path: str,
        execute: worker.Execute,
        *,
        key_path: str | Path | None = None,
        workers: int = 2,
        capacity: int = 64,
        timeout: float = 300,
        enabled: bool = True,
        process: worker.GramineWorker | None = None,
        delegated_executor: Callable[[DelegatedDispatch], None] | None = None,
    ) -> None:
        """Задаёт базовый путь ключей, обработчик, лимиты активных задач и таймаут в секундах."""
        target = Path(path)
        if not path or path == ":memory:" or workers < 1 or capacity < 1 or not 0 < timeout < float("inf"):
            raise ValueError("Очередь требует идентификатор состояния и положительные лимиты.")
        self._path = target
        self._key_path = Path(key_path) if key_path is not None else Path(f"{target}.jobs.key")
        self._execute = execute
        self._delegated_executor = delegated_executor
        if process is not None and workers != 1:
            raise ValueError("Обработчик Gramine требует единственного владельца канала.")
        self._process = process
        self._timeout = timeout
        self._capacity = capacity
        self._condition = Condition()
        self._started_at = datetime.now(UTC).isoformat()
        self._total = _Totals()
        self._routes = {name: _Totals() for name in REPORT_SUBGRAPHS}
        self._stop = Event()
        self._failed = Event()
        self._threads = [Thread(target=self._worker, name=f"jobs-{i}") for i in range(workers)] if enabled else []
        self._interactive = 0
        self._listener: Thread | None = None
        self._started = False
        self._state_cipher: Any = None

    def start(self) -> None:
        """Захватывает блокировку экземпляра, восстанавливает очередь и запускает обработчики.

        Вызывает:
            postgres.PostgresError: Состояние недоступно или другой процесс уже обслуживает очередь.
            OSError, ValueError: Не удалось загрузить или проверить ключ.
        """
        with self._condition:
            if self._started or self._stop.is_set():
                raise RuntimeError("Экземпляр очереди допускает только один запуск.")
            self._db = postgres.open_postgres(self._path)
            try:
                lease = self._db.execute(
                    "SELECT pg_try_advisory_lock(hashtextextended(current_schema() || ':jobs', 0))"
                ).fetchone()
                if not lease[0]:
                    raise postgres.OperationalError("Очередь уже запущена.")
                if self._db.core_available:
                    self._state_cipher = postgres.resolve_state_cipher(self._path)
                with self._db:
                    self._setup()
                if self._threads and self._db.entitlements_available:
                    self._listener = Thread(target=self._listen, name="jobs-notifications")
                    self._listener.start()
                self._started = True
                for thread in self._threads:
                    thread.start()
            except BaseException:
                self._stop.set()
                self._started = False
                self._db.close()
                raise

    def _setup(self) -> None:
        """Восстанавливает только не начатые задачи, требуя сверки после обрыва в ходе исполнения."""
        saved = self._db.execute("SELECT verifier FROM job_keys WHERE id=1").fetchone()
        key = _load_key(self._key_path, first_start=saved is None)
        self._cipher = AESGCM(hmac.digest(key, b"jobs-encryption-v1", "sha256"))
        self._mac = hmac.digest(key, b"jobs-index-v1", "sha256")
        verifier = self._digest("verify")
        if saved is None:
            self._db.execute("INSERT INTO job_keys (id, verifier) VALUES (1, %s)", (verifier,))
        elif not hmac.compare_digest(verifier, saved[0]):
            raise ValueError("Ключ очереди не соответствует базе.")
        interrupted = self._db.execute(
            """UPDATE job_tasks
               SET status='interrupted', error='reconciliation_required'
               WHERE status='running'
               RETURNING task_id, encode(request_id, 'hex') AS dedup_key"""
        ).fetchall()
        if self._db.core_available and interrupted:
            self._fence_running_tasks([(row["task_id"], row["dedup_key"]) for row in interrupted])

    def _fence_running_tasks(self, interrupted: list[tuple[str, str]]) -> None:
        """Повышает поколение только задач очереди, прерванных этим стартом, и освобождает резервы."""
        if not interrupted:
            return
        fenced = []
        for task_id, dedup_key in interrupted:
            row = self._db.execute(
                """UPDATE scheduled_tasks
                   SET status='failed', lease_owner=NULL, lease_until=NULL, fence=fence + 1
                   WHERE task_id=%s
                     AND dedup_key=%s
                     AND status='running'
                   RETURNING client_id, task_id, fence""",
                (task_id, dedup_key),
            ).fetchone()
            if row is not None:
                if self._db.dialog_history_available:
                    DialogHistoryStore(self._db, self._state_cipher, row["client_id"]).reconcile(
                        self._digest("owner", row["client_id"]), task_id
                    )
                Activity(self._db, self._state_cipher, row["client_id"]).terminal(
                    task_id, "interrupted", "reconciliation_required"
                )
                fenced.append(row)
        if not self._db.entitlements_available:
            return
        for item in fenced:
            reservation = self._db.execute(
                """SELECT request_id, fingerprint FROM consultation_reservations
                   WHERE client_id=%s AND task_id=%s AND status='reserved'""",
                (item["client_id"], item["task_id"]),
            ).fetchone()
            if reservation is None:
                continue
            finalize_consultation(
                self._db,
                Consultation(
                    client_id=item["client_id"],
                    request_id=reservation["request_id"],
                    fingerprint=reservation["fingerprint"],
                    task_id=item["task_id"],
                    fence=int(item["fence"]),
                ),
                delivered=False,
            )

    def close(self) -> None:
        """Прекращает приём запросов, прерывает процессы и оставляет очередь до следующего старта."""
        with self._condition:
            self._stop.set()
            self._condition.notify_all()
        if self._listener is not None:
            self._listener.join()
        for thread in self._threads:
            if thread.ident is not None:
                thread.join()
        with self._condition:
            if self._started:
                self._started = False
                self._db.close()

    @property
    def failed(self) -> bool:
        """Сообщает серверу об аварийном завершении обработчика без блокировки HTTP-цикла."""
        return self._failed.is_set()

    def _fail(self) -> None:
        """Прерывает исполнение и будит ожидающие потоки после утраты сессии или сбоя записи."""
        with self._condition:
            self._failed.set()
            self._stop.set()
            self._condition.notify_all()

    def _process_ready(self) -> bool:
        """Переводит очередь в аварийный режим под блокировкой при потере дочернего PAL."""
        if self._process is not None and not self._process.alive():
            self._fail()
            return False
        return True

    def metrics(self) -> dict[str, Any]:
        """Считает активными диалоги с ожидающими или выполняемыми заданиями."""
        with self._condition:
            healthy = self.healthy()
            row = self._db.execute(
                """SELECT count(distinct thread_id), count(*) FILTER (WHERE status='running'),
                          count(*) FILTER (WHERE status='queued')
                   FROM job_tasks WHERE status IN ('queued', 'running')"""
            ).fetchone()
            return dict(
                started_at=self._started_at, healthy=healthy, authorized_api=bool(self._threads),
                active_dialogs=row[0], running=row[1], queued=row[2], **self._total.snapshot(),
                subgraphs=[dict(name=name, **counts.snapshot()) for name, counts in self._routes.items()],
            )

    def healthy(self) -> bool:
        """Проверяет обработчики и доступность таблиц сервиса."""
        with self._condition:
            if not self._started or self._stop.is_set():
                return False
            if not self._process_ready():
                return False
            if not all(t.is_alive() for t in self._threads):
                self._fail()
                return False
            try:
                self._db.execute("SELECT task_id FROM job_tasks LIMIT 1").fetchone()
                return True
            except postgres.PostgresError:
                self._fail()
                return False

    @contextmanager
    def _access(self) -> Iterator[postgres.Connection]:
        """Сериализует операции одного соединения и скрывает детали внутренних сбоев."""
        with self._condition:
            if not self._started or self._stop.is_set() or not self._threads or not self._process_ready():
                raise JobError(503, "unavailable")
            try:
                if self._db.in_transaction:
                    yield self._db
                else:
                    with self._db:
                        yield self._db
            except postgres.PostgresError as exc:
                self._fail()
                raise JobError(503, "unavailable") from exc
            except InvalidTag as exc:
                raise JobError(503, "unavailable") from exc

    def _digest(self, *values: Any) -> bytes:
        """Индексирует данные без сохранения идентификатора клиента или исходного сообщения."""
        return hmac.digest(self._mac, _json(values), "sha256")

    def _seal(self, data: bytes, aad: bytes) -> bytes:
        """Привязывает шифротекст к владельцу, диалогу, задаче и направлению обработки."""
        nonce = os.urandom(12)
        return nonce + self._cipher.encrypt(nonce, data, aad)

    def _open(self, row: postgres.Row, phase: bytes) -> bytes:
        """Отклоняет подмену или перемещение шифротекста между запросами и ответами."""
        encrypted = row["payload"]
        if not isinstance(encrypted, bytes) or len(encrypted) < 12 + 16:
            raise InvalidTag
        aad = phase + row["owner"] + row["request_id"] + _json([row["thread_id"], row["task_id"]])
        return self._cipher.decrypt(encrypted[:12], encrypted[12:], aad)

    def history_page(self, client_id: str, route: str, **params: Any) -> dict:
        """Читает страницу на отдельном соединении с единым срезом журнала."""
        if not self._threads:
            raise JobError(404, "disabled")
        owner = self._digest("owner", client_id)
        with closing(postgres.open_postgres(self._path, require_dialog_history=True)) as db:
            store = DialogHistoryStore(db, self._state_cipher, client_id)
            if route in ("unresolved", "history"):
                with db:
                    store.reconcile(owner)
            with db:
                db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                return store.page(route, owner, reconcile=False, **params)

    def create(self, client_id: str, request_id: str) -> dict[str, str]:
        """Создаёт диалог или возвращает существующий по ключу повтора клиента."""
        request = self._digest("request", client_id, request_id)
        with self._access() as db:
            if db.execute("SELECT 1 FROM job_tasks WHERE request_id=%s", (request,)).fetchone():
                raise JobError(409, "idempotency_conflict")
            row = db.execute("SELECT thread_id FROM job_threads WHERE request_id=%s", (request,)).fetchone()
            if row:
                return {"thread_id": row["thread_id"]}
            thread_id = str(uuid4())
            db.execute(
                "INSERT INTO job_threads (thread_id, owner, request_id) VALUES (%s, %s, %s)",
                (thread_id, self._digest("owner", client_id), request),
            )
            return {"thread_id": thread_id}

    def submit(
        self,
        client_id: str,
        request_id: str,
        thread_id: str,
        *,
        message: str | None = None,
        approved: bool | None = None,
        operation_id: str | None = None,
        draft_hash: str | None = None,
    ) -> dict[str, Any]:
        """Ставит сообщение или решение в очередь после проверки владельца и ключа повтора.

        Возвращает:
            Идентификаторы и статус новой или ранее принятой задачи.

        Вызывает:
            JobError: Запрос конфликтует с повтором или активной задачей, диалог не принадлежит
                клиенту, очередь переполнена либо недоступна.
        """
        if approved is None:
            if not message or not message.strip() or operation_id is not None or draft_hash is not None:
                raise JobError(422, "invalid_request")
            if PrivacyDetector().detect_auth_secrets(message):
                raise PrivacyAuthSecretInputError()
        elif not isinstance(approved, bool) or message is not None or not (operation_id or draft_hash):
            raise JobError(422, "invalid_request")
        owner = self._digest("owner", client_id)
        request = self._digest("request", client_id, request_id)
        params = dict(
            client_id=client_id,
            thread_id=thread_id,
            message=message,
            approved=approved,
            operation_id=operation_id,
            draft_hash=draft_hash,
        )
        fingerprint = self._digest("params", params)
        with self._access() as db:
            if not db.execute(
                "SELECT 1 FROM job_threads WHERE thread_id=%s AND owner=%s", (thread_id, owner)
            ).fetchone():
                raise JobError(404, "not_found")
            if db.execute("SELECT 1 FROM job_threads WHERE request_id=%s", (request,)).fetchone():
                raise JobError(409, "idempotency_conflict")
            existing = db.execute("SELECT * FROM job_tasks WHERE request_id=%s", (request,)).fetchone()
            if existing:
                if not hmac.compare_digest(fingerprint, existing["fingerprint"]):
                    raise JobError(409, "idempotency_conflict")
                return self._view(existing)
            active = "FROM job_tasks WHERE status IN ('queued','running')"
            if db.execute(f"SELECT 1 {active} AND thread_id=%s", (thread_id,)).fetchone():
                raise JobError(409, "thread_busy")
            if db.execute(f"SELECT count(*) {active}").fetchone()[0] >= self._capacity:
                raise JobError(429, "queue_full")
            task_id = str(uuid4())
            payload = self._seal(_json(params), b"in" + owner + request + _json([thread_id, task_id]))
            db.execute(
                """INSERT INTO job_tasks (task_id, thread_id, owner, request_id, fingerprint, status, payload)
                   VALUES (%s, %s, %s, %s, %s, 'queued', %s)""",
                (task_id, thread_id, owner, request, fingerprint, payload),
            )
            if db.dialog_history_available:
                history = DialogHistoryStore(db, self._state_cipher, client_id)
                if approved is not None:
                    history.submit_decision(thread_id, params, request_id, task_id)
                history.append(thread_id, task_id, request, "submission", params)
            if db.core_available:
                sched_payload = self._state_cipher.encrypt_bytes(
                    _json({"thread_id": thread_id, "task_id": task_id, "request_digest": request.hex()}),
                    table="scheduled_tasks",
                    row_key=task_id,
                    client_id=client_id,
                )
                db.execute(
                    """INSERT INTO scheduled_tasks
                       (client_id, task_id, dedup_key, due_at, status, fence, payload)
                       VALUES (%s, %s, %s, clock_timestamp(), 'queued', 0, %s)""",
                    (client_id, task_id, request.hex(), sched_payload),
                )
            self._condition.notify()
            return self.get(client_id, task_id)

    def _view(self, row: postgres.Row) -> dict[str, Any]:
        """Возвращает статус и безопасные выходные данные задачи без ПДн и секретов в ошибке."""
        result = None
        if row["status"] in ("succeeded", "failed") and row["payload"] is not None:
            result = json.loads(self._open(row, b"out"))
        raw_error = row["error"]
        safe_error = sanitize_log_text(raw_error) if isinstance(raw_error, str) else raw_error
        return dict(
            task_id=row["task_id"],
            thread_id=row["thread_id"],
            status=row["status"],
            error=safe_error,
            result=result,
        )

    def get(self, client_id: str, task_id: str) -> dict[str, Any]:
        """Ограничивает чтение задачи её владельцем, не раскрывая наличие чужих записей."""
        with self._access() as db:
            row = db.execute(
                "SELECT * FROM job_tasks WHERE task_id=%s AND owner=%s", (task_id, self._digest("owner", client_id))
            ).fetchone()
            if not row:
                raise JobError(404, "not_found")
            return self._view(row)

    def cancel(self, client_id: str, task_id: str) -> dict[str, Any]:
        """Идемпотентно отменяет только задачу владельца, ещё не взятую в работу."""
        with self._access() as db:
            current = self.get(client_id, task_id)
            if current["status"] == "cancelled":
                return current
            if current["status"] != "queued":
                raise JobError(409, "not_cancellable")
            db.execute("UPDATE job_tasks SET status='cancelled', payload=NULL WHERE task_id=%s", (task_id,))
            if db.core_available:
                updated = db.execute(
                    """UPDATE scheduled_tasks
                       SET status='cancelled', lease_owner=NULL, lease_until=NULL
                       WHERE client_id=%s AND task_id=%s AND status='queued'""",
                    (client_id, task_id),
                )
                if updated.rowcount == 1:
                    if db.dialog_history_available:
                        history = DialogHistoryStore(db, self._state_cipher, client_id)
                        history.reconcile(self._digest("owner", client_id), task_id)
                    Activity(db, self._state_cipher, client_id).terminal(task_id, "cancelled", None)
            return self.get(client_id, task_id)

    def _claim_scheduled_task(self, row: postgres.Row, client_id: str) -> ClaimedJobContext:
        """Захватывает аренду и новое поколение задачи в ``scheduled_tasks`` внутри транзакции."""
        lease_seconds = max(self._timeout + 60.0, 120.0)
        lease_owner = f"jobs:{os.getpid()}:{threading.get_ident()}"
        request_digest = row["request_id"].hex()
        sched = self._db.execute(
            """UPDATE scheduled_tasks
               SET status='running',
                   lease_owner=%s,
                   lease_until=clock_timestamp() + make_interval(secs => %s),
                   fence=fence + 1
               WHERE client_id=%s AND task_id=%s AND status='queued'
               RETURNING fence""",
            (lease_owner, lease_seconds, client_id, row["task_id"]),
        ).fetchone()
        if sched is None:
            sched_payload = self._state_cipher.encrypt_bytes(
                _json({"thread_id": row["thread_id"], "task_id": row["task_id"], "request_digest": request_digest}),
                table="scheduled_tasks",
                row_key=row["task_id"],
                client_id=client_id,
            )
            sched = self._db.execute(
                """INSERT INTO scheduled_tasks
                   (client_id, task_id, dedup_key, due_at, status, lease_owner, lease_until, fence, payload)
                   VALUES (%s, %s, %s, clock_timestamp(), 'running', %s,
                           clock_timestamp() + make_interval(secs => %s), 1, %s)
                   RETURNING fence""",
                (client_id, row["task_id"], request_digest, lease_owner, lease_seconds, sched_payload),
            ).fetchone()
        return ClaimedJobContext(
            owner=client_id,
            task_id=row["task_id"],
            request_digest=request_digest,
            fingerprint=row["fingerprint"].hex(),
            fencing_generation=int(sched["fence"]),
        )

    def _commit_outcome(
        self,
        row: postgres.Row,
        job_context: ClaimedJobContext | None,
        status: str,
        safe_error: str | None,
        result: bytes | None,
        parsed_payload: dict[str, Any] | None,
        duration: float,
        route: str | None,
    ) -> bool:
        """Атомарно фиксирует результат задачи и списание или освобождение квоты с проверкой поколения."""
        with self._db:
            if self._db.core_available and job_context is not None:
                task_row = self._db.execute(
                    """SELECT status, fence, lease_until FROM scheduled_tasks
                       WHERE client_id=%s AND task_id=%s FOR UPDATE""",
                    (job_context.owner, job_context.task_id),
                ).fetchone()
                if (
                    task_row is None
                    or task_row["status"] != "running"
                    or int(task_row["fence"]) != job_context.fencing_generation
                ):
                    return False
                if (
                    status != "interrupted"
                    and task_row["lease_until"] <= self._db.execute("SELECT clock_timestamp()").fetchone()[0]
                ):
                    updated = self._db.execute(
                        """UPDATE job_tasks SET status='interrupted', error='lease_expired', payload=NULL
                           WHERE task_id=%s AND owner=%s AND status='running'""",
                        (row["task_id"], row["owner"]),
                    )
                    if updated.rowcount != 1:
                        return False
                    has_reservation = (
                        self._db.entitlements_available
                        and self._db.execute(
                            """SELECT 1 FROM consultation_reservations
                               WHERE client_id=%s AND request_id=%s AND status='reserved'""",
                            (job_context.owner, job_context.request_digest),
                        ).fetchone()
                        is not None
                    )
                    fenced = self._db.execute(
                        """UPDATE scheduled_tasks
                           SET status='failed', lease_owner=NULL, lease_until=NULL, fence=fence + 1
                           WHERE client_id=%s AND task_id=%s AND status='running' AND fence=%s
                           RETURNING fence""",
                        (job_context.owner, job_context.task_id, job_context.fencing_generation),
                    ).fetchone()
                    if has_reservation and fenced is not None:
                        finalize_consultation(
                            self._db,
                            replace(job_context.to_consultation(), fence=int(fenced["fence"])),
                            delivered=False,
                        )
                    Activity(self._db, self._state_cipher, job_context.owner).terminal(
                        job_context.task_id, "interrupted", "lease_expired"
                    )
                    if self._db.dialog_history_available:
                        history = DialogHistoryStore(self._db, self._state_cipher, job_context.owner)
                        history.reconcile(row["owner"], row["task_id"])
                    self._total.record("interrupted", duration)
                    return False
                updated = self._db.execute(
                    """UPDATE job_tasks SET status=%s, error=%s, payload=%s
                       WHERE task_id=%s AND owner=%s AND status='running'""",
                    (status, safe_error, result, row["task_id"], row["owner"]),
                )
                if updated.rowcount != 1:
                    return False
                if self._db.dialog_history_available:
                    history = DialogHistoryStore(self._db, self._state_cipher, job_context.owner)
                    history.reconcile(row["owner"], row["task_id"])
                    if isinstance(parsed_payload, dict) and any(
                        parsed_payload.get(key)
                        for key in ("message", "model_text", "analytics_data", "requires_confirmation")
                    ):
                        history.append(row["thread_id"], row["task_id"], row["request_id"], "result", parsed_payload)
                has_reservation = (
                    self._db.entitlements_available
                    and self._db.execute(
                        """SELECT 1 FROM consultation_reservations
                           WHERE client_id=%s AND request_id=%s AND status='reserved'""",
                        (job_context.owner, job_context.request_digest),
                    ).fetchone()
                    is not None
                )
                if status == "interrupted":
                    fenced = self._db.execute(
                        """UPDATE scheduled_tasks
                           SET status='failed', lease_owner=NULL, lease_until=NULL, fence=fence + 1
                           WHERE client_id=%s AND task_id=%s AND status='running' AND fence=%s
                           RETURNING fence""",
                        (job_context.owner, job_context.task_id, job_context.fencing_generation),
                    ).fetchone()
                    if has_reservation and fenced is not None:
                        finalize_consultation(
                            self._db,
                            replace(job_context.to_consultation(), fence=int(fenced["fence"])),
                            delivered=False,
                        )
                else:
                    if has_reservation:
                        finalize_consultation(
                            self._db,
                            job_context.to_consultation(),
                            delivered=_is_advisory_delivery(status, parsed_payload),
                        )
                    sched_status = "done" if status == "succeeded" else "failed"
                    self._db.execute(
                        """UPDATE scheduled_tasks
                           SET status=%s, lease_owner=NULL, lease_until=NULL
                           WHERE client_id=%s AND task_id=%s AND status='running' AND fence=%s""",
                        (sched_status, job_context.owner, job_context.task_id, job_context.fencing_generation),
                    )
                reason = parsed_payload.get("status") if isinstance(parsed_payload, dict) else safe_error
                Activity(self._db, self._state_cipher, job_context.owner).terminal(
                    job_context.task_id, status, reason, route
                )
            else:
                updated = self._db.execute(
                    """UPDATE job_tasks SET status=%s, error=%s, payload=%s
                       WHERE task_id=%s AND owner=%s AND status='running'""",
                    (status, safe_error, result, row["task_id"], row["owner"]),
                )
                if updated.rowcount != 1:
                    return False
        self._total.record(status, duration)
        if isinstance(route, str) and route in self._routes:
            self._routes[route].record(status, duration)
        return True

    def _listen(self) -> None:
        """Будит очередь по уведомлению, оставляя опрос при обрыве подписки."""
        try:
            with closing(postgres.open_postgres(self._path, require_entitlements=True)) as listener:
                listener.execute("LISTEN runtime_jobs")
                raw = listener._raw
                while not self._stop.is_set():
                    if select.select([raw], [], [], 0.2)[0]:
                        raw.poll()
                        raw.notifies.clear()
                        with self._condition:
                            self._condition.notify()
        except (OSError, postgres.PostgresError):
            return

    @dataclass(frozen=True)
    class _DispatchClaim:
        """Отделяет неизменное поручение от поколения аренды текущего исполнителя."""

        dispatch: DelegatedDispatch
        fence: int
        lease_owner: str

    def _background(self) -> bool | _DispatchClaim:
        """Возвращает поручение для исполнения после фиксации либо признак обработки наблюдения."""
        if not self._db.entitlements_available:
            return False
        self._db.execute("SAVEPOINT background")
        try:
            self._db.execute("SET LOCAL lock_timeout='100ms'")
            self._db.execute("SET LOCAL statement_timeout='250ms'")
            completed = self._background_step()
        except (TimeoutError, postgres.OperationalError) as error:
            if not proactive.is_timeout(error):
                raise
            completed = False
        if not completed:
            # Восстанавливает обычные тайм-ауты перед чтением интерактивной очереди.
            self._db.execute("ROLLBACK TO SAVEPOINT background")
        self._db.execute("RELEASE SAVEPOINT background")
        return completed

    def _background_step(self) -> bool | _DispatchClaim:
        """Отделяет сбой одной записи от потери соединения и остановки очереди."""
        store = Scheduler(self._db, self._state_cipher)
        row = self._db.execute(
            """WITH due AS (
                   SELECT client_id,task_id FROM scheduled_tasks
                   WHERE (starts_with(dedup_key,'bg:') OR (%s AND starts_with(dedup_key,'dispatch:')))
                   AND ((status='queued' AND due_at<=now()) OR (status='running' AND lease_until<=now()))
                   ORDER BY priority DESC,due_at,client_id,task_id LIMIT 1 FOR UPDATE SKIP LOCKED
               )
               UPDATE scheduled_tasks t SET status='running',fence=fence+1,lease_owner=%s,
                      lease_until=now() + CASE WHEN starts_with(t.dedup_key,'dispatch:')
                                               THEN interval '30 seconds' ELSE interval '5 seconds' END
               FROM due WHERE (t.client_id,t.task_id)=(due.client_id,due.task_id) RETURNING t.*""",
            (self._delegated_executor is not None, str(uuid4())),
        ).fetchone()
        if not row:
            return False
        self._db.execute("SAVEPOINT background_step")
        claim = None
        try:
            if row["dedup_key"].startswith("dispatch:"):
                owner, task = row["client_id"], row["task_id"]
                dispatch = DelegatedDispatch.model_validate(store.read(owner, "scheduled_tasks", task, row["payload"]))
                if (
                    dispatch.client_id != owner or dispatch.operation_id != task
                    or row["dedup_key"] != f"dispatch:{dispatch.source_task}:{dispatch.source_fence}"
                ):
                    raise ValueError
                claim = self._DispatchClaim(dispatch, row["fence"], row["lease_owner"])
            else:
                proactive.checkpoint(store, row)
        except (TimeoutError, postgres.OperationalError) as error:
            if not proactive.is_timeout(error):
                raise
            self._db.execute("ROLLBACK TO SAVEPOINT background_step")
            proactive.reschedule(store, row, store.now() + timedelta(seconds=1))
        except (InvalidTag, PrivacyStorageError, ValueError):
            self._db.execute("ROLLBACK TO SAVEPOINT background_step")
            proactive.reschedule(store, row, None)
        self._db.execute("RELEASE SAVEPOINT background_step")
        self._interactive = 0
        return claim or True

    def _deliver(self, claim: _DispatchClaim) -> None:
        """Вызывает доверенный обработчик вне транзакции и фиксирует только исход доставки.

        После обрыва аренду получает другой обработчик с тем же ключом операции.
        Исполнитель обязан заново проверить полномочия и сверить начатую операцию.
        """
        if self._delegated_executor is None:
            return
        dispatch = claim.dispatch
        reconciliation: DispatchReconciliationPending | None = None
        try:
            self._delegated_executor(dispatch)
            status = "done"
        except DispatchReconciliationPending as error:
            reconciliation = error
            status = "failed"
        except Exception:
            # Не повторяет неоднозначную отправку по исключению обработчика.
            status = "failed"
        owner, task = dispatch.client_id, dispatch.operation_id
        with self._condition, self._db:
            store = Scheduler(self._db, self._state_cipher)
            if reconciliation is not None:
                prior_attempts = self._db.execute(
                    """SELECT count(*) FROM task_events
                       WHERE client_id=%s AND task_id=%s AND starts_with(event_id,'dispatch:')""",
                    (owner, task),
                ).fetchone()[0]
                if (
                    not reconciliation.requires_manual_review
                    and prior_attempts < _MAX_DISPATCH_RECONCILIATION_ATTEMPTS
                ):
                    attempt = prior_attempts + 1
                    due = store.now() + timedelta(seconds=2**prior_attempts)
                    changed = self._db.execute(
                        """UPDATE scheduled_tasks
                           SET status='queued', due_at=%s, lease_owner=NULL, lease_until=NULL
                           WHERE client_id=%s AND task_id=%s AND fence=%s AND lease_owner=%s
                           AND status='running' AND lease_until>clock_timestamp()""",
                        (due, owner, task, claim.fence, claim.lease_owner),
                    ).rowcount
                    if changed != 1:
                        return
                    key = f"dispatch:{task}:{claim.fence}"
                    payload = store.seal(
                        owner, "task_events", key, {"status": "reconciliation_required", "attempt": attempt}
                    )
                    self._db.execute(
                        "INSERT INTO task_events (client_id,event_id,task_id,fence,payload) VALUES (%s,%s,%s,%s,%s)",
                        (owner, key, task, claim.fence, payload),
                    )
                    return
                event_payload: dict[str, Any] = {"status": "failed", "requires_manual_review": True}
            else:
                event_payload = {"status": status}
            changed = self._db.execute(
                """UPDATE scheduled_tasks SET status=%s, lease_owner=NULL, lease_until=NULL
                   WHERE client_id=%s AND task_id=%s AND fence=%s AND lease_owner=%s
                   AND status='running' AND lease_until>clock_timestamp()""",
                (status, owner, task, claim.fence, claim.lease_owner),
            ).rowcount
            if changed != 1:
                return
            key = f"dispatch:{task}:{claim.fence}"
            payload = store.seal(owner, "task_events", key, event_payload)
            self._db.execute(
                "INSERT INTO task_events (client_id,event_id,task_id,fence,payload) VALUES (%s,%s,%s,%s,%s)",
                (owner, key, task, claim.fence, payload),
            )

    def _worker(self) -> None:
        """Отделяет захват задания от выполнения, не удерживая БД при ожидании модели."""
        try:
            while not self._stop.is_set():
                job_context: ClaimedJobContext | None = None
                params: dict[str, Any] | None = None
                with self._condition:
                    if self._stop.is_set() or not self._process_ready():
                        return
                    with self._db:
                        burst = self._interactive >= _INTERACTIVE_BURST
                        background = burst and self._background()
                        row = None if background else self._db.execute(
                            """WITH queued AS (
                                   SELECT * FROM job_tasks WHERE status='queued'
                                   ORDER BY queue_seq LIMIT 1 FOR UPDATE
                               )
                               UPDATE job_tasks AS tasks SET status='running', payload=NULL
                               FROM queued WHERE queued.task_id=tasks.task_id RETURNING queued.*"""
                        ).fetchone()
                        if row:
                            try:
                                params = json.loads(self._open(row, b"in"))
                            except InvalidTag:
                                self._db.execute(
                                    """UPDATE job_tasks SET status='failed', error='invalid_payload', payload=NULL
                                       WHERE task_id=%s""",
                                    (row["task_id"],),
                                )
                                if self._db.core_available:
                                    self._db.execute(
                                        """UPDATE scheduled_tasks
                                           SET status='failed', lease_owner=NULL, lease_until=NULL
                                           WHERE task_id=%s AND status IN ('queued', 'running')""",
                                        (row["task_id"],),
                                    )
                                params = None
                            else:
                                if self._db.core_available:
                                    job_context = self._claim_scheduled_task(row, params["client_id"])
                        elif not burst:
                            background = self._background()
                    if background is True:
                        continue
                    if not row and not background:
                        self._condition.wait(timeout=0.25)
                        continue
                    if row and params is None:
                        self._interactive += 1
                        self._total.record("failed", 0.0)
                        continue
                if isinstance(background, self._DispatchClaim):
                    self._deliver(background)
                    continue
                start = time.monotonic()
                wire_context = job_context.to_wire() if job_context is not None else None
                if self._process is None:
                    status, error, raw = worker.run(
                        self._execute, params, self._timeout, self._stop, job_context=wire_context
                    )
                else:
                    status, error, raw = self._process.run(
                        params, self._timeout, self._stop, job_context=wire_context
                    )
                duration = time.monotonic() - start
                parsed_payload = json.loads(raw) if raw is not None else None
                route = parsed_payload.get("route") if isinstance(parsed_payload, dict) else None
                safe_error = sanitize_log_text(error) if isinstance(error, str) else error
                aad = b"out" + row["owner"] + row["request_id"] + _json([row["thread_id"], row["task_id"]])
                result = self._seal(raw, aad) if raw is not None else None
                with self._condition:
                    self._interactive += 1
                    self._commit_outcome(row, job_context, status, safe_error, result, parsed_payload, duration, route)
                    if self._stop.is_set() or not self._process_ready():
                        return
        except Exception:
            # Без записи окончательного статуса дальнейшее исполнение небезопасно.
            self._fail()
