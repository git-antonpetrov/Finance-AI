"""Клиент доставки и безопасный relay зашифрованного outbox."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import json
from uuid import uuid4

import httpx

from .factors import format_rfc3339
from .storage import IdentityTransaction


class DeliveryClient:
    """Передаёт одну запись доставки по Unix-сокету с идемпотентным ID."""

    def __init__(self, socket_path: str, secret: str, timeout: float = 10.0) -> None:
        """Сохраняет параметры закрытого канала."""
        self.socket_path = socket_path
        self.secret = secret
        self.timeout = timeout

    async def send(self, payload: dict, request_id: str | None = None) -> dict:
        """Отправляет запись и возвращает только состояние доставки."""
        return await self._post("/v1/send", payload, request_id)

    async def status(self, delivery_id: str, request_id: str | None = None) -> dict:
        """Сверяет ранее начатую доставку без повторной отправки."""
        return await self._post("/v1/status", {"delivery_id": delivery_id}, request_id)

    async def _post(self, path: str, payload: dict, request_id: str | None) -> dict:
        """Выполняет один запрос и возвращает идентификатор с состоянием канала."""
        rid = request_id or str(uuid4())
        headers = {"Authorization": "Bearer " + self.secret, "X-Request-ID": rid, "Content-Type": "application/json"}
        transport = httpx.AsyncHTTPTransport(uds=self.socket_path, trust_env=False)
        async with asyncio.timeout(self.timeout), httpx.AsyncClient(transport=transport, trust_env=False) as client:
            response = await client.post(
                "http://user-delivery" + path, headers=headers, content=json.dumps(payload).encode(),
            )
        if response.status_code == 404:
            return {"delivery_id": payload.get("delivery_id"), "state": "unknown", "missing": True}
        if response.status_code not in (200, 202):
            raise httpx.HTTPStatusError("delivery rejected", request=response.request, response=response)
        data = response.json()
        state = data.get("state") if isinstance(data, dict) else None
        if state not in {"accepted", "rejected", "unknown", "pending"}:
            state = "unknown"
        return {"delivery_id": data.get("delivery_id") if isinstance(data, dict) else None, "state": state}


def _configured(settings: object) -> tuple[str, str] | None:
    """Возвращает путь и секрет доставки либо None, если канал не настроен."""
    socket_path = getattr(settings, "delivery_socket", None)
    secret = getattr(settings, "delivery_secret", None)
    if not socket_path or not secret:
        return None
    return str(socket_path), str(secret)


def _send_payload(delivery: dict) -> dict:
    """Собирает тело /v1/send без внутренних полей хранилища."""
    expires = delivery["expires_at"]
    return {
        "delivery_id": str(delivery["delivery_id"]),
        "channel": delivery["channel"],
        "value": delivery["value"],
        "code": delivery["code"],
        "purpose": delivery["purpose"],
        "expires_at": format_rfc3339(expires) if hasattr(expires, "isoformat") else str(expires),
    }


async def reconcile_open(store: object, settings: object) -> bool:
    """Сверяет pending и unknown по квитанции и никогда не ставит повторную отправку."""
    configured = _configured(settings)
    if configured is None:
        return False
    socket_path, secret = configured
    rows = await store.pool.fetch(
        """SELECT delivery_id FROM delivery_outbox
           WHERE state IN ('pending', 'unknown') AND expires_at>clock_timestamp()
           ORDER BY attempted_at NULLS FIRST, created_at LIMIT 8"""
    )
    if not rows:
        return False
    client = DeliveryClient(socket_path, secret)
    handled = False
    for row in rows:
        delivery_id = row["delivery_id"]
        current = await store.pool.fetchval("SELECT state FROM delivery_outbox WHERE delivery_id=$1", delivery_id)
        try:
            result = await client.status(str(delivery_id))
            state = result["state"]
            if result.get("missing"):
                state = "unknown"
        except (OSError, httpx.HTTPError, TimeoutError):
            state = "unknown"
        if state == "pending" or state == current:
            continue
        async with store.pool.acquire() as db, db.transaction():
            await IdentityTransaction(store, db).delivery_result(delivery_id, state)
        handled = True
    return handled


async def relay_once(store: object, settings: object) -> bool:
    """Забирает и фиксирует одну queued-запись, не повторяя unknown."""
    configured = _configured(settings)
    if configured is None:
        return False
    socket_path, secret = configured
    async with store.pool.acquire() as db, db.transaction():
        delivery = await IdentityTransaction(store, db).take_delivery()
    if delivery is None:
        return False
    client = DeliveryClient(socket_path, secret)
    delivery_id = delivery["delivery_id"]
    try:
        result = await client.send(_send_payload(delivery), request_id=str(delivery_id))
        state = result["state"] if result["state"] in {"accepted", "rejected", "unknown", "pending"} else "unknown"
    except (OSError, httpx.HTTPError, TimeoutError):
        try:
            result = await client.status(str(delivery_id))
            state = "unknown" if result.get("missing") else result["state"]
        except (OSError, httpx.HTTPError, TimeoutError):
            state = "unknown"
    if state == "pending":
        state = "unknown"
    async with store.pool.acquire() as db, db.transaction():
        await IdentityTransaction(store, db).delivery_result(delivery_id, state)
    return True


async def worker(store: object, settings: object, stop: asyncio.Event) -> None:
    """Работает в фоне и простаивает без настроенного delivery UDS."""
    while not stop.is_set():
        try:
            reconciled = await reconcile_open(store, settings)
            relayed = await relay_once(store, settings)
            handled = reconciled or relayed
        except Exception:
            handled = False
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.1 if handled else 1.0)
        except TimeoutError:
            continue


@asynccontextmanager
async def lifespan_worker(store: object, settings: object) -> AsyncIterator[None]:
    """Запускает relay на время жизни приложения."""
    stop = asyncio.Event()
    task = asyncio.create_task(worker(store, settings, stop))
    try:
        yield
    finally:
        stop.set()
        await task
