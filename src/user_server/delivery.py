"""Клиент доставки и безопасный relay зашифрованного outbox."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import json
from uuid import uuid4

import httpx


class DeliveryClient:
    """Передаёт одну запись доставки по Unix-сокету с идемпотентным ID."""

    def __init__(self, socket_path: str, secret: str, timeout: float = 10.0) -> None:
        """Сохраняет параметры закрытого канала."""
        self.socket_path = socket_path
        self.secret = secret
        self.timeout = timeout

    async def send(self, payload: dict, request_id: str | None = None) -> dict:
        """Отправляет запись и возвращает только состояние доставки."""
        rid = request_id or str(uuid4())
        headers = {"Authorization": "Bearer " + self.secret, "X-Request-ID": rid, "Content-Type": "application/json"}
        transport = httpx.AsyncHTTPTransport(uds=self.socket_path, trust_env=False)
        async with asyncio.timeout(self.timeout), httpx.AsyncClient(transport=transport, trust_env=False) as client:
            response = await client.post(
                "http://user-delivery/v1/send", headers=headers, content=json.dumps(payload).encode(),
            )
        if response.status_code not in (200, 202):
            raise httpx.HTTPStatusError("delivery rejected", request=response.request, response=response)
        data = response.json()
        return {"delivery_id": data.get("delivery_id"), "state": data.get("state", "unknown")}


async def relay_once(store: object, settings: object) -> bool:
    """Забирает и фиксирует одну queued-запись, не повторяя unknown."""
    socket_path = getattr(settings, "delivery_socket", None)
    secret = getattr(settings, "delivery_secret", None)
    if not socket_path or not secret:
        return False
    async with store.pool.acquire() as db, db.transaction():
        from .storage import IdentityTransaction

        delivery = await IdentityTransaction(store, db).take_delivery()
    if delivery is None:
        return False
    client = DeliveryClient(socket_path, secret)
    try:
        result = await client.send({key: value for key, value in delivery.items() if key != "expires_at"})
        state = result["state"] if result["state"] in {"accepted", "rejected", "unknown"} else "unknown"
    except (OSError, httpx.HTTPError, TimeoutError):
        state = "unknown"
    async with store.pool.acquire() as db, db.transaction():
        await IdentityTransaction(store, db).delivery_result(delivery["delivery_id"], state)
    return True


async def worker(store: object, settings: object, stop: asyncio.Event) -> None:
    """Работает в фоне и простаивает без настроенного delivery UDS."""
    while not stop.is_set():
        try:
            handled = await relay_once(store, settings)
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
