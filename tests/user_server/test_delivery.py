"""Проверяет relay зашифрованного outbox и запрет автоматического повтора unknown."""

from uuid import uuid4

import pytest

from src.user_server.delivery import DeliveryClient, reconcile_open, relay_once
from src.user_server.storage import IdentityTransaction, ProofScope
from tests.user_server.test_postgres import database, service

__all__ = ["database", "service"]


def test_relay_idles_without_delivery_socket(service: tuple) -> None:
    """Без секрета доставки worker не забирает очередь изолированного теста."""
    client, store, _devices = service
    assert client.portal.call(relay_once, store, store.settings) is False


def test_unknown_is_persisted_and_not_retried(service: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    """Неопределённый исход сохраняется как unknown и не вызывает повторный /v1/send."""
    client, store, _devices = service
    sends = {"count": 0}

    async def fake_send(self, payload, request_id=None):
        """Имитирует обрыв после возможной передачи."""
        sends["count"] += 1
        raise TimeoutError

    async def fake_status(self, delivery_id, request_id=None):
        """Квитанция отсутствует, поэтому исход остаётся unknown."""
        return {"delivery_id": delivery_id, "state": "unknown", "missing": True}

    monkeypatch.setattr(DeliveryClient, "send", fake_send)
    monkeypatch.setattr(DeliveryClient, "status", fake_status)
    settings = store.settings
    object.__setattr__(settings, "delivery_socket", "/tmp/delivery.sock")
    object.__setattr__(settings, "delivery_secret", "d" * 32)

    async def seed() -> None:
        """Создаёт register-попытку и одну queued-запись доставки."""
        attempt = uuid4()
        csr = b"c" * 32
        async with store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(store, db)
            contact = store.digest("contact:email", b"relay@example.org")
            await tx.start(
                attempt, "register", b"l" * 32, csr, b"k" * 32, {"login": "relay"},
                contact_hash=contact,
            )
            scope = ProofScope("register", None, None, attempt, csr, contact_hash=contact)
            await tx.challenge(
                scope, {}, code="123456", delivery={"channel": "email", "value": "relay@example.org"},
            )

    client.portal.call(seed)
    assert client.portal.call(relay_once, store, settings) is True
    state = client.portal.call(store.pool.fetchval, "SELECT state FROM delivery_outbox")
    assert state == "unknown"
    assert client.portal.call(relay_once, store, settings) is False
    assert sends["count"] == 1
    object.__setattr__(settings, "delivery_socket", "/app/user-delivery/delivery.sock")
    object.__setattr__(settings, "delivery_secret", None)


def test_accepted_delivery_clears_payload(service: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    """Подтверждённый accepted фиксируется и уничтожает зашифрованную нагрузку."""
    client, store, _devices = service

    async def fake_send(self, payload, request_id=None):
        """Возвращает accepted без обращения к внешнему провайдеру."""
        assert "code" in payload and payload["purpose"] == "register"
        return {"delivery_id": payload["delivery_id"], "state": "accepted"}

    monkeypatch.setattr(DeliveryClient, "send", fake_send)
    settings = store.settings
    object.__setattr__(settings, "delivery_socket", "/tmp/delivery.sock")
    object.__setattr__(settings, "delivery_secret", "d" * 32)

    async def seed() -> None:
        """Создаёт queued-запись для проверки accepted."""
        attempt = uuid4()
        csr = b"d" * 32
        async with store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(store, db)
            contact = store.digest("contact:email", b"ok@example.org")
            await tx.start(attempt, "register", b"m" * 32, csr, b"n" * 32, {}, contact_hash=contact)
            scope = ProofScope("register", None, None, attempt, csr, contact_hash=contact)
            await tx.challenge(scope, {}, code="654321", delivery={"channel": "email", "value": "ok@example.org"})

    client.portal.call(seed)
    assert client.portal.call(relay_once, store, settings) is True
    row = client.portal.call(store.pool.fetchrow, "SELECT state, payload_ciphertext FROM delivery_outbox")
    assert row["state"] == "accepted" and row["payload_ciphertext"] is None
    object.__setattr__(settings, "delivery_socket", "/app/user-delivery/delivery.sock")
    object.__setattr__(settings, "delivery_secret", None)


def test_unknown_row_does_not_starve_queued(service: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    """Застрявший unknown не мешает worker отправить следующую queued-запись."""
    client, store, _devices = service
    sends: list[str] = []

    async def fake_send(self, payload, request_id=None):
        """Принимает только новую queued-запись."""
        sends.append(payload["delivery_id"])
        return {"delivery_id": payload["delivery_id"], "state": "accepted"}

    async def fake_status(self, delivery_id, request_id=None):
        """Оставляет ранее зависшую запись в unknown."""
        return {"delivery_id": delivery_id, "state": "unknown"}

    monkeypatch.setattr(DeliveryClient, "send", fake_send)
    monkeypatch.setattr(DeliveryClient, "status", fake_status)
    settings = store.settings
    object.__setattr__(settings, "delivery_socket", "/tmp/delivery.sock")
    object.__setattr__(settings, "delivery_secret", "d" * 32)

    async def seed() -> None:
        """Создаёт unknown и queued записи разных попыток."""
        for index, state in enumerate(("unknown", "queued")):
            attempt = uuid4()
            csr = bytes([index + 1]) * 32
            async with store.pool.acquire() as db, db.transaction():
                tx = IdentityTransaction(store, db)
                contact = store.digest("contact:email", f"n{index}@example.org".encode())
                await tx.start(
                    attempt, "register", bytes([index + 3]) * 32, csr, bytes([index + 5]) * 32, {},
                    contact_hash=contact,
                )
                scope = ProofScope("register", None, None, attempt, csr, contact_hash=contact)
                await tx.challenge(
                    scope, {}, code="123456", delivery={"channel": "email", "value": f"n{index}@example.org"},
                )
            if state == "unknown":
                await store.pool.execute(
                    """UPDATE delivery_outbox SET state='unknown', payload_ciphertext=NULL
                       WHERE challenge_id=(SELECT challenge_id FROM challenges WHERE attempt_id=$1)""",
                    attempt,
                )

    client.portal.call(seed)
    assert client.portal.call(reconcile_open, store, settings) is False
    assert client.portal.call(relay_once, store, settings) is True
    assert len(sends) == 1
    states = client.portal.call(store.pool.fetch, "SELECT state FROM delivery_outbox ORDER BY created_at")
    assert [row["state"] for row in states] == ["unknown", "accepted"]
    object.__setattr__(settings, "delivery_socket", "/app/user-delivery/delivery.sock")
    object.__setattr__(settings, "delivery_secret", None)
