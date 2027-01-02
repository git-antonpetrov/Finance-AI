"""Проверяет изолированную доставку на синтетических провайдерах без внешней сети."""

from datetime import UTC, datetime, timedelta
from http.client import HTTPConnection
import json
import logging
import os
import secrets
import socket
import sqlite3
import threading
from pathlib import Path
from uuid import uuid4

import pytest

from src.user.delivery.app import DeliveryError, DeliveryServer, DeliveryService, main as delivery_main
from src.user.delivery.providers import (
    AmbiguousTransport,
    CloudflareEmailAdapter,
    SmsRuAdapter,
)


SECRET = "delivery-secret-OK-" + "Ab3/" * 8
EMAIL_FROM = "noreply@finance-ai.test"
ACCOUNT_ID = "a" * 32
TOKEN = "cloudflare-token-value"
SMS_API = "smsru-api-id"
SMS_FROM = "FinanceAI"


class ScriptedTransport:
    """Возвращает заранее заданные ответы и считает вызовы."""

    def __init__(self, responses: list[tuple[int, bytes] | Exception]) -> None:
        """Сохраняет очередь ответов провайдера."""
        self.responses = list(responses)
        self.calls: list[tuple[str, dict[str, str], bytes]] = []

    def post(self, url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, bytes]:
        """Фиксирует запрос и отдаёт следующий синтетический ответ."""
        self.calls.append((url, headers, body))
        if not self.responses:
            raise AssertionError("unexpected provider call")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _expiry(minutes: int = 10) -> str:
    """Возвращает RFC 3339 срок действия в UTC."""
    return (datetime.now(UTC) + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")


def _send_body(**overrides: object) -> dict[str, object]:
    """Собирает корректный запрос /v1/send."""
    payload = {
        "delivery_id": str(uuid4()),
        "channel": "email",
        "value": "user@example.test",
        "code": "123456",
        "purpose": "register",
        "expires_at": _expiry(),
    }
    payload.update(overrides)
    return payload


def _email_ok(recipient: str = "user@example.test", queued: bool = False) -> bytes:
    """Собирает успешный ответ Cloudflare для одного адреса."""
    result = {
        "message_id": "<id@cloudflare.test>",
        "delivered": [] if queued else [recipient],
        "permanent_bounces": [],
        "queued": [recipient] if queued else [],
        "suppressed_recipients": [],
    }
    return json.dumps({"success": True, "errors": [], "messages": [], "result": result}).encode()


def _sms_ok(phone: str = "79001234567") -> bytes:
    """Собирает успешный ответ SMS.RU для одного номера."""
    return json.dumps(
        {"status": "OK", "status_code": 100, "sms": {phone: {"status": "OK", "status_code": 100, "sms_id": "000000-1"}}}
    ).encode()


def _service(tmp_path: Path, transport: ScriptedTransport, email: bool = True, sms: bool = True) -> DeliveryService:
    """Создаёт службу с подставленными адаптерами."""
    mail = CloudflareEmailAdapter(ACCOUNT_ID, TOKEN, EMAIL_FROM, transport) if email else None
    phone = SmsRuAdapter(SMS_API, SMS_FROM, transport) if sms else None
    return DeliveryService(tmp_path, SECRET, email=mail, sms=phone)


def test_email_and_sms_acceptance(tmp_path: Path) -> None:
    """Принимает синтетическую почту и SMS и не хранит открытый код после accepted."""
    transport = ScriptedTransport([(200, _email_ok()), (200, _sms_ok())])
    service = _service(tmp_path, transport)
    email = _send_body()
    status, receipt = service.send(email)
    assert (status, receipt["state"]) == (200, "accepted")
    sms = _send_body(channel="sms", value="+79001234567", purpose="recover")
    status, receipt = service.send(sms)
    assert (status, receipt["state"]) == (200, "accepted")
    assert transport.calls[0][0].endswith("/email/sending/send")
    assert b"user@example.test" in transport.calls[0][2] and EMAIL_FROM.encode() in transport.calls[0][2]
    assert transport.calls[1][0] == "https://sms.ru/sms/send"
    assert b"to=79001234567" in transport.calls[1][2] and b"json=1" in transport.calls[1][2]
    assert b"api_id=" in transport.calls[1][2]
    assert not service.journal_contains("123456")
    assert not service.journal_contains("user@example.test")
    assert not service.journal_contains("79001234567")


def test_smsru_works_without_paid_sender_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """Разрешает работу SMS.RU по одному api_id без платного буквенного имени отправителя."""
    transport = ScriptedTransport([(200, _sms_ok())])
    monkeypatch.setenv("USER_DELIVERY_SMSRU_API_ID", SMS_API)
    monkeypatch.delenv("USER_DELIVERY_SMSRU_FROM", raising=False)
    adapter = SmsRuAdapter.from_environ(transport)
    assert adapter is not None
    outcome = adapter.send("+79001234567", "654321", "register")
    assert outcome.state == "accepted"
    assert b"from=" not in transport.calls[0][2]


def test_provider_rejection_and_pending_email(tmp_path: Path) -> None:
    """Отклоняет отказ провайдера и сохраняет queued как pending."""
    rejected = json.dumps(
        {
            "success": True,
            "result": {
                "message_id": "<id@cloudflare.test>",
                "delivered": [],
                "permanent_bounces": ["user@example.test"],
                "queued": [],
                "suppressed_recipients": [],
            },
        }
    ).encode()
    transport = ScriptedTransport([(200, rejected), (200, _email_ok(queued=True))])
    service = _service(tmp_path, transport)
    status, receipt = service.send(_send_body())
    assert (status, receipt["state"]) == (200, "rejected")
    pending = _send_body()
    status, receipt = service.send(pending)
    assert (status, receipt["state"]) == (202, "pending")
    assert service.status({"delivery_id": pending["delivery_id"]}) == (202, receipt)


def test_unavailable_provider_fails_closed(tmp_path: Path) -> None:
    """Закрывает канал без конфигурации и не вызывает транспорт."""
    transport = ScriptedTransport([])
    service = DeliveryService(tmp_path, SECRET, email=None, sms=None, transport=transport)
    with pytest.raises(DeliveryError, match="delivery_unavailable"):
        service.send(_send_body())
    assert transport.calls == []


def test_duplicate_delivery_id_is_idempotent_and_conflict_on_change(tmp_path: Path) -> None:
    """Повтор того же delivery_id не вызывает провайдера, смена тела даёт конфликт."""
    transport = ScriptedTransport([(200, _email_ok())])
    service = _service(tmp_path, transport)
    request = _send_body()
    first = service.send(request)
    second = service.send(request)
    assert first == second
    assert len(transport.calls) == 1
    changed = {**request, "code": "654321"}
    with pytest.raises(DeliveryError, match="request_conflict"):
        service.send(changed)
    request_id = str(uuid4())
    body = json.dumps(request, separators=(",", ":")).encode()
    service.bind_request(request_id, "/v1/send", body)
    service.bind_request(request_id, "/v1/send", body)
    with pytest.raises(DeliveryError, match="request_conflict"):
        service.bind_request(request_id, "/v1/send", body + b" ")


def test_ambiguous_timeout_stores_unknown_without_retry(tmp_path: Path) -> None:
    """После неоднозначного обрыва сохраняет unknown и не повторяет отправку."""
    transport = ScriptedTransport([AmbiguousTransport(), (200, _email_ok())])
    service = _service(tmp_path, transport)
    request = _send_body()
    status, receipt = service.send(request)
    assert (status, receipt["state"]) == (202, "unknown")
    replay = service.send(request)
    assert replay == (202, receipt)
    assert len(transport.calls) == 1
    assert service.status({"delivery_id": request["delivery_id"]})[1]["state"] == "unknown"


def test_expired_payload_is_rejected_and_wiped(tmp_path: Path) -> None:
    """Не отправляет истёкший код и стирает нагрузку после истечения pending."""
    transport = ScriptedTransport([(200, _email_ok(queued=True))])
    service = _service(tmp_path, transport)
    expired = _send_body(expires_at=(datetime.now(UTC) - timedelta(seconds=1)).isoformat().replace("+00:00", "Z"))
    with pytest.raises(DeliveryError, match="invalid_request"):
        service.send(expired)
    assert transport.calls == []
    pending = _send_body()
    service.send(pending)
    assert service.journal_contains("123456") is False
    with sqlite3.connect(service.database_path) as db:
        payload = db.execute(
            "SELECT payload FROM deliveries WHERE delivery_id=?", (pending["delivery_id"],)
        ).fetchone()[0]
    assert payload is not None
    later = datetime.now(UTC) + timedelta(minutes=11)
    service.status({"delivery_id": pending["delivery_id"]}, now=later)
    with sqlite3.connect(service.database_path) as db:
        payload = db.execute(
            "SELECT payload FROM deliveries WHERE delivery_id=?", (pending["delivery_id"],)
        ).fetchone()[0]
    assert payload is None
    assert not service.journal_contains("user@example.test")


def test_unknown_status_and_secret_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Возвращает not_found и не создаёт сокет при коротком секрете."""
    service = _service(tmp_path, ScriptedTransport([]))
    with pytest.raises(DeliveryError, match="not_found"):
        service.status({"delivery_id": str(uuid4())})
    bad = tmp_path / "bad"
    monkeypatch.setenv("USER_DELIVERY_SECRET", "short")
    monkeypatch.setenv("USER_DELIVERY_DATA", str(bad))
    with pytest.raises(DeliveryError, match="invalid_delivery_secret"):
        delivery_main()
    assert not bad.exists()


def test_logs_omit_secrets_codes_and_recipients(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Не пишет секрет, код и получателя в журнал процесса."""
    transport = ScriptedTransport([(200, _email_ok())])
    service = _service(tmp_path, transport)
    request = _send_body()
    with caplog.at_level(logging.INFO, logger="user_delivery"):
        service.send(request)
    text = caplog.text
    for secret in (SECRET, TOKEN, "123456", "user@example.test"):
        assert secret not in text
    assert request["delivery_id"] in text


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="Linux SO_PEERCRED")
def test_delivery_socket_requires_uid_and_bearer(tmp_path: Path) -> None:
    """Проверяет UID и отдельный Bearer при реальном обмене HTTP через UDS."""
    token = secrets.token_urlsafe(32)
    transport = ScriptedTransport([(200, _email_ok())])
    service = DeliveryService(
        tmp_path,
        token,
        email=CloudflareEmailAdapter(ACCOUNT_ID, TOKEN, EMAIL_FROM, transport),
        sms=None,
    )
    path = tmp_path / "delivery.sock"
    request = _send_body()
    body = json.dumps(request, separators=(",", ":"))
    with DeliveryServer(path, service, os.getuid()) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for credential, expected in (("", 403), (token, 200)):
                connection = HTTPConnection("localhost")
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(5)
                    client.connect(str(path))
                    connection.sock = client
                    try:
                        connection.request(
                            "POST",
                            "/v1/send",
                            body,
                            {
                                "Authorization": "Bearer " + credential,
                                "X-Request-ID": str(uuid4()),
                                "Content-Type": "application/json",
                            },
                        )
                    except BrokenPipeError:
                        assert expected == 403
                    response = connection.getresponse()
                    assert response.status == expected
                    payload = response.read()
                    assert token.encode() not in payload
                    assert b"123456" not in payload
                    assert response.getheader("Cache-Control") == "no-store"
                    connection.close()
        finally:
            server.shutdown()
            thread.join(timeout=5)
