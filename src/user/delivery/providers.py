"""Адаптеры Cloudflare Email Sending и SMS.RU с подменяемым транспортом."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


CLOUDFLARE_SEND_URL = "https://api.cloudflare.com/client/v4/accounts/{account_id}/email/sending/send"
SMSRU_SEND_URL = "https://sms.ru/sms/send"
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
PHONE_RE = re.compile(r"^\+?[0-9]{10,15}$")
ACCOUNT_RE = re.compile(r"^[0-9a-f]{32}$")
PURPOSE_TEMPLATES = {
    "register": ("Код регистрации", "Код регистрации: {code}"),
    "recover": ("Код восстановления", "Код восстановления: {code}"),
    "contact": ("Код подтверждения контакта", "Код подтверждения контакта: {code}"),
}


class DeliveryError(ValueError):
    """Передаёт безопасную категорию отказа доставки."""


class AmbiguousTransport(Exception):
    """Сообщает, что запрос мог уйти провайдеру без подтверждённого ответа."""


@dataclass(frozen=True)
class ProviderOutcome:
    """Хранит итог вызова провайдера без получателя и кода."""

    state: str
    provider_id: str | None = None


class Transport(Protocol):
    """Выполняет один HTTPS POST без повторной попытки."""

    def post(self, url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, bytes]:
        """Отправляет тело и возвращает статус с байтами ответа.

        Аргументы:
            url: Фиксированный HTTPS адрес провайдера.
            headers: Заголовки запроса без журналирования секретов.
            body: Точные байты тела.
            timeout: Предел ожидания в секундах.

        Возвращает:
            Код HTTP и тело ответа.

        Вызывает:
            AmbiguousTransport: Ответ не получен после возможной передачи.
        """


class UrlLibTransport:
    """Отправляет HTTPS через стандартную библиотеку."""

    def post(self, url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, bytes]:
        """Выполняет POST и считает сетевой сбой неоднозначным."""
        request = Request(url, data=body, headers=headers, method="POST")
        try:
            with urlopen(request, timeout=timeout) as response:
                return int(response.status), response.read()
        except HTTPError as error:
            return int(error.code), error.read()
        except (TimeoutError, URLError, OSError):
            raise AmbiguousTransport from None


def normalize_email(value: str) -> str:
    """Проверяет адрес получателя без журналирования."""
    if not isinstance(value, str) or not EMAIL_RE.fullmatch(value) or len(value) > 254:
        raise DeliveryError("invalid_request")
    return value


def normalize_phone(value: str) -> str:
    """Возвращает номер SMS.RU только цифрами без плюса."""
    if not isinstance(value, str) or not PHONE_RE.fullmatch(value):
        raise DeliveryError("invalid_request")
    digits = value[1:] if value.startswith("+") else value
    if not digits.isdigit():
        raise DeliveryError("invalid_request")
    return digits


def purpose_message(purpose: str, code: str) -> tuple[str, str]:
    """Возвращает фиксированные тему и текст для известной цели."""
    try:
        subject, template = PURPOSE_TEMPLATES[purpose]
    except KeyError:
        raise DeliveryError("invalid_request") from None
    return subject, template.format(code=code)


def _json_object(raw: bytes) -> dict[str, object]:
    """Читает JSON объект ответа провайдера."""
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError):
        raise AmbiguousTransport from None
    if not isinstance(payload, dict):
        raise AmbiguousTransport
    return payload


class CloudflareEmailAdapter:
    """Отправляет письмо через Cloudflare Email Sending REST."""

    def __init__(
        self,
        account_id: str,
        token: str,
        sender: str,
        transport: Transport | None = None,
        timeout: float = 10.0,
    ) -> None:
        """Сохраняет учётные данные адаптера без исходящего вызова."""
        self.account_id = account_id
        self.token = token
        self.sender = sender
        self.transport = transport or UrlLibTransport()
        self.timeout = timeout

    @classmethod
    def from_environ(cls, transport: Transport | None = None) -> CloudflareEmailAdapter | None:
        """Создаёт адаптер только при полной конфигурации канала."""
        account_id = os.environ.get("USER_DELIVERY_CLOUDFLARE_ACCOUNT_ID", "")
        token = os.environ.get("USER_DELIVERY_CLOUDFLARE_TOKEN", "")
        sender = os.environ.get("USER_DELIVERY_EMAIL_FROM", "")
        if not account_id or not token or not sender:
            return None
        if not ACCOUNT_RE.fullmatch(account_id) or not EMAIL_RE.fullmatch(sender):
            return None
        if not token.isascii() or not token.isprintable() or len(token) < 16:
            return None
        return cls(account_id, token, sender, transport)

    def send(self, recipient: str, code: str, purpose: str) -> ProviderOutcome:
        """Отправляет фиксированный шаблон и разбирает статус получателя."""
        address = normalize_email(recipient)
        subject, text = purpose_message(purpose, code)
        body = json.dumps(
            {"from": self.sender, "to": address, "subject": subject, "text": text},
            separators=(",", ":"),
        ).encode()
        url = CLOUDFLARE_SEND_URL.format(account_id=self.account_id)
        headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
        try:
            status, raw = self.transport.post(url, headers, body, self.timeout)
        except AmbiguousTransport:
            raise
        except (TimeoutError, OSError):
            raise AmbiguousTransport from None
        if status >= 500 or status in {408, 429}:
            raise AmbiguousTransport
        payload = _json_object(raw)
        result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
        provider_id = result.get("message_id") if isinstance(result.get("message_id"), str) else None
        delivered = result.get("delivered") if isinstance(result.get("delivered"), list) else []
        queued = result.get("queued") if isinstance(result.get("queued"), list) else []
        bounced = result.get("permanent_bounces") if isinstance(result.get("permanent_bounces"), list) else []
        suppressed_raw = result.get("suppressed_recipients")
        suppressed = suppressed_raw if isinstance(suppressed_raw, list) else []
        if payload.get("success") is True and status == 200:
            if address in bounced or address in suppressed:
                return ProviderOutcome("rejected", provider_id)
            if address in queued and address not in delivered:
                return ProviderOutcome("pending", provider_id)
            if address in delivered or provider_id:
                return ProviderOutcome("accepted", provider_id)
            raise AmbiguousTransport
        if 400 <= status < 500:
            return ProviderOutcome("rejected", provider_id)
        raise AmbiguousTransport


class SmsRuAdapter:
    """Отправляет SMS через SMS.RU только телом формы."""

    def __init__(
        self,
        api_id: str,
        sender: str | None = None,
        transport: Transport | None = None,
        timeout: float = 10.0,
    ) -> None:
        """Сохраняет ключ и необязательного согласованного отправителя."""
        self.api_id = api_id
        self.sender = sender or None
        self.transport = transport or UrlLibTransport()
        self.timeout = timeout

    @classmethod
    def from_environ(cls, transport: Transport | None = None) -> SmsRuAdapter | None:
        """Создаёт адаптер при наличии ключа SMS.RU; отправитель необязателен."""
        api_id = os.environ.get("USER_DELIVERY_SMSRU_API_ID", "")
        sender = os.environ.get("USER_DELIVERY_SMSRU_FROM", "")
        if not api_id:
            return None
        if not api_id.isascii() or not api_id.isprintable() or len(api_id) < 8:
            return None
        if sender and (not sender.isascii() or not sender.isprintable() or not 1 <= len(sender) <= 11):
            return None
        return cls(api_id, sender or None, transport)

    def send(self, recipient: str, code: str, purpose: str) -> ProviderOutcome:
        """Проверяет статус именно запрошенного номера и сохраняет sms_id."""
        phone = normalize_phone(recipient)
        _subject, text = purpose_message(purpose, code)
        fields = {"api_id": self.api_id, "to": phone, "msg": text, "json": "1"}
        if self.sender:
            fields["from"] = self.sender
        body = urlencode(fields).encode()
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        try:
            status, raw = self.transport.post(SMSRU_SEND_URL, headers, body, self.timeout)
        except AmbiguousTransport:
            raise
        except (TimeoutError, OSError):
            raise AmbiguousTransport from None
        if status >= 500 or status in {408, 429}:
            raise AmbiguousTransport
        payload = _json_object(raw)
        sms = payload.get("sms")
        if not isinstance(sms, dict) or phone not in sms or not isinstance(sms[phone], dict):
            if payload.get("status") == "ERROR" or (isinstance(status, int) and 400 <= status < 500):
                return ProviderOutcome("rejected")
            raise AmbiguousTransport
        item = sms[phone]
        provider_id = item.get("sms_id") if isinstance(item.get("sms_id"), str) else None
        if item.get("status") == "OK" and item.get("status_code") == 100:
            return ProviderOutcome("accepted", provider_id)
        if item.get("status") == "ERROR" or payload.get("status") == "ERROR":
            return ProviderOutcome("rejected", provider_id)
        raise AmbiguousTransport
