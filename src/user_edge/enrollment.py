"""Обслуживает вход регистрации без сертификата и статические документы ассоциации."""

from __future__ import annotations

import json
from uuid import UUID

from fastapi import Request, Response

ENROLL_PATHS = frozenset({
    "/enroll/v1/start", "/enroll/v1/verify", "/enroll/v1/complete", "/enroll/v1/recover",
})
ASSOCIATION_PATHS = {
    "/.well-known/assetlinks.json": "assetlinks",
    "/.well-known/apple-app-site-association": "aasa",
}
_CLIENT_AUTH_HEADERS = (
    "authorization", "cookie", "x-client-cert-der", "x-client-cert-pem", "x-client-cert-verify",
    "x-client-cert-subject", "x-client-cert-issuer", "x-client-cert-serial", "x-client-cert-fingerprint",
)


def secret_is_strong(value: str) -> bool:
    """Проверяет длину, алфавит и разнообразие внутреннего секрета прокси."""
    return bool(value) and value.isascii() and value.isprintable() and len(value) >= 32 and len(set(value)) >= 16


def enroll_secret_usable(enroll_secret: str, user_secret: str) -> bool:
    """Отклоняет слабый секрет регистрации и совпадение с секретом мобильного входа."""
    if not secret_is_strong(enroll_secret) or not user_secret or not user_secret.isascii():
        return False
    return enroll_secret != user_secret


def _single_ascii(request: Request, name: str) -> str:
    """Возвращает ровно одно непустое ASCII-значение заголовка."""
    values = request.headers.getlist(name)
    if len(values) != 1 or not values[0] or not values[0].isascii():
        raise ValueError
    return values[0]


def validate_enroll_request(request: Request) -> None:
    """Отсекает сертификат, клиентскую авторизацию и неоднозначные заголовки регистрации.

    Аргументы:
        request: Входящий POST после проверки секрета регистрации.

    Вызывает:
        ValueError: Путь, заголовки или обязательные поля доказательства не соответствуют контракту.
    """
    path = request.scope["path"]
    if path not in ENROLL_PATHS or request.scope["query_string"] or request.scope.get("raw_path") != path.encode():
        raise ValueError
    if any(name in request.headers for name in _CLIENT_AUTH_HEADERS):
        raise ValueError
    request_id = _single_ascii(request, "x-request-id")
    if str(UUID(request_id)) != request_id or UUID(request_id).version != 4:
        raise ValueError
    _single_ascii(request, "x-device-proof")
    real_ip = _single_ascii(request, "x-real-ip")
    if any(character.isspace() for character in real_ip) or "," in real_ip or len(real_ip) > 45:
        raise ValueError
    content_types = request.headers.getlist("content-type")
    if len(content_types) != 1 or content_types[0].lower().split(";")[0].strip() != "application/json":
        raise ValueError


def association_response(document: str) -> Response:
    """Возвращает настроенный JSON ассоциации либо закрывает маршрут при отсутствии конфигурации.

    Аргументы:
        document: Текст JSON из окружения. Пустая строка означает, что документ не задан.

    Возвращает:
        Ответ 200 с `application/json` либо 404 без тела.
    """
    if not document:
        return Response(status_code=404)
    try:
        parsed = json.loads(document)
    except ValueError:
        return Response(status_code=404)
    if not isinstance(parsed, (dict, list)):
        return Response(status_code=404)
    return Response(document.encode("utf-8"), media_type="application/json")
