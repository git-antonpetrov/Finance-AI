"""Передаёт служебные отчёты и заявки по mTLS и хранит зашифрованные пробелы знаний."""

from __future__ import annotations

import base64
from collections.abc import Mapping
from datetime import UTC, datetime
import hashlib
import json
import os
import re
import secrets
import ssl
import threading
import time
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
import httpx

from src.common.wire.rag import (
    GAP_CATEGORIES,
    GAP_PROTOCOL_VERSION,
    GAP_REASONS,
    GAP_REQUEST_PATH,
    GAP_SOURCES,
    REPORT_PATH,
    REPORT_SUBGRAPHS,
    REQUEST_PATH,
    SUBGRAPHS,
    TOPICS,
    receipt_payload,
    request_payload,
    response_receipt,
)

from ....privacy.engine import get_active_privacy_context
from ....privacy.store import StateCipher
from ....shared.http_pki import (
    certificate_is_current,
    extract_media_type,
    load_mtls_materials,
    read_limited_identity_body,
    rsa_pss_padding,
    validate_https_origin,
    validate_mtls_context,
    validate_rsa_client_certificate,
    verify_certificate_issued_by_ca,
)
from .excerpts import RagSearchError

_URL_ENV = "AGENT_RUNTIME_RAG_URL"
_CA_ENV = "AGENT_RUNTIME_RAG_CA"
_CERT_ENV = "AGENT_RUNTIME_RAG_CLIENT_CERT"
_KEY_ENV = "AGENT_RUNTIME_RAG_CLIENT_KEY"
_SERVER_CERT_ENV = "AGENT_RUNTIME_RAG_SERVER_CERT"
_MAX_REPORT_BYTES = 4096
_MAX_GAP_BYTES = 512
_TIMEOUT = httpx.Timeout(10.0, connect=3.0)
_SEARCH_ERROR = "Сервис поиска не вернул пригодный результат."
_LEGACY_SUBGRAPHS = frozenset(SUBGRAPHS)
_GAP_TABLE = "knowledge.pending_gaps"

NON_LAW_GAP_CATEGORIES: tuple[str, ...] = GAP_CATEGORIES
_CATEGORY_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("digital_ruble_rules", ("цифров", "смарт-контракт", "кошел", "эскроу")),
    ("investment_instrument", ("облигац", "акци", "брокер", "купон", "дивиденд", "иис", "вклад", "инвест")),
    ("banking_tariff", ("тариф", "комисси", "сбп", "перевод", "карт", "лимит", "кэшбэк", "банк")),
    ("tax_reporting", ("налог", "ндфл", "вычет", "декларац", "фнс")),
    ("macro_rates", ("ключев", "ставк", "инфляц", "курс", "цб")),
)


def match_fixed_topic(query: str) -> str | None:
    """Возвращает единственный совпавший код закона из ``TOPICS`` или ``None``."""
    for topic in TOPICS:
        if re.search(rf"(?<![\w-]){re.escape(topic)}(?![\w-])", query, re.IGNORECASE):
            return topic
    return None


def classify_non_law_gap_category(query: str) -> str:
    """Отображает запрос в фиксированный код категории без копирования текста запроса или ПДн."""
    lowered = query.casefold()
    for category, keywords in _CATEGORY_KEYWORDS:
        if any(keyword in lowered for keyword in keywords):
            return category
    return "general_finance"


def sanitize_legacy_report_metrics(metrics: Mapping[str, Any]) -> dict[str, Any]:
    """Сохраняет 5-имённый контракт ``RagReportingClient`` и удерживает ``strategies`` внутри рантайма.

    Аргументы:
        metrics: Исходный словарь служебных метрик рантайма.

    Возвращает:
        Копию метрик, где секция ``subgraphs`` содержит только legacy-имена из ``SUBGRAPHS``.
    """
    sanitized: dict[str, Any] = {}
    for key, value in metrics.items():
        if key == "strategies":
            continue
        if key == "subgraphs":
            if isinstance(value, list):
                sanitized[key] = [
                    dict(item)
                    for item in value
                    if isinstance(item, Mapping) and item.get("name") in _LEGACY_SUBGRAPHS
                ]
            elif isinstance(value, Mapping):
                sanitized[key] = {
                    name: count for name, count in value.items() if name in _LEGACY_SUBGRAPHS
                }
            else:
                sanitized[key] = value
        else:
            sanitized[key] = value
    return sanitized


def _report_totals(metrics: Mapping[str, Any]) -> dict[str, Any]:
    """Оставляет только числовые показатели завершённых заданий."""
    totals = {key: metrics[key] for key in ("processed", "errors") if type(metrics.get(key)) is int}
    if "average_ms" in metrics and type(metrics["average_ms"]) in (int, float, type(None)):
        totals["average_ms"] = metrics["average_ms"]
    return totals


def sanitize_report_metrics(metrics: Mapping[str, Any]) -> dict[str, Any]:
    """Формирует отчёт из разрешённых агрегатов процесса и известных маршрутов."""
    report = _report_totals(metrics)
    for key in ("active_dialogs", "running", "queued"):
        if type(metrics.get(key)) is int:
            report[key] = metrics[key]
    for key in ("healthy", "authorized_api"):
        if isinstance(metrics.get(key), bool):
            report[key] = metrics[key]
    if isinstance(started_at := metrics.get("started_at"), str):
        report["started_at"] = datetime.fromisoformat(started_at).isoformat()
    if isinstance(routes := metrics.get("subgraphs"), list):
        report["subgraphs"] = [
            dict(name=item["name"], **_report_totals(item))
            for item in routes
            if isinstance(item, Mapping) and item.get("name") in REPORT_SUBGRAPHS
        ]
    return report


class PendingKnowledgeGapStore:
    """Хранит зашифрованные и дедуплицированные заявки о ненормативных пробелах без сырого текста."""

    def __init__(self, cipher: StateCipher | None = None) -> None:
        """Инициализирует хранилище с ``StateCipher`` или эфемерным 32-байтным ключом."""
        self._cipher = cipher or StateCipher(secrets.token_bytes(32))
        self._lock = threading.Lock()
        self._records: dict[tuple[str, str], str] = {}

    @staticmethod
    def _gap_key(category: str, domain: str, reason_code: str) -> str:
        """Строит детерминированный ключ дедупликации без исходного текста пользователя."""
        raw = f"{category}:{domain}:{reason_code}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:24]

    def record_gap(
        self,
        query: str,
        *,
        domain: str = "knowledge",
        reason_code: str = "rag.empty",
        owner_scope: str = "shared",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Фиксирует нормативную тему либо зашифрованный дедуплицированный пробел без сырого запроса.

        Аргументы:
            query: Текст вопроса, используемый только для локальной классификации.
            domain: Имя домена источника пробела.
            reason_code: Код причины пробела (например, ``rag.empty``).
            owner_scope: Область привязки AAD при шифровании.
            now: Необязательная метка времени в UTC.

        Возвращает:
            Обезличенную сводку операции без исходного текста и ПДн.
        """
        matched_topic = match_fixed_topic(query)
        if matched_topic is not None:
            return {"kind": "law_topic", "topic": matched_topic, "queued": False, "deduplicated": False}

        category = classify_non_law_gap_category(query)
        clean_domain = re.sub(r"[^a-z0-9_.-]", "", domain.strip().lower()) or "knowledge"
        clean_reason = re.sub(r"[^a-z0-9_.-]", "", reason_code.strip().lower()) or "rag.empty"
        gap_key = self._gap_key(category, clean_domain, clean_reason)
        timestamp = (now.astimezone(UTC) if now is not None and now.tzinfo else (
            now.replace(tzinfo=UTC) if now is not None else datetime.now(UTC)
        )).isoformat()

        storage_key = (owner_scope, gap_key)
        with self._lock:
            existing_token = self._records.get(storage_key)
            if existing_token is not None:
                payload = self._cipher.decrypt_json(
                    existing_token,
                    table=_GAP_TABLE,
                    row_key=gap_key,
                    client_id=owner_scope,
                )
                payload["occurrence_count"] = int(payload.get("occurrence_count", 1)) + 1
                payload["last_seen_at"] = timestamp
                payload["delivered"] = bool(payload.get("delivered", False))
                deduplicated = True
            else:
                payload = {
                    "gap_key": gap_key,
                    "category": category,
                    "domain": clean_domain,
                    "reason_code": clean_reason,
                    "status": "pending",
                    "delivered": False,
                    "occurrence_count": 1,
                    "first_seen_at": timestamp,
                    "last_seen_at": timestamp,
                }
                deduplicated = False
            self._records[storage_key] = self._cipher.encrypt_json(
                payload,
                table=_GAP_TABLE,
                row_key=gap_key,
                client_id=owner_scope,
            )
        return {
            "kind": "non_law_gap",
            "gap_key": gap_key,
            "category": category,
            "queued": True,
            "deduplicated": deduplicated,
            "delivered": bool(payload.get("delivered", False)),
            "occurrence_count": payload["occurrence_count"],
        }

    def mark_delivered(self, gap_key: str, *, owner_scope: str = "shared") -> bool:
        """Отмечает зашифрованный пробел знаний как успешно доставленный в сервис RAG."""
        storage_key = (owner_scope, gap_key)
        with self._lock:
            existing_token = self._records.get(storage_key)
            if existing_token is None:
                return False
            payload = self._cipher.decrypt_json(
                existing_token,
                table=_GAP_TABLE,
                row_key=gap_key,
                client_id=owner_scope,
            )
            payload["delivered"] = True
            self._records[storage_key] = self._cipher.encrypt_json(
                payload,
                table=_GAP_TABLE,
                row_key=gap_key,
                client_id=owner_scope,
            )
            return True

    def list_pending_gaps(self, *, owner_scope: str = "shared") -> list[dict[str, Any]]:
        """Расшифровывает и возвращает накопленные пробелы для указанной области владельца."""
        with self._lock:
            entries = [
                (gap_key, token)
                for (scope, gap_key), token in sorted(self._records.items())
                if scope == owner_scope
            ]
        return [
            self._cipher.decrypt_json(
                token,
                table=_GAP_TABLE,
                row_key=gap_key,
                client_id=owner_scope,
            )
            for gap_key, token in entries
        ]

    def raw_encrypted_records(self, *, owner_scope: str = "shared") -> dict[str, str]:
        """Возвращает сырые зашифрованные записи для проверки отсутствия утечек."""
        with self._lock:
            return {
                gap_key: token
                for (scope, gap_key), token in sorted(self._records.items())
                if scope == owner_scope
            }


_DEFAULT_GAP_STORE_LOCK = threading.Lock()
_DEFAULT_GAP_STORE: PendingKnowledgeGapStore | None = None


def _resolve_runtime_state_cipher() -> StateCipher:
    """Возвращает ``StateCipher`` активного контекста защиты ПДн либо новый 32-байтный ключ."""
    active_ctx = get_active_privacy_context()
    if active_ctx is not None:
        engine = active_ctx.engine
        store = getattr(engine, "store", None) or getattr(engine, "_store", None)
        cipher = getattr(store, "state_cipher", None)
        if isinstance(cipher, StateCipher):
            return cipher
    return StateCipher(secrets.token_bytes(32))


def get_default_gap_store(*, cipher: StateCipher | None = None) -> PendingKnowledgeGapStore:
    """Возвращает разделяемое хранилище ненормативных пробелов уровня процесса."""
    global _DEFAULT_GAP_STORE
    with _DEFAULT_GAP_STORE_LOCK:
        if _DEFAULT_GAP_STORE is None:
            _DEFAULT_GAP_STORE = PendingKnowledgeGapStore(cipher=cipher or _resolve_runtime_state_cipher())
        return _DEFAULT_GAP_STORE


def reset_default_gap_store(store: PendingKnowledgeGapStore | None = None) -> PendingKnowledgeGapStore:
    """Переинициализирует хранилище пробелов по умолчанию для изолированного жизненного цикла."""
    global _DEFAULT_GAP_STORE
    with _DEFAULT_GAP_STORE_LOCK:
        _DEFAULT_GAP_STORE = store if store is not None else PendingKnowledgeGapStore(
            cipher=_resolve_runtime_state_cipher()
        )
        return _DEFAULT_GAP_STORE


class RagReportingClient:
    """Отправляет отчёты и заявки по защищённому каналу без доступа к чтению корпуса."""

    def __init__(
        self,
        origin: str,
        tls: ssl.SSLContext,
        *,
        client_key: rsa.RSAPrivateKey,
        server_certificate: x509.Certificate,
        gap_store: PendingKnowledgeGapStore | None = None,
    ) -> None:
        """Принимает доверенный HTTPS origin и ключи проверки подписей.

        Аргументы:
            origin: Базовый HTTPS-адрес шлюза или админ-сервера без пути.
            tls: Настроенный клиентский контекст TLS 1.3 с проверкой хоста и сервера.
            client_key: Закрытый RSA-ключ для подписи исходящих запросов.
            server_certificate: Доверенный сертификат подписи сервера поиска.
            gap_store: Необязательное зашифрованное хранилище ненормативных пробелов знаний.

        Вызывает:
            ValueError: Адрес, настройки TLS, срок сертификата или тип ключа некорректны.
        """
        self._origin = validate_https_origin(origin, env_name=_URL_ENV)
        validate_mtls_context(
            tls,
            error_message="Для поиска необходим TLS 1.3 с проверкой имени и сертификата сервера.",
        )
        if not certificate_is_current(server_certificate, datetime.now(UTC)):
            raise ValueError("Сертификат подписи сервера сейчас недействителен.")
        server_key = server_certificate.public_key()
        if not isinstance(server_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
            raise ValueError("Ключ подписи сервера должен быть RSA или ECDSA.")
        self._tls = tls
        self._client_key = client_key
        self._server_certificate = server_certificate
        self._server_key = server_key
        self._gap_store = gap_store if gap_store is not None else get_default_gap_store()

    @classmethod
    def from_env(cls) -> "RagReportingClient | None":
        """Создаёт клиент из окружения при наличии полного комплекта параметров.

        Возвращает:
            Экземпляр ``RagReportingClient`` или ``None``, если переменные поиска не заданы.

        Вызывает:
            ValueError: Задан неполный комплект настроек или сертификаты/ключи недействительны.
        """
        settings = tuple(
            os.environ.get(name, "").strip() for name in (_URL_ENV, _CA_ENV, _CERT_ENV, _KEY_ENV, _SERVER_CERT_ENV)
        )
        if not any(settings):
            return None
        if not all(settings):
            raise ValueError("Для поиска задай адрес, CA, клиентский сертификат и ключ, сертификат подписи сервера.")
        origin, ca, certificate, key, server_certificate = settings
        materials = load_mtls_materials(
            ca_path=ca,
            cert_path=certificate,
            key_path=key,
            server_cert_path=server_certificate,
            load_error_message="Не удалось загрузить сертификаты или закрытый ключ поиска.",
            key_type_error_message="Ключ подписи клиента должен быть RSA.",
        )
        now = datetime.now(UTC)
        validate_rsa_client_certificate(
            materials.client_certificate,
            materials.client_key,
            materials.trusted_cas,
            now=now,
            expired_error="Клиентский сертификат поиска сейчас недействителен.",
            key_mismatch_error="Клиентский сертификат поиска не соответствует закрытому ключу.",
            untrusted_error="Клиентский сертификат поиска должен быть выдан доверенным центром платформы.",
        )
        if not certificate_is_current(materials.server_certificate, now):
            raise ValueError("Сертификат подписи сервера сейчас недействителен.")
        verify_certificate_issued_by_ca(
            materials.server_certificate,
            materials.trusted_cas,
            now=now,
            error_message="Сертификат подписи сервера должен быть выдан доверенным центром платформы.",
        )
        return cls(
            origin,
            materials.tls,
            client_key=materials.client_key,
            server_certificate=materials.server_certificate,
            gap_store=get_default_gap_store(),
        )

    def report_knowledge_gap(
        self,
        category: str,
        *,
        source: str = "knowledge",
        reason_code: str = "rag.empty",
    ) -> None:
        """Отправляет строго ограниченный структурированный сигнал о пробеле знаний без сырого текста."""
        if not isinstance(category, str) or category not in GAP_CATEGORIES:
            raise ValueError("Недопустимая категория пробела знаний.")
        if not isinstance(source, str) or source not in GAP_SOURCES:
            raise ValueError("Недопустимый источник пробела знаний.")
        if not isinstance(reason_code, str) or reason_code not in GAP_REASONS:
            raise ValueError("Недопустимый код причины пробела знаний.")
        content = json.dumps(
            {
                "version": GAP_PROTOCOL_VERSION,
                "category": category,
                "source": source,
                "reason_code": reason_code,
            },
            allow_nan=False,
        ).encode("utf-8")
        if len(content) > _MAX_GAP_BYTES:
            raise ValueError("Размер заявки о пробеле знаний превышает 512 байт.")
        self._request("POST", GAP_REQUEST_PATH, content, "application/json", 1024)

    def suggest_topic(self, query: str) -> None:
        """Передаёт известный номер закона из ``TOPICS`` или структурированный пробел без сырого текста."""
        topic = match_fixed_topic(query)
        if topic is not None:
            try:
                content = json.dumps({"topic": topic}).encode()
                self._request("POST", REQUEST_PATH, content, "application/json", 1024)
            except RagSearchError:
                pass
            return
        if self._gap_store is not None:
            recorded = self._gap_store.record_gap(query, domain="knowledge", reason_code="rag.empty")
            if not recorded.get("delivered", False):
                try:
                    self.report_knowledge_gap(
                        recorded["category"],
                        source="knowledge",
                        reason_code="rag.empty",
                    )
                except RagSearchError:
                    pass
                else:
                    self._gap_store.mark_delivered(recorded["gap_key"])

    def report(self, metrics: Mapping[str, Any]) -> None:
        """Отправляет агрегаты шести подграфов и отклоняет превышение лимита до подписи."""
        content = json.dumps(sanitize_report_metrics(metrics), allow_nan=False).encode("utf-8")
        if len(content) > _MAX_REPORT_BYTES:
            raise ValueError("Размер отчёта рантайма превышает 4096 байт.")
        self._request("POST", REPORT_PATH, content, "application/json", 1024)

    def _request(self, method: str, path: str, content: bytes, media_type: str, limit: int) -> bytes:
        """Подписывает точные байты запроса и привязывает ответ к этому вызову."""
        try:
            timestamp = str(int(time.time()))
            nonce = secrets.token_urlsafe(32)
            signed_request = request_payload(method, path, timestamp, nonce, content)
            signature = self._client_key.sign(signed_request, rsa_pss_padding(), hashes.SHA256())
            headers = {
                "X-Signature": base64.b64encode(signature).decode("ascii"),
                "X-Timestamp": timestamp,
                "X-Nonce": nonce,
                "Accept": media_type,
                "Accept-Encoding": "identity",
            }
            if method == "POST":
                headers["Content-Type"] = "application/json"
            with httpx.Client(verify=self._tls, timeout=_TIMEOUT, trust_env=False, follow_redirects=False) as client:
                with client.stream(method, f"{self._origin}{path}", content=content, headers=headers) as response:
                    body = read_limited_identity_body(
                        response,
                        limit,
                        compressed_error="Запрещено сжатие ответа сервиса поиска.",
                        size_error="Размер ответа сервиса поиска превышает допустимый предел.",
                    )
                    self._verify_reply(response, nonce, signed_request, body)
                    response.raise_for_status()
                    if extract_media_type(response.headers) != media_type:
                        raise ValueError
                    return body
        except (httpx.HTTPError, InvalidSignature, OSError, UnsupportedAlgorithm, ValueError):
            raise RagSearchError(_SEARCH_ERROR) from None

    def _verify_reply(self, response: httpx.Response, nonce: str, signed_request: bytes, body: bytes) -> None:
        """Проверяет единственную квитанцию ключом, установленным в окружении рантайма."""
        if not certificate_is_current(self._server_certificate, datetime.now(UTC)):
            raise InvalidSignature
        values = response.headers.get_list("x-server-signature")
        if len(values) != 1 or not values[0] or len(values[0]) > 2048:
            raise InvalidSignature
        signature = base64.b64decode(values[0], validate=True)
        payload = receipt_payload(response_receipt(nonce, signed_request, response.status_code, body))
        if isinstance(self._server_key, rsa.RSAPublicKey):
            self._server_key.verify(signature, payload, rsa_pss_padding(), hashes.SHA256())
        else:
            self._server_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
