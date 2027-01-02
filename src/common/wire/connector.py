"""Задаёт протоколы v1 и v2 для подписанных каталогов и вызовов внешних финансовых инструментов."""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass
import hashlib
import json
import re
import time
from typing import Annotated, Any, Literal, Self

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_WIRE_BYTES = 512 * 1024
KINDS = ("api", "mcp", "browser", "sandbox")
ConnectorKind = Literal["api", "mcp", "browser", "sandbox"]
BANK_PROVIDERS = ("tbank_web", "sber_web", "alfa_web", "vtb_web")
PROVIDER_KINDS = {**dict.fromkeys(BANK_PROVIDERS, "browser"), "tinvest_mcp": "mcp", "digital_demo": "sandbox"}
KnowledgeAction = Literal["rag_search", "rag_read", "rag_history", "rag_relations", "web_search", "web_extract"]
Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$")]
Provider = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Revision = Annotated[int, Field(ge=1, le=2**63 - 1)]
Disclosure = Literal["card", "account", "wallet", "phone", "email", "person", "org", "address", "bic", "inn"]
_FIELD = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,63}")
_RESERVED = frozenset({
    "owner", "client_id", "owner_client_id", "connection_id", "provider_id", "tool_id", "confirmed", "operation_id",
    "idempotency_key", "permissions", "authorization", "password", "pin", "otp", "cookie", "access_token",
})


_V2_RESERVED = _RESERVED | {
    "mode", "proof", "delegation_proof", "delegated", "delegated_write", "user_confirmed", "grant_version",
    "intent_digest", "signature", "sub",
}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Исключает неоднозначные JSON-объекты с повторяющимися ключами."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Повтор ключа в сообщении коннектора.")
    return result


def _reject_fraction(_: str) -> None:
    """Запрещает нечисловые константы и потерю точности при передаче денежных сумм."""
    raise ValueError("Дробные величины передаются строками.")


def decode_json(raw: bytes) -> dict[str, Any]:
    """Ограничивает размер сообщения и разбирает ровно один объект UTF-8."""
    if not 0 < len(raw) <= MAX_WIRE_BYTES:
        raise ValueError("Недопустимый размер сообщения коннектора.")
    try:
        data = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_fraction,
            parse_float=_reject_fraction,
        )
        if not isinstance(data, dict):
            raise ValueError("Ожидался JSON-объект.")
        canonical_json(data)  # Проверяет также экранированные непарные суррогаты Unicode.
        return data
    except RecursionError:
        raise ValueError("Превышен предел вложенности сообщения.") from None


def canonical_json(data: dict[str, Any]) -> bytes:
    """Получает канонические байты подписываемого объекта без подстановки значений по умолчанию."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _bounds(schema: dict, minimum: str, maximum: str, limits: tuple[int, int]) -> tuple[int, int]:
    """Проверяет целочисленные пределы значений и размеров."""
    low = schema.get(minimum, limits[0])
    high = schema.get(maximum, limits[1])
    if type(low) is not int or type(high) is not int or not limits[0] <= low <= high <= limits[1]:
        raise ValueError("Некорректный диапазон схемы.")
    return low, high


_UNSET = object()


def _check(
    schema: dict, value: Any = _UNSET, *, depth: int = 0, reserved: frozenset[str] = frozenset(),
) -> None:
    """Проверяет ограниченное подмножество JSON Schema без ссылок, кода и внешних регулярных выражений."""
    if depth > 6 or type(schema) is not dict:
        raise ValueError("Неверная структура схемы.")
    kind = schema.get("type")
    allowed = {"type"}
    if kind == "object":
        allowed.update(("properties", "required", "additionalProperties"))
        props, required = schema.get("properties"), schema.get("required", [])
        if (
            schema.get("additionalProperties") is not False or type(props) is not dict or len(props) > 64
            or type(required) is not list or not all(isinstance(k, str) and k in props for k in required)
            or len(set(required)) != len(required)
        ):
            raise ValueError("Требуется закрытая схема объекта.")
        if value is not _UNSET and (
            type(value) is not dict or value.keys() - props.keys() or set(required) - value.keys()
        ):
            raise ValueError("Состав полей отличается от схемы.")
        for name, child in props.items():
            if not _FIELD.fullmatch(name) or name.lower() in reserved:
                raise ValueError("Недопустимое имя поля инструмента.")
            _check(child, value.get(name, _UNSET) if value is not _UNSET else _UNSET,
                   depth=depth + 1, reserved=reserved)
    elif kind == "array":
        allowed.update(("items", "minItems", "maxItems"))
        low, high = _bounds(schema, "minItems", "maxItems", (0, 1000))
        child = schema.get("items")
        if value is not _UNSET and (type(value) is not list or not low <= len(value) <= high):
            raise ValueError("Ожидался массив допустимого размера.")
        if value is _UNSET or not value:
            _check(child, depth=depth + 1, reserved=reserved)
        else:
            for item in value:
                _check(child, item, depth=depth + 1, reserved=reserved)
    elif kind == "string":
        allowed.update(("minLength", "maxLength", "enum"))
        low, high = _bounds(schema, "minLength", "maxLength", (0, 16_384))
        if "enum" in schema:
            choices = schema["enum"]
            if type(choices) is not list or not 1 <= len(choices) <= 128 or not all(
                type(item) is str and low <= len(item) <= high for item in choices
            ):
                raise ValueError("Недопустимый набор строковых значений.")
        if value is not _UNSET and (
            type(value) is not str or not low <= len(value) <= high
            or ("enum" in schema and value not in schema["enum"])
        ):
            raise ValueError("Строка не соответствует схеме.")
    elif kind == "integer":
        allowed.update(("minimum", "maximum"))
        low, high = _bounds(schema, "minimum", "maximum", (-(2**63), 2**63 - 1))
        if value is not _UNSET and (type(value) is not int or not low <= value <= high):
            raise ValueError("Ожидалось целое число в допустимом диапазоне.")
    elif kind == "boolean":
        if value is not _UNSET and type(value) is not bool:
            raise ValueError("Ожидалось логическое значение.")
    else:
        raise ValueError("Неизвестный тип схемы.")
    if schema.keys() - allowed:
        raise ValueError("Схема содержит неподдерживаемые ограничения.")


def validate_payload(schema: dict, value: dict) -> None:
    """Проверяет данные без неявного приведения типов и игнорирования неизвестных полей."""
    _check(schema, value)


def knowledge_schemas(action: KnowledgeAction) -> tuple[dict, dict]:
    """Возвращает закрытые схемы чтения независимо от имени и адреса поставщика."""
    def string(size: int) -> dict:
        return {"type": "string", "minLength": 1, "maxLength": size}

    def record(properties: dict, *required: str) -> dict:
        return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}

    url = string(2048)
    offset = {"type": "integer", "minimum": 0, "maximum": 1_048_576}
    reference = {"source_url": url, "document_id": string(36), "version": string(64)}
    inputs = {
        "rag_search": record({"query": string(8192), "category": string(32), "as_of": string(10)}, "query"),
        "rag_read": record({**reference, "offset": offset}),
        "rag_history": record({"source_url": url}, "source_url"),
        "rag_relations": record({"source_url": url}, "source_url"),
        "web_search": record({"query": string(400)}, "query"),
        "web_extract": record({"url": url}, "url"),
    }
    hit = record({
        **reference, "title": string(160), "snippet": string(8192),
        "path": string(2048), "locator": string(2048), "revision_date": string(10),
        "page": {"type": "integer", "minimum": 1},
    }, "title", "snippet", "source_url")
    return inputs[action], record({
        "status": {"type": "string", "enum": ["ok", "partial", "empty"]},
        "hits": {"type": "array", "items": hit, "maxItems": 5},
        "next_offset": offset,
    }, "status", "hits")


def provider_tool_id(provider: str, action: str, owner: str, connection: str) -> str:
    """Различает подключения одного поставщика без публикации владельца в имени инструмента."""
    binding = canonical_json({"owner": owner, "connection": connection})
    return f"{provider}.{action}.{hashlib.sha256(binding).hexdigest()[:24]}"


def provider_action(provider: str, tool_id: str, owner: str, connection: str) -> str:
    """Сверяет имя действия с поставщиком и точным подключением владельца."""
    action = tool_id.partition(".")[2].partition(".")[0]
    if tool_id != provider_tool_id(provider, action, owner, connection):
        raise ValueError("Инструмент не принадлежит подключению.")
    return action


def provider_schemas(provider: str, action: str) -> tuple[str, dict, dict]:
    """Фиксирует домен и закрытые схемы встроенных инструментов протокола v2."""
    def string(size: int, *choices: str) -> dict:
        node = {"type": "string", "minLength": 1, "maxLength": size}
        if choices:
            node["enum"] = list(choices)
        return node

    def record(**fields: dict) -> dict:
        return {"type": "object", "properties": fields, "required": list(fields), "additionalProperties": False}

    def rows(item: dict, count: int = 64) -> dict:
        return {"type": "array", "items": item, "maxItems": count}

    money = string(24)
    if provider in BANK_PROVIDERS and action == "accounts":
        return "bank", record(), record(accounts=rows(record(balance=money, currency=string(3))))
    digest = {"type": "string", "minLength": 64, "maxLength": 64}
    if provider in BANK_PROVIDERS:
        if action in ("observe", "navigate"):
            control = record(ref=string(128), role=string(64), label=string(512), value=string(512))
            control["required"].remove("value")
            inputs = record()
            if action == "navigate":
                inputs = record(
                    snapshot=digest, ref=string(128), action=string(16, "open", "select", "fill", "scroll", "back"),
                    value=string(512),
                )
                inputs["required"].remove("value")
            return "bank", inputs, record(snapshot=digest, controls=rows(control, 100), summary=string(4096))
        if action in ("prepare", "commit"):
            inputs = record(snapshot=digest, ref=string(128), intent_digest_value=digest, preview=string(4096))
            if action == "prepare":
                return "bank", record(snapshot=digest, ref=string(128)), inputs
            return "bank", inputs, record(receipt=string(128), summary=string(4096))
    if provider == "digital_demo" and action == "run_program":
        inputs = record(program=string(16384), artifact_hash=digest, context=string(16384))
        return "digital", inputs, record(artifact_hash=digest, outcome=string(16384), trace=string(16384))
    if provider == "tinvest_mcp":
        if action == "accounts":
            return "invest", record(), record(accounts=rows(record(account_id=string(64))))
        if action == "portfolio":
            return "invest", record(account_id=string(64)), record(total=money, currency=string(3))
    if provider == "digital_demo" and action == "simulate":
        event = record(
            event_id=string(64), type=string(16, "delivered", "accepted", "cancelled"),
            oracle=string(64), occurred_at=string(20),
        )
        inputs = record(
            version={"type": "integer", "minimum": 1, "maximum": 1},
            condition=string(16, "delivered", "accepted"), amount=money, wallet_balance=money,
            beneficiary=string(64), oracle=string(64), expires_at=string(20), as_of=string(20),
            events=rows(event), artifact_hash=string(64),
        )
        outputs = record(
            simulated={"type": "boolean"}, artifact_hash=string(64),
            outcome=string(16, "locked", "released", "refunded", "insufficient"),
            wallet_balance=money, locked=money, beneficiary_balance=money,
            transfers=rows(record(destination=string(64), amount=money), 1),
        )
        return "digital", inputs, outputs
    raise ValueError("Неизвестный инструмент поставщика.")


class _StrictModel(BaseModel):
    """Запрещает неявные преобразования, неизвестные поля и запись в модель."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)


class DeclaredTool(_StrictModel):
    """Описывает разрешённый инструмент и владельцев его подключения."""

    tool_id: Identifier
    domain: Literal["bank", "invest", "digital", "analytics", "knowledge"]
    knowledge_action: KnowledgeAction | None = None
    version: Revision
    description: str = Field(min_length=1, max_length=512)
    effect: Literal["read", "write"]
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    disclose: dict[str, Disclosure] = Field(default_factory=dict)
    connection_id: Identifier
    provider_id: Provider
    supports_status: bool = False
    supports_cancel: bool = False
    enabled: bool = True
    owners: list[Identifier] = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def _validate_contract(self) -> Self:
        """Отклоняет неисполняемые или несовместимые с политикой ядра спецификации."""
        for schema in (self.input_schema, self.output_schema):
            if schema.get("type") != "object":
                raise ValueError("Вход и результат должны быть объектами.")
        _check(self.input_schema, reserved=_V2_RESERVED if isinstance(self, DeclaredToolV2) else _RESERVED)
        _check(self.output_schema)
        if self.domain == "knowledge":
            if self.effect != "read" or self.supports_status or self.knowledge_action is None:
                raise ValueError("Поиск знаний допускает только чтение с указанным назначением.")
            if (self.input_schema, self.output_schema) != knowledge_schemas(self.knowledge_action):
                raise ValueError("Схемы не соответствуют назначению поиска знаний.")
        elif self.knowledge_action is not None:
            raise ValueError("Назначение поиска допустимо только в домене знаний.")
        if self.effect == "write" and (self.domain == "analytics" or not self.supports_status):
            raise ValueError("Для записи необходима возможность сверки вне домена аналитики.")
        if self.effect == "read" and (self.disclose or self.supports_cancel):
            raise ValueError("Чтение не разрешает восстановление реквизитов и отмену.")
        for field in self.disclose:
            if self.input_schema["properties"].get(field, {}).get("type") != "string":
                raise ValueError("Раскрытие разрешено только в объявленных строковых полях верхнего уровня.")
        return self


class ExternalTool(DeclaredTool):
    """Привязывает инструмент к неизменяемому отпечатку каталога при принятии решения."""

    kind: ConnectorKind
    digest: Digest


class McpMethod(_StrictModel):
    """Закрепляет исходное имя метода и отпечаток обеих схем до переименования полей."""

    name: str = Field(pattern=r"^[a-zA-Z0-9_.:-]{1,128}$")
    schema_digest: Digest


def _mcp_field(name: str, restore: bool) -> str:
    """Обратимо экранирует служебные имена без изменения типа значения."""
    if restore:
        original = name.removeprefix("arg_")
        if _mcp_field(original, False) != name:
            raise ValueError("Неканоническое имя поля MCP.")
        return original
    return "arg_" + name if name.lower() in _V2_RESERVED or name.startswith("arg_") else name


def _mcp_schema(schema: dict, restore: bool = False) -> dict:
    """Переносит ограничения и обязательность полей на их точные псевдонимы."""
    if schema["type"] == "array":
        return dict(schema, items=_mcp_schema(schema["items"], restore))
    if schema["type"] != "object":
        return dict(schema)
    result = dict(schema, properties={
        _mcp_field(key, restore): _mcp_schema(child, restore) for key, child in schema["properties"].items()
    })
    if "required" in schema:
        result["required"] = [_mcp_field(key, restore) for key in schema["required"]]
    return result


def mcp_payload(data: Any, *, restore: bool) -> Any:
    """Преобразует проверенные поля MCP между исходной и опубликованной схемами."""
    if isinstance(data, dict):
        return {_mcp_field(key, restore): mcp_payload(value, restore=restore) for key, value in data.items()}
    if isinstance(data, list):
        return [mcp_payload(item, restore=restore) for item in data]
    return data


def _schema_digest(inputs: dict, outputs: dict) -> str:
    """Связывает входную и выходную схемы провайдера с одним методом."""
    return hashlib.sha256(canonical_json({"input": inputs, "output": outputs})).hexdigest()


def _mcp_action(method: McpMethod) -> str:
    """Получает стабильное имя возможности по подписанной привязке."""
    return "m_" + hashlib.sha256(canonical_json(method.model_dump())).hexdigest()[:24]


def mcp_declaration(
    owner: str, connection: str, name: str, input_schema: dict, output_schema: dict,
    effect: Literal["read", "write"], description: str, *, supports_status: bool = False, supports_cancel: bool = False,
) -> DeclaredToolV2:
    """Описывает классифицированный метод с закрытыми схемами и одним владельцем."""
    _check(input_schema)
    _check(output_schema)
    method = McpMethod(name=name, schema_digest=_schema_digest(input_schema, output_schema))
    return DeclaredToolV2(
        tool_id=provider_tool_id("tinvest_mcp", _mcp_action(method), owner, connection), domain="invest",
        version=1, description=description, effect=effect, input_schema=_mcp_schema(input_schema),
        output_schema=_mcp_schema(output_schema), provider_id="tinvest_mcp", connection_id=connection, owners=[owner],
        supports_status=supports_status, supports_cancel=supports_cancel, mcp_method=method,
    )


class DeclaredToolV2(DeclaredTool):
    """Допускает делегирование только для записи с обязательной сверкой."""

    delegated_write: bool = False
    mcp_method: McpMethod | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def _check_delegation(self) -> Self:
        """Проверяет тип действия и поддержку сверки."""
        if self.mcp_method is not None:
            if self.provider_id != "tinvest_mcp" or self.domain != "invest" or self.supports_status != (
                self.effect == "write"
            ):
                raise ValueError("Неверное назначение метода MCP.")
            _check(self.output_schema, reserved=_V2_RESERVED)
            original = (_mcp_schema(self.input_schema, True), _mcp_schema(self.output_schema, True))
            if self.mcp_method.schema_digest != _schema_digest(*original):
                raise ValueError("Изменены схемы метода MCP.")
        if self.delegated_write and (self.effect != "write" or not self.supports_status):
            raise ValueError("Делегирование требует записи со сверкой.")
        return self


class ExternalToolV2(ExternalTool, DeclaredToolV2):
    """Сохраняет версию контракта при выборе инструмента из снимка v2."""


class _Catalog(_StrictModel):
    """Объединяет инструменты одного типа коннектора в атомарный снимок."""

    kind: ConnectorKind
    revision: Revision
    expires_at: Revision

    @model_validator(mode="after")
    def _unique_ids(self) -> Self:
        """Исключает конфликт идентификаторов в пределах снимка."""
        if len({tool.tool_id for tool in self.tools}) != len(self.tools):
            raise ValueError("Конфликт идентификаторов в каталоге.")
        if self.kind == "sandbox" and self.protocol != 2:
            raise ValueError("Песочница принимает только каталог v2.")
        for tool in self.tools:
            if tool.provider_id not in PROVIDER_KINDS and self.kind != "sandbox":
                continue
            if (
                self.protocol != 2 or PROVIDER_KINDS.get(tool.provider_id) != self.kind
                or tool.delegated_write or len(tool.owners) != 1
            ):
                raise ValueError("Недопустимая привязка инструмента поставщика.")
            action = provider_action(tool.provider_id, tool.tool_id, tool.owners[0], tool.connection_id)
            if tool.mcp_method is not None:
                if action != _mcp_action(tool.mcp_method):
                    raise ValueError("Изменена привязка метода MCP.")
                continue
            write = action == "commit"
            if (
                (tool.domain, tool.input_schema, tool.output_schema) != provider_schemas(tool.provider_id, action)
                or (tool.effect == "write") != write or tool.supports_status != write
            ):
                raise ValueError("Заявленный инструмент не соответствует подключению.")
        return self


class Catalog(_Catalog):
    """Сохраняет исходную закрытую схему v1."""

    protocol: Literal[1]
    tools: list[DeclaredTool] = Field(max_length=256)


class CatalogV2(_Catalog):
    """Задаёт отдельную схему подписанного каталога v2."""

    protocol: Literal[2]
    tools: list[DeclaredToolV2] = Field(max_length=256)


@dataclass(frozen=True, slots=True)
class VerifiedCatalog:
    """Содержит проверенный снимок и SHA-256 подписанного тела."""

    catalog: Catalog | CatalogV2
    digest: str
    catalog_key: bytes = b""

    def external_tool(self, tool: DeclaredTool) -> ExternalTool:
        """Сохраняет версию и отпечаток исходного подписанного тела."""
        model = ExternalToolV2 if self.catalog.protocol == 2 else ExternalTool
        return model(**tool.model_dump(), kind=self.catalog.kind, digest=self.digest)

    def check_successor(self, previous: VerifiedCatalog) -> None:
        """Отклоняет откат протокола, ревизии и подмену уже принятого снимка."""
        if (
            self.catalog.kind != previous.catalog.kind or self.catalog.protocol < previous.catalog.protocol
            or self.catalog.revision < previous.catalog.revision
            or (self.catalog.revision == previous.catalog.revision and self.digest != previous.digest)
        ):
            raise ValueError("Откат или подмена каталога.")


def _signed_snapshot(raw: bytes, kind: str, key: str) -> VerifiedCatalog:
    """Проверяет подлинность снимка, включая архивные версии для сравнения ревизий."""
    envelope = decode_json(raw)
    if envelope.keys() != {"catalog", "signature"} or type(envelope["signature"]) is not str:
        raise ValueError("Неверный конверт каталога.")
    body = envelope["catalog"]
    if type(body) is not dict:
        raise ValueError("Неизвестный протокол каталога.")
    canonical = canonical_json(body)
    try:
        public = Ed25519PublicKey.from_public_bytes(base64.b64decode(key, validate=True))
        public.verify(base64.b64decode(envelope["signature"], validate=True), canonical)
    except (InvalidSignature, ValueError):
        raise ValueError("Подпись каталога не подтверждена.") from None
    version = body.get("protocol")
    if type(version) is not int or version not in (1, 2):
        raise ValueError("Неизвестный протокол каталога.")
    catalog = (Catalog if version == 1 else CatalogV2).model_validate(body)
    if catalog.kind != kind:
        raise ValueError("Канал каталога не соответствует запросу.")
    return VerifiedCatalog(catalog, hashlib.sha256(canonical).hexdigest(), public.public_bytes_raw())


def published_revision(raw: bytes, kind: str, key: str, *, successor: VerifiedCatalog | None = None) -> int:
    """Учитывает ревизию ранее опубликованного каталога даже после истечения срока действия."""
    previous = _signed_snapshot(raw, kind, key)
    if successor is not None and successor.catalog.protocol < previous.catalog.protocol:
        raise ValueError("Недопустимое понижение версии протокола.")
    return previous.catalog.revision


def verify_catalog(raw: bytes, kind: str, key: str) -> VerifiedCatalog:
    """Разрешает использование только действующего подписанного каталога нужного канала."""
    snapshot = _signed_snapshot(raw, kind, key)
    if snapshot.catalog.expires_at <= time.time():
        raise ValueError("Срок действия каталога истёк.")
    return snapshot


class _Call(_StrictModel):
    """Передаёт идентификатор операции и утверждённый контекст без полномочий регистрации."""

    tool_id: Identifier
    client_id: Identifier
    provider_id: Provider
    connection_id: Identifier
    digest: Digest
    operation_id: Identifier
    arguments: dict[str, Any]


class WireRequest(_Call):
    """Сохраняет исходный формат подтверждения v1."""

    confirmed: bool


class DelegationClaims(_StrictModel):
    """Ограничивает решение издателя одним намерением и одной версией полномочия."""

    sub: Identifier
    provider_id: Provider
    connection_id: Identifier
    tool_id: Identifier
    instrument: Identifier
    action: Identifier
    grant_id: Identifier
    grant_version: Revision
    expires_at: Revision
    intent_digest: Digest


class DelegationProof(_StrictModel):
    """Хранит доказательство отдельно от полей, доступных исполнителю."""

    claims: DelegationClaims = Field(repr=False)
    signature: str = Field(min_length=88, max_length=88, repr=False)


class ReadAuthorization(_StrictModel):
    """Разрешает только чтение."""

    mode: Literal["read"] = "read"


class ConfirmedAuthorization(_StrictModel):
    """Обозначает явное подтверждение пользователя."""

    mode: Literal["user_confirmed"] = "user_confirmed"


class StatusAuthorization(_StrictModel):
    """Разрешает только сверку."""

    mode: Literal["status"] = "status"


class DelegatedAuthorization(_StrictModel):
    """Требует отдельное доказательство полномочий издателя."""

    mode: Literal["delegated"] = "delegated"
    proof: DelegationProof = Field(repr=False)


class DriverRequestV2(_Call):
    """Передаёт исполнителю только контекст вызова и проверенный режим."""

    protocol: Literal[2]
    mode: Literal["read", "user_confirmed", "delegated", "status"]


class WireRequestV2(_Call):
    """Разделяет режимы доступа без неявного подтверждения записи."""

    protocol: Literal[2]
    authorization: ReadAuthorization | ConfirmedAuthorization | DelegatedAuthorization | StatusAuthorization = Field(
        discriminator="mode",
    )

    def driver_request(self) -> DriverRequestV2:
        """Удаляет доказательство до передачи запроса адаптеру драйвера."""
        return DriverRequestV2(**self.model_dump(exclude={"authorization"}), mode=self.authorization.mode)


def parse_request(data: dict[str, Any]) -> WireRequest | WireRequestV2:
    """Принимает v1 без версии либо явный v2 без смешения полей."""
    if "protocol" not in data:
        return WireRequest.model_validate(data)
    if type(data["protocol"]) is not int or data["protocol"] != 2:
        raise ValueError("Неизвестная версия запроса.")
    return WireRequestV2.model_validate(data)


def intent_digest(request: DriverRequestV2) -> str:
    """Привязывает решение к точному вызову, включая режим, операцию, аргументы и снимок."""
    return hashlib.sha256(canonical_json(request.model_dump())).hexdigest()


@dataclass(frozen=True, slots=True)
class DelegationVerifier:
    """Проверяет подпись издателя и актуальность точной версии гранта через доверенный источник."""

    issuer_key: str
    is_active: Callable[[DelegationClaims], bool]

    def verify(self, request: DriverRequestV2, proof: DelegationProof) -> None:
        """Требует совпадения области полномочий и положительной проверки отзыва перед вызовом."""
        claims = proof.claims
        try:
            public = Ed25519PublicKey.from_public_bytes(base64.b64decode(self.issuer_key, validate=True))
            public.verify(base64.b64decode(proof.signature, validate=True), canonical_json(claims.model_dump()))
        except (InvalidSignature, ValueError, TypeError):
            raise ValueError("Подпись делегирования не подтверждена.") from None
        if (
            request.mode != "delegated" or claims.sub != request.client_id or claims.tool_id != request.tool_id
            or claims.provider_id != request.provider_id or claims.connection_id != request.connection_id
            or claims.instrument != request.arguments.get("instrument")
            or claims.action != request.arguments.get("action")
            or claims.action.lower() == "cancel" or claims.intent_digest != intent_digest(request)
            or claims.expires_at <= time.time()
        ):
            raise ValueError("Делегирование не соответствует операции.")
        try:
            active = self.is_active(claims)
        except Exception:
            # Диагностика внешней проверки может содержать секреты.
            raise ValueError("Проверка отзыва недоступна.") from None
        if active is not True or claims.expires_at <= time.time():
            raise ValueError("Полномочие недействительно.")


class WireResult(_StrictModel):
    """Возвращает нормализованный исход без передачи технических ошибок провайдера."""

    operation_id: Identifier
    status: Literal["succeeded", "pending", "rejected", "uncertain", "cancelled"]
    data: dict[str, Any]


def _canonical_field(value: str) -> dict:
    """Принимает только канонический объект UTF-8 в пределах размера вложенного сообщения."""
    raw = value.encode("utf-8")
    if len(raw) > 16_384:
        raise ValueError("Слишком большой вложенный объект.")
    data = decode_json(raw)
    if canonical_json(data) != raw:
        raise ValueError("Требуется каноническое представление объекта.")
    return data


def preview_digest(snapshot: str, ref: str, preview: str) -> str:
    """Связывает точные поля намерения с элементом конкретного снимка браузера."""
    intent = _canonical_field(preview)
    if (
        intent.keys() != {"action", "fields"} or not isinstance(intent["action"], str)
        or not _FIELD.fullmatch(intent["action"]) or type(intent["fields"]) is not dict
        or not 1 <= len(intent["fields"]) <= 64
    ):
        raise ValueError("Требуется структурированное описание намерения.")
    for key, value in intent["fields"].items():
        if (
            not _FIELD.fullmatch(key) or key.lower() in _V2_RESERVED
            or not (type(value) is str and 1 <= len(value) <= 512 or type(value) is int and -(2**63) <= value < 2**63)
        ):
            raise ValueError("Недопустимое поле намерения.")
    return hashlib.sha256(canonical_json({"snapshot": snapshot, "ref": ref, "intent": intent})).hexdigest()


def validate_arguments(tool: DeclaredTool, arguments: dict) -> None:
    """Проверяет схему и связи полей до создания проекта и при повторной авторизации."""
    validate_payload(tool.input_schema, arguments)
    if tool.provider_id not in PROVIDER_KINDS:
        return
    action = provider_action(tool.provider_id, tool.tool_id, tool.owners[0], tool.connection_id)
    if action in ("navigate", "prepare", "commit") and not re.fullmatch("[0-9a-f]{64}", arguments["snapshot"]):
        raise ValueError("Некорректный отпечаток страницы.")
    if action == "commit" and arguments["intent_digest_value"] != preview_digest(
        arguments["snapshot"], arguments["ref"], arguments["preview"]
    ):
        raise ValueError("Описание не соответствует подтверждаемому намерению.")
    if action == "run_program":
        program = _canonical_field(arguments["program"])
        _canonical_field(arguments["context"])
        if not program or hashlib.sha256(canonical_json(program)).hexdigest() != arguments["artifact_hash"]:
            raise ValueError("Программа не соответствует отпечатку.")


def _validate_prepared(arguments: dict, data: dict) -> None:
    """Сверяет условия подготовки с выбранным элементом и учитывает явную комиссию."""
    if (
        data["snapshot"] != arguments["snapshot"] or data["ref"] != arguments["ref"]
        or data["intent_digest_value"] != preview_digest(data["snapshot"], data["ref"], data["preview"])
    ):
        raise ValueError("Подготовленные условия не соответствуют запросу.")
    intent = _canonical_field(data["preview"])
    fields = intent["fields"]
    required = {"amount", "currency", "fee"}
    targets = {"recipient", "destination"}
    sources = {"source", "source_account"}
    if (
        intent["action"] not in ("payment", "transfer_third_party")
        or not required <= fields.keys() or fields.keys() - required - targets - sources
        or len(targets & fields.keys()) != 1 or len(sources & fields.keys()) > 1
        or not all(isinstance(value, str) and value.strip() for value in fields.values())
        or not all(re.fullmatch(r"[0-9]+(?:\.[0-9]{1,2})?", fields[key]) for key in ("amount", "fee"))
        or not fields["amount"].strip("0.")
    ):
        raise ValueError("Недопустимые условия подготовки операции.")


def validate_result(tool: DeclaredTool, request: _Call, result: WireResult) -> None:
    """Проверяет корреляцию, закрытую схему и отпечатки возвращённых данных."""
    if result.operation_id != request.operation_id or result.status != "succeeded" and result.data:
        raise ValueError("Ответ не соответствует вызову.")
    if result.status != "succeeded":
        return
    validate_payload(tool.output_schema, result.data)
    if tool.provider_id not in PROVIDER_KINDS:
        return
    action = provider_action(tool.provider_id, tool.tool_id, request.client_id, request.connection_id)
    if action == "prepare":
        _validate_prepared(request.arguments, result.data)
    if action in ("observe", "navigate"):
        refs = [item["ref"] for item in result.data["controls"]]
        if len(set(refs)) != len(refs) or not re.fullmatch("[0-9a-f]{64}", result.data["snapshot"]):
            raise ValueError("Некорректный снимок страницы.")
    if action == "run_program":
        if result.data["artifact_hash"] != request.arguments["artifact_hash"]:
            raise ValueError("Результат другой программы.")
        for field in ("outcome", "trace"):
            _canonical_field(result.data[field])


def verify_request(
    verified: VerifiedCatalog, request: WireRequest | WireRequestV2, method: str,
    *, verifier: DelegationVerifier | None = None,
) -> ExternalTool:
    """Сверяет запрос с действующим снимком непосредственно перед вызовом драйвера."""
    tool = next((item for item in verified.catalog.tools if item.tool_id == request.tool_id), None)
    if (
        not tool or not tool.enabled or request.digest != verified.digest or verified.catalog.expires_at <= time.time()
        or request.client_id not in tool.owners or tool.connection_id != request.connection_id
        or tool.provider_id != request.provider_id
    ):
        raise ValueError("Контекст запроса не разрешён.")
    if isinstance(request, WireRequestV2) != (verified.catalog.protocol == 2):
        raise ValueError("Версии запроса и каталога различаются.")
    if method == "execute":
        if isinstance(request, WireRequestV2):
            allowed = ("user_confirmed", "delegated") if tool.effect == "write" else ("read",)
            if request.authorization.mode not in allowed:
                raise ValueError("Недопустимый режим исполнения.")
        elif (tool.effect == "write") != request.confirmed:
            raise ValueError("Операция не соответствует подтверждению.")
        validate_arguments(tool, request.arguments)
        if tool.knowledge_action == "rag_read" and request.arguments.keys() - {"offset"} not in (
            {"source_url"}, {"document_id", "version"},
        ):
            raise ValueError("Нужна ссылка или пара идентификатора и редакции.")
        if isinstance(request, WireRequestV2) and isinstance(request.authorization, DelegatedAuthorization):
            if not isinstance(tool, DeclaredToolV2) or not tool.delegated_write or verifier is None:
                raise ValueError("Делегирование недоступно.")
            if not verified.catalog_key or verified.catalog_key == base64.b64decode(verifier.issuer_key, validate=True):
                raise ValueError("Нужен независимый ключ издателя.")
            verifier.verify(request.driver_request(), request.authorization.proof)
            if verified.catalog.expires_at <= time.time():
                raise ValueError("Срок действия каталога истёк.")
    elif method == "get_status":
        if isinstance(request, WireRequestV2) and not isinstance(request.authorization, StatusAuthorization):
            raise ValueError("Для сверки нужен режим status.")
        if request.arguments or not tool.supports_status:
            raise ValueError("Сверка недоступна.")
    elif method == "cancel":
        confirmed = (
            isinstance(request.authorization, ConfirmedAuthorization)
            if isinstance(request, WireRequestV2) else request.confirmed
        )
        if request.arguments or not tool.supports_cancel or not confirmed:
            raise ValueError("Отмена недоступна.")
    else:
        raise ValueError("Метод протокола не разрешён.")
    return verified.external_tool(tool)


def verify_driver(verified: VerifiedCatalog, command: DriverRequestV2, method: str) -> ExternalToolV2:
    """Проверяет очищенную команду встроенного драйвера без восстановления полномочий делегата."""
    if command.provider_id not in PROVIDER_KINDS or command.mode == "delegated":
        raise ValueError("Команда не разрешена поставщиком.")
    call = WireRequestV2(**command.model_dump(exclude={"mode"}), authorization={"mode": command.mode})
    tool = verify_request(verified, call, method)
    if not isinstance(tool, ExternalToolV2):
        raise ValueError("Поставщик требует протокол v2.")
    return tool
