"""Подключает модель Gemini в Vertex AI напрямую через LiteLLM и Google ADC."""

from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
import hashlib
import json
from importlib import import_module
import logging
import os
import re
from threading import Lock
from types import ModuleType
from typing import Any, get_args

import httpx

from . import routing
from ..agents.supervisor.planning import MAX_MODEL_CALLS, plan_schema, remaining_time
from ..storage import postgres
from ..storage.activity import Activity
from ..privacy.engine import ActivePrivacyContext, get_active_privacy_context, validate_active_llm_egress
from ..privacy.errors import PrivacyEgressViolationError
from ..privacy.egress import EgressValidator
from ..shared.models import ModelCallError, Route

_TIMEOUT_SECONDS = 150.0
_MAX_OUTPUT_TOKENS = 1024
_DEFAULT_MODEL = "vertex_ai/gemini-4-neon"
_REQUEST_ERROR = "Модель Vertex AI не вернула пригодный ответ."
_VERTEX_OVERRIDES = ("VERTEXAI_CREDENTIALS", "VERTEXAI_API_BASE", "VERTEX_CREDENTIALS", "VERTEX_API_BASE")


def _default_route_schema(*, external: bool = False) -> dict[str, Any]:
    """Возвращает JSON-схему ответа маршрутизатора Supervisor."""
    schema: dict[str, Any] = {
        "type": "object",
        "required": ["route"],
        "properties": {
            "route": {"type": "string", "enum": list(get_args(Route))},
            "text": {"type": "string"},
            "plan": plan_schema(),
            "knowledge_mode": {"type": "string", "enum": ["RAG_ONLY", "WEB_ONLY", "RAG_AND_WEB"]},
            "knowledge_query": {"type": "string"},
        },
        "additionalProperties": False,
    }
    if external:
        schema["properties"]["route"]["enum"].append("external")
        schema["properties"].update({
            "tool_id": {"type": "string"},
            "arguments": {"type": "object", "additionalProperties": True},
            "cancel_operation_id": {"type": "string"},
            "continue_after_result": {"type": "boolean"},
        })
    return schema


def _limit(name: str, default: int) -> int:
    """Читает целочисленный лимит без знака и разделителей."""
    value = os.getenv(name, str(default))
    if not re.fullmatch("[0-9]+", value):
        raise ValueError(f"Проверь {name}.")
    return int(value)


@contextmanager
def _activity(context: ActivePrivacyContext) -> Iterator[Activity]:
    """Ограничивает срок жизни подключения операциями с журналом."""
    with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
        yield Activity(db, context.engine.state_cipher, context.principal.owner_client_id)


@dataclass(frozen=True, slots=True)
class VertexModelConfig:
    """Определяет доверенные параметры модели основной роли."""

    project: str
    model: str
    location: str = "global"
    classifier_model: str | None = field(default_factory=lambda: os.getenv("CLASSIFIER_MODEL_NAME"))
    context_tokens: int = field(default_factory=lambda: _limit("AGENT_RUNTIME_CONTEXT_TOKENS", 131072))
    calls_per_minute: int = field(default_factory=lambda: _limit("AGENT_RUNTIME_CALLS_PER_MINUTE", 30))
    prices: routing.Prices = field(default_factory=routing.prices_from_env, hash=False)

    def __post_init__(self) -> None:
        """Проверяет модели Gemini, проект, регион Vertex AI и лимиты вызовов.

        Вызывает:
            ValueError: Идентификатор имеет неверный формат или лимит недопустим.
        """
        if self.classifier_model is not None and not re.fullmatch(routing.MODEL_PATTERN, self.classifier_model):
            raise ValueError("Укажи CLASSIFIER_MODEL_NAME в формате vertex_ai/gemini-…")
        if type(self.context_tokens) is not int or self.context_tokens < 0:
            raise ValueError("Проверь AGENT_RUNTIME_CONTEXT_TOKENS.")
        if type(self.calls_per_minute) is not int or self.calls_per_minute < 0:
            raise ValueError("Проверь AGENT_RUNTIME_CALLS_PER_MINUTE.")
        if re.fullmatch(routing.MODEL_PATTERN, self.model) is None:
            raise ValueError("Укажи MAIN_MODEL_NAME в формате vertex_ai/gemini-…")
        identifier = r"[a-z0-9][a-z0-9-]{0,127}"
        if re.fullmatch(identifier, self.project) is None or re.fullmatch(identifier, self.location) is None:
            raise ValueError("Проверь идентификаторы VERTEX_PROJECT и VERTEX_LOCATION.")

    @classmethod
    def from_env(cls) -> "VertexModelConfig":
        """Читает параметры из окружения процесса и оставляет выбор ADC библиотеке Google.

        Возвращает:
            Проверенный экземпляр ``VertexModelConfig``.

        Вызывает:
            ValueError: Обязательные переменные окружения не заданы или имеют неверный формат.
        """
        config = cls(
            project=os.environ.get("VERTEX_PROJECT", ""),
            model=os.environ.get("MAIN_MODEL_NAME", _DEFAULT_MODEL),
            location=os.environ.get("VERTEX_LOCATION", "global"),
        )
        if not config.context_tokens:
            raise ValueError("AGENT_RUNTIME_CONTEXT_TOKENS должен быть положительным.")
        if not config.calls_per_minute:
            raise ValueError("AGENT_RUNTIME_CALLS_PER_MINUTE должен быть положительным.")
        return config


class VertexModel:
    """Выполняет одно обращение к Gemini в выделенном процессе рантайма."""

    def __init__(
        self,
        config: VertexModelConfig,
        *,
        egress_validator: EgressValidator | None = None,
    ) -> None:
        """Настраивает прямой вызов через LiteLLM и необязательный валидатор исходящих данных.

        Аргументы:
            config: Проверенная конфигурация проекта, модели и региона Vertex AI.
            egress_validator: Необязательный явный валидатор ПДн; при ``None`` берётся активный контекст.
        """
        self._config = config
        self._egress_validator = egress_validator
        self._sdk = _load_litellm()
        self._lock = Lock()
        self._calls = 0
        self._classifier_calls = 0
        self._context_left = config.context_tokens
        self._frequency = config.calls_per_minute

    def _validate_egress(self, instruction: str, message: str, response_schema: dict[str, Any]) -> None:
        """Проверяет точный пакет модели с полномочиями активного владельца."""
        if self._egress_validator is not None:
            active_ctx = get_active_privacy_context()
            self._egress_validator.validate_llm_egress(
                instruction=instruction,
                message=message,
                response_schema=response_schema,
                principal=active_ctx.principal if active_ctx is not None else None,
                extra_allowed_principals=(
                    active_ctx.extra_allowed_principals if active_ctx is not None else ()
                ),
            )
        else:
            validate_active_llm_egress(
                instruction=instruction,
                message=message,
                response_schema=response_schema,
            )

    def generate(self, instruction: str, message: str) -> str:
        """Возвращает JSON-текст завершённого ответа маршрутизатора или вызывает ModelCallError.

        Аргументы:
            instruction: Системная инструкция маршрутизатора.
            message: Пользовательский запрос.

        Возвращает:
            JSON-строку ответа по схеме ``Route``.

        Вызывает:
            ModelCallError: Вызов SDK прерван, переопределён или вернул некорректный ответ.
            PrivacyEgressViolationError: Исходящий запрос содержит незащищённые ПДн, секреты или чужие токены.
        """
        return self.generate_structured(instruction, message, response_schema=_default_route_schema())

    def generate_structured(
        self,
        instruction: str,
        message: str,
        *,
        response_schema: dict[str, Any],
    ) -> str:
        """Возвращает JSON-текст завершённого ответа по переданной JSON-схеме.

        Аргументы:
            instruction: Системная инструкция целевого узла.
            message: Данные или запрос пользователя.
            response_schema: JSON-схема для принудительного структурированного вывода Gemini.

        Возвращает:
            JSON-строку завершённого ответа ассистента без вызовов инструментов.

        Вызывает:
            ModelCallError: Обнаружено переопределение маршрута/обработчиков или отказ модели.
            PrivacyEgressViolationError: Исходящий запрос содержит незащищённые ПДн, секреты или чужие токены.
        """
        if any(os.environ.get(name) for name in _VERTEX_OVERRIDES):
            raise ModelCallError(_REQUEST_ERROR)

        if (
            self._sdk.api_base
            or self._sdk.secret_manager_client
            or self._sdk.model_alias_map
            or self._sdk.model_fallbacks
            or any(callback != "cache" for callback in self._sdk.input_callback)
            or self._sdk.callbacks
            or self._sdk.global_disable_no_log_param
        ):
            raise ModelCallError(_REQUEST_ERROR)

        self._validate_egress(instruction, message, response_schema)
        context = get_active_privacy_context()
        try:
            external = response_schema == _default_route_schema(external=True)
            request = json.loads(message)["request"] if external else message
            if external:
                self._validate_egress(instruction, request, response_schema)
            task = None
            if context is not None:
                principal = context.principal
                if principal.scope.value == "dialog":
                    with _activity(context) as activity:
                        task = activity.running_task(principal.scope_id)
                if external or response_schema == _default_route_schema():
                    local = routing.local_route(request)
                    if local:
                        with _activity(context) as activity:
                            activity.trace(task, "L0", "local_reply")
                        return local
                    classifier_model = self._config.classifier_model
                    if classifier_model is not None and len(request.encode()) <= 2048:
                        compact, schema = routing.classifier()
                        self._validate_egress(compact, request, schema)
                        with _activity(context) as activity:
                            db = activity.db
                            version = db.execute(
                                "SELECT max(version) FROM entitlement_versions WHERE client_id=%s", (activity.owner,),
                            ).fetchone()[0] if db.entitlements_available else None
                            key = hashlib.sha256(json.dumps([
                                "social-v1", principal.scope.value, principal.scope_id, version, classifier_model,
                                self._config.model, compact, schema, instruction, message, response_schema,
                            ], sort_keys=True).encode()).hexdigest()
                            label = activity.cached_label(key)
                            if label is not None:
                                activity.trace(task, "L1", "cache_hit")
                        if label is None:
                            label = self._request(compact, request, schema, classifier_model, "L1", context, task, key)
                        reply = routing.local_reply(label)
                        if reply:
                            return reply
            return self._request(instruction, message, response_schema, self._config.model, "L2", context, task)
        except PrivacyEgressViolationError:
            raise
        except Exception:
            raise ModelCallError(_REQUEST_ERROR) from None
        finally:
            self._sdk.error_logs.clear()

    def _request(
        self, instruction: str, message: str, schema: dict[str, Any], model: str,
        level: str, context: ActivePrivacyContext | None, task: str | None, key: str | None = None,
    ) -> str:
        """Резервирует бюджет до отправки и учитывает фактические токены даже при отказе."""
        output = 64 if level == "L1" else _MAX_OUTPUT_TOKENS
        # Резервирует по одному токену на байт UTF-8 и запас на служебные поля.
        budget = len(json.dumps([instruction, message, schema], ensure_ascii=False).encode()) + output + 128
        agent = routing.agent_for(schema)
        call = None
        with self._lock:
            if remaining_time() <= 0 or level == "L1" and self._classifier_calls >= 1:
                raise ModelCallError(_REQUEST_ERROR)
            if budget > self._context_left or (level == "L2" and self._calls >= MAX_MODEL_CALLS):
                if context is not None:
                    reason = "context_limit" if budget > self._context_left else "call_limit"
                    with _activity(context) as activity:
                        activity.trace(task, level, reason, agent)
                raise ModelCallError(_REQUEST_ERROR)
            if context is not None:
                with _activity(context) as activity:
                    call = activity.reserve(task, level, agent, model, self._frequency)
                if call is None:
                    raise ModelCallError(_REQUEST_ERROR)
            if level == "L2":
                self._calls += 1
            else:
                self._classifier_calls += 1
            self._context_left -= budget
        response = None
        label = None
        reason = "provider_error"
        try:
            timeout = min(_TIMEOUT_SECONDS, remaining_time())
            if timeout <= 0:
                raise ModelCallError(_REQUEST_ERROR)
            with httpx.Client(timeout=timeout, verify=True, follow_redirects=False, trust_env=False) as http:
                response = self._complete(
                    _http_handler(http), instruction, message, response_schema=schema,
                    model=model, output=output,
                )
            if len(response.choices) != 1 or response.choices[0].finish_reason != "stop":
                raise ModelCallError(_REQUEST_ERROR)
            reply = response.choices[0].message
            if (
                reply.role != "assistant" or not isinstance(reply.content, str) or reply.tool_calls
                or getattr(reply, "function_call", None)
            ):
                raise ModelCallError(_REQUEST_ERROR)
            if level == "L1":
                label = routing.parse_label(reply.content)
                reason = "needs_planning" if label == "other" else "social_reply"
                return label
            reason = "structured_response"
            return reply.content
        finally:
            if context is not None and call:
                usage = routing.usage_fields(response, model, self._config.prices)
                with _activity(context) as activity:
                    activity.finish(task, call, reason, usage, key, label)

    def _complete(
        self,
        client: object,
        instruction: str,
        message: str,
        *,
        response_schema: dict[str, Any] | None = None,
        model: str | None = None,
        output: int = _MAX_OUTPUT_TOKENS,
    ):
        """Передаёт LiteLLM параметры модели и схему решения без инструментов."""
        schema = response_schema or _default_route_schema()
        return self._sdk.completion(
            model=model or self._config.model,
            vertex_project=self._config.project,
            vertex_location=self._config.location,
            messages=[{"role": "user", "content": message}],
            # LiteLLM 1.83.7 заменяет generationConfig целиком при наложении extra_body.
            extra_body={
                "systemInstruction": {"parts": [{"text": instruction}]},
                "generationConfig": {
                    "maxOutputTokens": output,
                    "responseMimeType": "application/json",
                    "responseJsonSchema": schema,
                },
            },
            timeout=min(_TIMEOUT_SECONDS, remaining_time()),
            num_retries=0,
            stream=False,
            client=client,
            caching=False,
            cache={"no-cache": True, "no-store": True},
            **{"no-log": True},
        )


def _http_handler(http: httpx.Client) -> object:
    """Передаёт SDK клиент с явной проверкой TLS и без перенаправлений."""
    module = import_module("litellm.llms.custom_httpx.http_handler")
    return module.HTTPHandler(client=http, ssl_verify=True)


def _load_litellm() -> ModuleType:
    """Инициализирует SDK с локальным справочником моделей и без загрузки файла .env."""
    for name in _VERTEX_OVERRIDES:
        if os.environ.get(name) == "":
            del os.environ[name]
    os.environ["LITELLM_MODE"] = "PRODUCTION"
    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "true"
    os.environ["LITELLM_LOG"] = "CRITICAL"
    logging.getLogger("LiteLLM").disabled = True
    sdk = import_module("litellm")
    sdk.telemetry = False
    sdk.suppress_debug_info = True
    return sdk
