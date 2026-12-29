"""Подключает модель Gemini в Vertex AI напрямую через LiteLLM и Google ADC."""

from contextlib import closing
from dataclasses import dataclass, replace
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
from ..agents.supervisor.planning import MAX_MODEL_CALLS, plan_schema
from ..storage import postgres
from ..storage.activity import Activity
from ..privacy.engine import get_active_privacy_context, validate_active_llm_egress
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
        })
    return schema


@dataclass(frozen=True, slots=True)
class VertexModelConfig:
    """Определяет доверенные параметры модели основной роли."""

    project: str
    model: str
    location: str = "global"

    def __post_init__(self) -> None:
        """Проверяет идентификаторы модели Gemini, проекта и региона Vertex AI.

        Вызывает:
            ValueError: Имя модели, проект или регион не соответствуют доверенному формату.
        """
        if re.fullmatch(r"vertex_ai/gemini-[a-z0-9][a-z0-9.-]{0,110}", self.model) is None:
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
        return cls(
            project=os.environ.get("VERTEX_PROJECT", ""),
            model=os.environ.get("MAIN_MODEL_NAME", _DEFAULT_MODEL),
            location=os.environ.get("VERTEX_LOCATION", "global"),
        )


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
        self._context_left = int(os.getenv("AGENT_RUNTIME_CONTEXT_TOKENS", "131072"))
        self._frequency = int(os.getenv("AGENT_RUNTIME_CALLS_PER_MINUTE", "30"))
        self._compact = replace(config, model=os.getenv("CLASSIFIER_MODEL_NAME", config.model))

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

        context = get_active_privacy_context()
        try:
            if context is None:
                return self._request(instruction, message, response_schema, self._config, "L2", None, None)
            with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
                principal = context.principal
                activity = Activity(db, context.engine.state_cipher, principal.owner_client_id)
                task = activity.running_task(principal.scope_id) if principal.scope.value == "dialog" else None
                external = response_schema == _default_route_schema(external=True)
                if external or response_schema == _default_route_schema():
                    request = json.loads(message)["request"] if external else message
                    local = routing.local_route(request)
                    if local:
                        activity.trace(task, "L0", "local_reply")
                        return local
                    if len(request.encode()) <= 2048:
                        compact, schema = routing.classifier()
                        version = db.execute(
                            "SELECT max(version) FROM entitlement_versions WHERE client_id=%s", (activity.owner,),
                        ).fetchone()[0] if db.entitlements_available else None
                        key = hashlib.sha256(json.dumps([
                            "social-v1", principal.scope.value, principal.scope_id, version, self._compact.model,
                            self._config.model, compact, schema, instruction, message, response_schema,
                        ], sort_keys=True).encode()).hexdigest()
                        label = activity.cached_label(key)
                        if label is None:
                            validate_active_llm_egress(instruction=compact, message=request, response_schema=schema)
                            label = self._request(compact, request, schema, self._compact, "L1", activity, task, key)
                        else:
                            activity.trace(task, "L1", "cache_hit")
                        reply = routing.local_reply(label)
                        if reply:
                            return reply
                return self._request(instruction, message, response_schema, self._config, "L2", activity, task)
        except Exception:
            raise ModelCallError(_REQUEST_ERROR) from None
        finally:
            self._sdk.error_logs.clear()

    def _request(
        self, instruction: str, message: str, schema: dict[str, Any], config: VertexModelConfig,
        level: str, activity: Activity | None, task: str | None, key: str | None = None,
    ) -> str:
        """Резервирует бюджет до отправки и учитывает фактические токены даже при отказе."""
        output = 64 if level == "L1" else _MAX_OUTPUT_TOKENS
        # Резервирует по одному токену на байт UTF-8 и запас на служебные поля.
        budget = len(json.dumps([instruction, message, schema], ensure_ascii=False).encode()) + output + 128
        agent = routing.agent_for(schema)
        with self._lock:
            if budget > self._context_left or self._calls >= MAX_MODEL_CALLS:
                if activity:
                    reason = "context_limit" if budget > self._context_left else "call_limit"
                    activity.trace(task, level, reason, agent)
                raise ModelCallError(_REQUEST_ERROR)
            self._calls += 1
            self._context_left -= budget
        call = activity.reserve(task, level, agent, config.model, self._frequency) if activity else None
        if activity and not call:
            raise ModelCallError(_REQUEST_ERROR)
        response = None
        label = None
        reason = "provider_error"
        try:
            with httpx.Client(timeout=_TIMEOUT_SECONDS, verify=True, follow_redirects=False, trust_env=False) as http:
                response = self._complete(
                    _http_handler(http), instruction, message, response_schema=schema,
                    model=config.model, output=output,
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
            if activity and call:
                activity.finish(task, call, reason, routing.usage_fields(response, config.model), key, label)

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
            timeout=_TIMEOUT_SECONDS,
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
