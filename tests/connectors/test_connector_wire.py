"""Проверяет динамический каталог, разрешение подключения и необратимость допуска к записи."""

from __future__ import annotations

import base64
import hashlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from scripts.security.build_knowledge_catalog import declarations
from src.agent_runtime.tools.connectors.runtime import DynamicRuntime
from src.agent_runtime.tools.connectors.gateway import ExternalDenied, ExternalGateway, ExternalUncertain
from src.agent_runtime.privacy import PrivacyEngine, PrivacyPrincipal, PrivacyScope
from src.common.wire.connector import (
    MAX_WIRE_BYTES,
    CatalogV2,
    DeclaredTool,
    DelegationVerifier,
    WireRequest,
    canonical_json,
    decode_json,
    mcp_declaration,
    mcp_payload,
    parse_request,
    preview_digest,
    provider_schemas,
    provider_tool_id,
    validate_payload,
    validate_result,
    WireResult,
    verify_catalog,
    verify_request,
)


@pytest.mark.parametrize("provider", ["tbank_web", "sber_web", "alfa_web", "vtb_web"])
def test_prepare_v2(provider: str) -> None:
    """Проверяет подписанную подготовку, привязку условий и совместимость со схемой отправки."""
    domain, inputs, outputs = provider_schemas(provider, "prepare")
    assert outputs == provider_schemas(provider, "commit")[1]
    tool_id = provider_tool_id(provider, "prepare", "alice", "one")
    if provider == "tbank_web":
        assert tool_id == "tbank_web.prepare.16c074d1bc9b69ea1eecebaa"
    declaration = dict(
        tool_id=tool_id, domain=domain, version=1, provider_id=provider, owners=["alice"], connection_id="one",
        effect="read", description="Подготовить", input_schema=inputs, output_schema=outputs,
    )
    body = dict(protocol=2, kind="browser", revision=1, expires_at=int(time.time()) + 60, tools=[declaration])
    signer = Ed25519PrivateKey.generate()
    catalog = verify_catalog(_signed(signer, body), "browser", _key(signer))
    args = {"snapshot": "a" * 64, "ref": "r1"}
    request = parse_request(dict(
        protocol=2, authorization={"mode": "read"}, client_id="alice", connection_id="one", provider_id=provider,
        tool_id=tool_id, operation_id="op", arguments=args, digest=catalog.digest,
    ))
    tool = verify_request(catalog, request, "execute")
    fields = dict(amount="1.00", currency="RUB", fee="0", recipient="shop")
    data = args | {
        "preview": '{"action":"payment","fields":{"amount":"1.00","currency":"RUB","fee":"0","recipient":"shop"}}',
        "intent_digest_value": "6a0d74749780779cdadc38902cfebe273b08972e40f69d7cbd8ef2a1a35637f3",
    }
    result = WireResult(operation_id="op", status="succeeded", data=data)
    validate_result(tool, request, result)
    for change in ({"snapshot": "g" * 64}, {"ref": 1}, {"preview": "x"}, {"intent_digest_value": "0" * 64}):
        with pytest.raises(ValueError):
            verify_request(catalog, request.model_copy(update={"arguments": args | change}), "execute")
    for change in ({"extra": 1}, {"ref": "r2"}, {"snapshot": "b" * 64}, {"intent_digest_value": "0" * 64},
                   {"preview": data["preview"].replace('"0"', '"1"')}):
        with pytest.raises(ValueError):
            validate_result(tool, request, result.model_copy(update={"data": data | change}))
    for invalid in (dict(amount="1", currency="RUB", recipient="shop"), fields | {"amount": "0.00"},
                    fields | {"fee": "-1"}, fields | {"amount": "1.234"}, fields | {"extra": "x"}):
        preview = canonical_json({"action": "payment", "fields": invalid}).decode()
        changed = dict(args, preview=preview, intent_digest_value=preview_digest(**args, preview=preview))
        with pytest.raises(ValueError):
            validate_result(tool, request, result.model_copy(update={"data": changed}))
    for change in ({"effect": "write", "supports_status": True}, {"input_schema": outputs}):
        with pytest.raises(ValueError):
            CatalogV2.model_validate(body | {"tools": [declaration | change]})


@pytest.mark.parametrize(("provider", "action", "inputs", "outputs"), [
    ("sber_web", "observe", {}, {"snapshot": "0" * 64, "controls": [], "summary": "ok"}),
    ("vtb_web", "navigate", {"snapshot": "0" * 64, "ref": "x", "action": "open"},
     {"snapshot": "1" * 64, "controls": [{"ref": "y", "role": "link", "label": "ok"}], "summary": "ok"}),
    ("tinvest_mcp", "accounts", {}, {"accounts": [{"account_id": "a"}]}),
    ("tinvest_mcp", "portfolio", {"account_id": "a"}, {"total": "1.00", "currency": "RUB"}),
])
def test_managed_schemas(provider: str, action: str, inputs: dict, outputs: dict) -> None:
    """Сохраняет закрытые контракты чтения управляемых поставщиков."""
    _, input_schema, output_schema = provider_schemas(provider, action)
    for schema, value in ((input_schema, inputs), (output_schema, outputs)):
        validate_payload(schema, value)
        with pytest.raises(ValueError):
            validate_payload(schema, value | {"url": "https://example.org"})
        for field in value:
            with pytest.raises(ValueError):
                validate_payload(schema, value | {field: False})


def _body(revision: int = 1, *, kind: str = "api") -> dict:
    """Создаёт каталог синтетического провайдера без зависимостей от учебного API."""
    return {
        "protocol": 1,
        "revision": revision,
        "kind": kind,
        "expires_at": int(time.time()) + 60,
        "tools": [{
            "tool_id": "other.plan",
            "domain": "invest",
            "version": revision,
            "description": "Изменить расписание",
            "effect": "write",
            "owners": ["alice"],
            "provider_id": "other",
            "connection_id": "acc-1",
            "supports_status": True,
            "supports_cancel": True,
            "input_schema": {
                "type": "object", "additionalProperties": False, "required": ["day"],
                "properties": {"day": {"type": "integer", "minimum": 1, "maximum": 28}},
            },
            "output_schema": {
                "type": "object", "additionalProperties": False, "required": ["ok"],
                "properties": {"ok": {"type": "boolean"}},
            },
        }],
    }


def _signed(signer: Ed25519PrivateKey, body: dict) -> bytes:
    """Подписывает точное тело снимка одноразовым тестовым ключом."""
    signature = base64.b64encode(signer.sign(canonical_json(body))).decode()
    return canonical_json({"signature": signature, "catalog": body})


def _key(signer: Ed25519PrivateKey) -> str:
    """Экспортирует только открытую часть тестового ключа."""
    return base64.b64encode(signer.public_key().public_bytes_raw()).decode()


def test_authorities_must_use_distinct_keys(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Не даёт издателю запросов подписывать каталог тем же ключом."""
    issuer = _key(Ed25519PrivateKey.generate())
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", issuer)
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", issuer)
    monkeypatch.setenv("TEST_RUNTIME_STATE", str(tmp_path / "state.db"))
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_DIR", str(tmp_path))
    with pytest.raises(ValueError, match="разные ключи"):
        ExternalGateway.from_env()
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", _key(Ed25519PrivateKey.generate()))
    assert ExternalGateway.from_env() is not None


@pytest.mark.parametrize("invalid", [
    b'{"a":0,"a":1}', b'{"a":NaN}', b'{"a":0.1}', br'{"a":"\ud800"}',
    b'{"a":1}' + b' ' * MAX_WIRE_BYTES,
])
def test_malformed_connector_frames(invalid: bytes) -> None:
    """Исключает неоднозначность подписи и данных ещё до проверки схемы."""
    with pytest.raises(ValueError):
        decode_json(invalid)


def test_authority_and_catalog_validation() -> None:
    """Проверяет подпись, канал, давность снимка и неоднозначность имени."""
    signer = Ed25519PrivateKey.generate()
    raw = _signed(signer, _body())
    key = _key(signer)
    assert verify_catalog(raw, "api", key).catalog.revision == 1
    dup = _body()
    dup["tools"] *= 2
    for payload, kind, public in (
        (raw, "api", _key(Ed25519PrivateKey.generate())),
        (raw, "mcp", key),
        (raw.replace(b"alice", b"bob"), "api", key),
        (_signed(signer, dict(_body(), expires_at=1)), "api", key),
        (_signed(signer, dup), "api", key),
    ):
        with pytest.raises(ValueError):
            verify_catalog(payload, kind, public)


def test_signed_knowledge_catalog() -> None:
    """Проверяет привязку назначения, схем, прав и владельца независимо от имени инструмента."""
    signer = Ed25519PrivateKey.generate()
    tools = declarations("alice")
    assert len(tools) == 6
    read = next(tool for tool in tools if tool["knowledge_action"] == "rag_read")
    read["tool_id"] = "replacement.read"
    snapshot = verify_catalog(_signed(signer, dict(_body(), tools=tools)), "api", _key(signer))
    call = WireRequest(
        tool_id=read["tool_id"], client_id="alice", provider_id="rag", connection_id="rag",
        digest=snapshot.digest, operation_id="read1", arguments={"document_id": "1", "version": "v2"},
        confirmed=False,
    )
    assert verify_request(snapshot, call, "execute").knowledge_action == "rag_read"
    for update in ({"confirmed": True}, {"client_id": "bob"}, {"arguments": {"offset": 5}},
                   {"arguments": dict(call.arguments, source_url="https://example.org")}):
        with pytest.raises(ValueError):
            verify_request(snapshot, call.model_copy(update=update), "execute")
    for update in ({"domain": "bank"}, {"knowledge_action": None}, {"effect": "write", "supports_status": True},
                   {"knowledge_action": "web_search"}, {"output_schema": _body()["tools"][0]["output_schema"]}):
        with pytest.raises(ValueError):
            DeclaredTool.model_validate(dict(read, **update))


def test_closed_schema_and_runtime_policy() -> None:
    """Не допускает произвольный код, переопределение контекста и действие без сверки."""
    spec = _body()["tools"][0]
    schema = spec["input_schema"]
    for change in (
        {"input_schema": dict(schema, additionalProperties=True)},
        {"input_schema": dict(schema, **{"$ref": "https://invalid.test/"})},
        {"input_schema": dict(schema, properties={**schema["properties"], "client_id": {"type": "string"}})},
        {"domain": "analytics"},
        {"disclose": {"day": "auth_secret"}},
        {"supports_status": False},
    ):
        with pytest.raises(ValueError):
            DeclaredTool.model_validate(dict(spec, **change))
    for invalid in ({"day": True}, {"day": 29}, {"day": "1"}, {}, {"day": 3, "override": True}):
        with pytest.raises(ValueError):
            validate_payload(schema, invalid)
    validate_payload(schema, {"day": 28})


class GatewayFixture(ExternalGateway):
    """Подменяет только доставку байтов. Проверка контракта и PostgreSQL остаются штатными."""

    def __init__(self, root: Path, signer: Ed25519PrivateKey, *, writes: bool = True) -> None:
        """Устанавливает начальную конфигурацию и журнал отправленных команд."""
        super().__init__(key=_key(signer), directory=root, state=str(root / "state.db"), writes=writes)
        self.catalogs = {"api": _signed(signer, _body())}
        self.calls: list[str] = []
        self.outcome = "normal"

    def _exchange(self, kind: str, method: str, body: bytes | None = None) -> bytes:
        """Моделирует недоступность каналов и ошибочные ответы."""
        if body is None:
            if kind not in self.catalogs:
                raise FileNotFoundError
            return self.catalogs[kind]
        self.calls.append(method)
        operation = decode_json(body)["operation_id"]
        if self.outcome == "timeout":
            raise TimeoutError
        return canonical_json({
            "operation_id": "wrong" if self.outcome == "wrong" else operation,
            "status": "succeeded",
            "data": {"ok": 1 if self.outcome == "malformed" else True},
        })


def test_dynamic_pinning_and_persistent_rollback_prevention(tmp_path: Path) -> None:
    """Перечитывает разрешения перед отправкой, включая отзыв и воспроизведение после рестарта."""
    signer = Ed25519PrivateKey.generate()
    readonly = GatewayFixture(tmp_path, signer, writes=False)
    assert not readonly.available("alice")
    api = GatewayFixture(tmp_path, signer)
    # Ревизия должна остаться побайтно той же даже при смене секунды в expires_at.
    api.catalogs["api"] = readonly.catalogs["api"]
    tool = api.available("alice")["other.plan"]
    assert not api.available("bob")
    api.catalogs["mcp"] = _signed(signer, _body(kind="mcp"))
    assert not api.available("alice")
    del api.catalogs["mcp"]
    params = {"tool": tool, "client_id": "alice", "arguments": {"day": 1}, "operation_id": "id"}
    with pytest.raises(ExternalDenied):
        api.call(**params)
    api.catalogs["api"] = _signed(signer, _body(2))
    with pytest.raises(ExternalDenied):
        api.call(**params, confirmed=True)
    assert api.available("alice")["other.plan"].version == 2
    api.catalogs["api"] = _signed(signer, dict(_body(3), tools=[]))
    assert not api.available("alice")
    restarted = GatewayFixture(tmp_path, signer)
    assert not restarted.available("alice")
    restarted.catalogs["api"] = _signed(signer, _body(3))
    assert not restarted.available("alice")
    assert not api.calls and not restarted.calls


@pytest.mark.parametrize("change", ["offline", "disabled", "replacement", "owner", "remove"])
def test_no_write_after_catalog_change(tmp_path: Path, change: str) -> None:
    """Отклоняет старое решение без отправки после смены полномочий, версии или отключения."""
    signer = Ed25519PrivateKey.generate()
    gateway = GatewayFixture(tmp_path, signer)
    tool = gateway.available("alice")["other.plan"]
    replacement = _body(2)
    if change == "disabled":
        replacement["tools"][0]["enabled"] = False
    elif change == "owner":
        replacement["tools"][0]["owners"] = ["bob"]
    elif change == "remove":
        replacement["tools"] = []
    if change == "offline":
        gateway.catalogs.clear()
    else:
        gateway.catalogs["api"] = _signed(signer, replacement)
    with pytest.raises(ExternalDenied):
        gateway.call(tool, client_id="alice", arguments={"day": 1}, operation_id="op", confirmed=True)
    assert not gateway.calls


@pytest.mark.parametrize("outcome", ["timeout", "wrong", "malformed"])
def test_write_requires_status_after_ambiguous_delivery(tmp_path: Path, outcome: str) -> None:
    """Не повторяет спорную отправку и не позволяет отменить чужую операцию."""
    gateway = GatewayFixture(tmp_path, Ed25519PrivateKey.generate())
    tool = gateway.available("alice")["other.plan"]
    gateway.outcome = outcome
    for _ in range(2):
        with pytest.raises(ExternalUncertain):
            gateway.call(tool, client_id="alice", arguments={"day": 1}, operation_id="op", confirmed=True)
    gateway.outcome = "normal"
    params = {"client_id": "alice", "operation_id": "op", "arguments": {}}
    assert gateway.call(tool, **params, method="get_status").status == "succeeded"
    with pytest.raises(ExternalDenied):
        gateway.call(tool, **dict(params, client_id="bob"), method="cancel", confirmed=True)
    gateway.call(tool, **params, method="cancel", confirmed=True)
    with pytest.raises(ExternalUncertain):
        gateway.call(tool, **params, method="cancel", confirmed=True)
    assert gateway.calls == ["execute", "get_status", "cancel"]


def test_concurrent_admission_once(tmp_path: Path) -> None:
    """Резервирует внешний вызов единожды при независимых конкурентных отправках."""
    gateway = GatewayFixture(tmp_path, Ed25519PrivateKey.generate())
    tool = gateway.available("alice")["other.plan"]

    def submit(_: int) -> str:
        """Отправляет одно утверждённое действие."""
        try:
            return gateway.call(
                tool, client_id="alice", operation_id="only-once", arguments={"day": 2}, confirmed=True
            ).status
        except ExternalUncertain:
            return "uncertain"

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(submit, range(4)))
    assert outcomes.count("succeeded") == 1
    assert outcomes.count("uncertain") == 3
    assert gateway.calls == ["execute"]


def test_pending_decision_only_checks_current_connection(tmp_path: Path) -> None:
    """Сверяет статус после обрыва и запрещает перенос решения на переизданный инструмент."""
    signer = Ed25519PrivateKey.generate()
    gateway = GatewayFixture(tmp_path, signer)
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        draft = runtime.run(
            gateway.available("alice")["other.plan"], principal=principal, arguments={"day": 2}, allowed_tokens=()
        )
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
        assert not gateway.calls
        gateway.outcome = "timeout"
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        saved = gateway.catalogs.pop("api")
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        gateway.catalogs["api"] = saved
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        gateway.outcome = "normal"
        gateway.catalogs["api"] = _signed(signer, _body(2))
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        assert gateway.calls == ["execute", "get_status"]


def test_catalog_versions_and_signature_order() -> None:
    """Проверяет исходные байты v1, разделение схем и приоритет проверки подписи."""
    signer = Ed25519PrivateKey.generate()
    key = _key(signer)
    for version in (1, 2):
        body = dict(_body(), protocol=version)
        raw = _signed(signer, body)
        snapshot = verify_catalog(raw, "api", key)
        assert snapshot.digest == hashlib.sha256(canonical_json(body)).hexdigest()
        tool = snapshot.catalog.tools[0]
        if version == 1:
            assert "delegated_write" not in tool.model_dump()
        else:
            assert tool.delegated_write is False
        for change in ({"protocol": True}, {"protocol": 3}, {"extra": False}, {"expires_at": 1}):
            with pytest.raises(ValueError):
                verify_catalog(_signed(signer, body | change), "api", key)
            tampered = decode_json(raw) | {"catalog": body | change}
            with pytest.raises(ValueError, match="Подпись"):
                verify_catalog(canonical_json(tampered), "api", key)
    for protocol, update in (
        (1, {"delegated_write": False}), (2, {"delegated_write": 1}), (2, {"unknown": True}),
        (2, {"delegated_write": True, "supports_status": False}),
        (2, {"delegated_write": True, "effect": "read", "supports_cancel": False}),
    ):
        body = dict(_body(), protocol=protocol)
        body["tools"][0].update(update)
        with pytest.raises(ValueError):
            verify_catalog(_signed(signer, body), "api", key)
    body = dict(_body(), protocol=2)
    body["tools"][0]["input_schema"]["properties"]["nested"] = {
        "type": "object", "properties": {"proof": {"type": "string"}}, "additionalProperties": False,
    }
    with pytest.raises(ValueError):
        verify_catalog(_signed(signer, body), "api", key)


def test_delegated_scope_requires_signed_live_decision() -> None:
    """Отвергает даже подписанное решение, если его область отличается от вызова."""
    signer, issuer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    body = dict(_body(), protocol=2)
    tool = body["tools"][0]
    tool["delegated_write"] = True
    tool["input_schema"]["properties"].update(instrument={"type": "string"}, action={"type": "string"})
    snapshot = verify_catalog(_signed(signer, body), "api", _key(signer))
    context = dict(
        protocol=2, tool_id="other.plan", client_id="alice", provider_id="other", connection_id="acc-1",
        operation_id="op", digest=snapshot.digest, arguments={"day": 2, "instrument": "bond", "action": "buy"},
    )
    claims = dict(
        sub="alice", provider_id="other", connection_id="acc-1", tool_id="other.plan", instrument="bond",
        action="buy", grant_id="plan", grant_version=3, expires_at=int(time.time()) + 60,
        intent_digest=hashlib.sha256(canonical_json(dict(context, mode="delegated"))).hexdigest(),
    )
    verifier = DelegationVerifier(_key(issuer), lambda value: (value.grant_id, value.grant_version) == ("plan", 3))

    def signed(**changes: object) -> dict:
        """Подписывает изменённое решение независимо от реализации проверяющей стороны."""
        decision = claims | changes
        signature = base64.b64encode(issuer.sign(canonical_json(decision))).decode()
        return dict(context, authorization=dict(mode="delegated", proof=dict(claims=decision, signature=signature)))

    data = signed()
    request = parse_request(data)
    assert verify_request(snapshot, request, "execute", verifier=verifier).delegated_write
    assert data["authorization"]["proof"]["signature"] not in repr(request)
    for change in (
        {"sub": "bob"}, {"provider_id": "different"}, {"connection_id": "acc-2"}, {"tool_id": "other.buy"},
        {"instrument": "stock"}, {"action": "sell"}, {"grant_version": 2}, {"grant_id": "other"},
        {"expires_at": 1}, {"intent_digest": "f" * 64},
    ):
        with pytest.raises(ValueError):
            verify_request(snapshot, parse_request(signed(**change)), "execute", verifier=verifier)
    for invalid in (None, DelegationVerifier(_key(Ed25519PrivateKey.generate()), lambda _: True),
                    DelegationVerifier(_key(issuer), lambda _: 1)):
        with pytest.raises(ValueError):
            verify_request(snapshot, request, "execute", verifier=invalid)
    for auth in (
        {}, {"mode": "delegated"}, {"mode": "read", "proof": data["authorization"]["proof"]},
        {"mode": "user_confirmed", "delegated": True}, {"mode": "unknown"},
    ):
        with pytest.raises(ValueError):
            parse_request(dict(context, authorization=auth))
    for update in ({"protocol": 1}, {"confirmed": False}, {"delegated": True}):
        with pytest.raises(ValueError):
            parse_request(data | update)
    for update in (
        {"arguments": dict(context["arguments"], day=3)}, {"authorization": {"mode": "read"}},
        {"authorization": {"mode": "status"}},
    ):
        with pytest.raises(ValueError):
            verify_request(snapshot, parse_request(data | update), "execute", verifier=verifier)
    context["arguments"]["action"] = "cancel"
    claims["intent_digest"] = hashlib.sha256(canonical_json(dict(context, mode="delegated"))).hexdigest()
    with pytest.raises(ValueError):
        verify_request(snapshot, parse_request(signed(action="cancel")), "execute", verifier=verifier)
    context["arguments"]["action"] = "buy"
    tool["delegated_write"] = False
    restricted = verify_catalog(_signed(signer, body), "api", _key(signer))
    context["digest"] = restricted.digest
    claims["intent_digest"] = hashlib.sha256(canonical_json(dict(context, mode="delegated"))).hexdigest()
    with pytest.raises(ValueError, match="Делегирование недоступно"):
        verify_request(restricted, parse_request(signed()), "execute", verifier=verifier)


def test_mcp_signed_mapping() -> None:
    """Проверяет привязку имени и схем с обратимым экранированием служебных полей."""
    schema = {
        "type": "object", "additionalProperties": False, "required": ["mode", "arg_mode"],
        "properties": {"mode": {"type": "integer"}, "arg_mode": {"type": "boolean"}},
    }
    tool = mcp_declaration("alice", "one", "Portfolio.Get", schema, schema, "read", "Портфель")
    body = dict(protocol=2, kind="mcp", revision=1, expires_at=1, tools=[tool.model_dump()])
    assert CatalogV2.model_validate(body).tools[0] == tool
    assert tool.tool_id.startswith("tinvest_mcp.m_")
    original = {"mode": 3, "arg_mode": False}
    wrapped = mcp_payload(original, restore=False)
    validate_payload(tool.input_schema, wrapped)
    assert mcp_payload(wrapped, restore=True) == original
    for change in (
        {"mcp_method": dict(tool.mcp_method.model_dump(), name="Another")},
        {"output_schema": dict(tool.output_schema, required=[])},
        {"input_schema": schema},
        {"effect": "write", "supports_status": True, "delegated_write": True},
    ):
        with pytest.raises(ValueError):
            CatalogV2.model_validate(dict(body, tools=[tool.model_dump() | change]))
    with pytest.raises(ValueError):
        mcp_declaration("alice", "one", "Unknown", schema, schema, "unknown", "Метод")


def test_program_binding_and_canonical_fields() -> None:
    """Не пропускает подмену программы, неканонический контекст или чужой результат."""
    signer = Ed25519PrivateKey.generate()
    domain, inputs, outputs = provider_schemas("digital_demo", "run_program")
    tool_id = provider_tool_id("digital_demo", "run_program", "alice", "one")
    declaration = dict(
        tool_id=tool_id, domain=domain, version=1, provider_id="digital_demo", owners=["alice"], connection_id="one",
        effect="read", description="Выполнить", input_schema=inputs, output_schema=outputs,
    )
    body = dict(protocol=2, kind="sandbox", revision=1, expires_at=int(time.time()) + 60, tools=[declaration])
    snapshot = verify_catalog(_signed(signer, body), "sandbox", _key(signer))
    program = canonical_json({"version": 1})
    digest = hashlib.sha256(program).hexdigest()
    args = dict(program=program.decode(), artifact_hash=digest, context="{}")
    request = parse_request(dict(
        protocol=2, authorization={"mode": "read"}, client_id="alice", connection_id="one", provider_id="digital_demo",
        tool_id=tool_id, operation_id="op", arguments=args, digest=snapshot.digest,
    ))
    tool = verify_request(snapshot, request, "execute")
    for change in ({"artifact_hash": "0" * 64}, {"context": "{ }"}, {"context": '{"x":"' + "я" * 8192 + '"}'}):
        with pytest.raises(ValueError):
            verify_request(snapshot, request.model_copy(update={"arguments": args | change}), "execute")
    result = dict(artifact_hash=digest, outcome="{}", trace="{}")
    validate_result(tool, request, WireResult(operation_id="op", status="succeeded", data=result))
    with pytest.raises(ValueError):
        validate_result(tool, request, WireResult(operation_id="op", status="succeeded", data=dict(
            result, artifact_hash="0" * 64,
        )))
