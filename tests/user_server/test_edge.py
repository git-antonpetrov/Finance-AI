"""Проверяет границу user-edge."""

import asyncio
from base64 import b64encode
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import Request
from fastapi.testclient import TestClient
import httpx
import pytest

from src.pki.core import CertificateIssuer, RootCAEngine
from src.user.edge.app import EdgeSettings, create_edge_app
from src.user.edge.device import extract_device_der, load_trusted_issuers, verify_edge_request
from src.user.edge.enrollment import enroll_secret_usable, secret_is_strong
from src.user.edge.transport import forward_request

_USER_SECRET = "user-secret-0123456789abcdefXYZ!"
_ENROLL_SECRET = "enroll-secret-0123456789abcdefXYZ!"
_ASSETLINKS = '[{"relation":["delegate_permission/common.get_login_creds"]}]'
_AASA = '{"webcredentials":{"apps":["TEAMID.bundleID"]}}'


def _device_der(*, ou: str = "user_device") -> bytes:
    """Выпускает минимальный самоподписанный лист с заданным OU для проверки профиля."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


def _cert_header(der: bytes | None = None) -> dict[str, str]:
    """Кодирует DER сертификата в заголовок, который выставляет Caddy."""
    return {"X-Client-Cert-Der": b64encode(der or _device_der()).decode("ascii")}


def _settings(**overrides: object) -> EdgeSettings:
    """Собирает настройки шлюза с раздельными секретами тестового контура."""
    values = {
        "caddy_secret": _USER_SECRET,
        "enroll_secret": _ENROLL_SECRET,
        "association_assetlinks": _ASSETLINKS,
        "association_aasa": _AASA,
    }
    values.update(overrides)
    return EdgeSettings(**values)


def _install_upstream(monkeypatch: pytest.MonkeyPatch, captured: dict[str, object]) -> None:
    """Подменяет Unix-сокет записью пути сокета, метода, заголовков и точных байтов тела."""
    def handler(request: httpx.Request) -> httpx.Response:
        """Сохраняет исходящий запрос шлюза и возвращает пустой JSON."""
        captured["method"] = request.method
        captured["path"] = request.url.path
        captured["headers"] = {name.lower(): value for name, value in request.headers.items()}
        captured["body"] = request.content

        async def chunks() -> AsyncIterator[bytes]:
            """Отдаёт тело потока, как настоящий Unix-сокет."""
            yield b"{}"

        return httpx.Response(200, headers={"content-type": "application/json"}, content=chunks())

    def factory(**options: object) -> httpx.MockTransport:
        """Запоминает путь Unix-сокета, выбранный шлюзом для этого запроса."""
        captured["uds"] = options["uds"]
        return httpx.MockTransport(handler)

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", factory)


def test_proxy_secret_fail_closed() -> None:
    """Пустая конфигурация и неверный секрет запрещают запрос."""
    assert not verify_edge_request("secret", "")
    assert verify_edge_request("secret", "secret")
    assert not verify_edge_request("other", "secret")
    assert secret_is_strong(_USER_SECRET)
    assert not secret_is_strong("short")
    assert enroll_secret_usable(_ENROLL_SECRET, _USER_SECRET)
    assert not enroll_secret_usable(_USER_SECRET, _USER_SECRET)
    assert not enroll_secret_usable("weak", _USER_SECRET)


def test_exact_mobile_methods_and_paths() -> None:
    """Отклоняет лишние пути, неверные методы и запросы без доверенного прокси."""
    settings = EdgeSettings("test-secret")
    assert settings.socket_path == "/app/user-mobile/mobile.sock"
    with TestClient(create_edge_app(settings=settings), follow_redirects=False) as client:
        for path in (
            "/openapi.json",
            "/v1/dialogs",
            "/user/v1/dialogs/",
            "/user/v1/tasks/not-a-uuid",
            "/user/v1/events/ingest",
            "/user/v1/entitlements/sync",
            "/user/v1/dialogs/not-a-uuid/history",
            "/enroll/v1/unknown",
        ):
            assert client.post(path).status_code == 404
        for path in ("/user/v1/dialogs", "/user/v1/register", "/user/v1/schedules/list", "/user/v1/dialogs/list"):
            assert client.get(path).status_code == 405
            assert client.post(path).status_code == 403
        for path in ("/user/v1/profile", f"/user/v1/tasks/{uuid4()}"):
            assert client.post(path).status_code == 405
            assert client.get(path).status_code == 403


def test_k1_allowlist_accepts_frozen_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Пропускает все замороженные маршруты K1, включая список диалогов без UUID."""
    captured: dict[str, object] = {}
    _install_upstream(monkeypatch, captured)
    thread_id = uuid4()
    request_id = str(uuid4())
    headers = {
        "X-Proxy-Secret": _USER_SECRET,
        "X-Request-ID": request_id,
        **_cert_header(),
    }
    routes = (
        ("POST", "/user/v1/session/start"),
        ("POST", "/user/v1/session/verify"),
        ("POST", "/user/v1/account/get"),
        ("POST", "/user/v1/account/reauth"),
        ("POST", "/user/v1/account/verify"),
        ("POST", "/user/v1/account/password"),
        ("POST", "/user/v1/account/contact/start"),
        ("POST", "/user/v1/account/contact/verify"),
        ("POST", "/user/v1/account/factors/start"),
        ("POST", "/user/v1/account/factors/verify"),
        ("POST", "/user/v1/account/factors/remove"),
        ("POST", "/user/v1/account/backup/rotate"),
        ("POST", "/user/v1/account/backup/confirm"),
        ("POST", "/user/v1/account/cancel"),
        ("POST", "/user/v1/devices/revoke"),
        ("POST", "/user/v1/devices/status"),
        ("POST", "/user/v1/dialogs/list"),
        ("POST", f"/user/v1/dialogs/{thread_id}/history"),
        ("POST", "/user/v1/decisions/unresolved"),
        ("POST", "/user/v1/analytics/list"),
        ("POST", "/user/v1/dialogs"),
        ("POST", f"/user/v1/dialogs/{thread_id}/messages"),
        ("GET", "/user/v1/profile"),
    )
    with TestClient(create_edge_app(settings=_settings()), follow_redirects=False) as client:
        for method, path in routes:
            captured.clear()
            response = client.request(method, path, headers=headers, content=b"{}")
            assert response.status_code == 200, path
            assert captured["path"] == path
            assert captured["uds"] == "/app/user-mobile/mobile.sock"
        renew = {
            **headers,
            "X-Device-Proof": "proof-value",
            "X-Real-IP": "203.0.113.7",
            "Authorization": "Bearer token",
            "Content-Type": "application/json",
        }
        captured.clear()
        response = client.post("/user/v1/devices/renew", headers=renew, content=b'{"csr":"abc"}')
        assert response.status_code == 200
        forwarded = captured["headers"]
        assert forwarded["x-device-proof"] == "proof-value"
        assert "x-real-ip" not in forwarded
        assert forwarded["authorization"] == "Bearer token"
        assert forwarded["x-request-id"] == request_id
        assert "x-proxy-secret" not in forwarded
        assert captured["uds"] == "/app/user-mobile/mobile.sock"
        assert client.post("/user/v1/devices/renew", headers=headers, content=b"{}").status_code == 400
        listed = client.post("/user/v1/dialogs/list", headers=headers, content=b"{}")
        assert listed.status_code == 200
        assert captured["path"] == "/user/v1/dialogs/list"


def test_secret_to_route_isolation() -> None:
    """Не принимает секрет регистрации на мобильных маршрутах и наоборот."""
    headers_user = {"X-Proxy-Secret": _USER_SECRET, **_cert_header()}
    headers_enroll = {
        "X-Proxy-Secret": _ENROLL_SECRET,
        "X-Request-ID": str(uuid4()),
        "X-Device-Proof": "proof",
        "X-Real-IP": "203.0.113.9",
        "Content-Type": "application/json",
    }
    with TestClient(create_edge_app(settings=_settings()), follow_redirects=False) as client:
        assert client.post("/user/v1/login", headers=headers_enroll, content=b"{}").status_code == 403
        assert client.post("/enroll/v1/start", headers=headers_user, content=b"{}").status_code == 403
        weak = _settings(enroll_secret=_USER_SECRET)
        with TestClient(create_edge_app(settings=weak), follow_redirects=False) as closed:
            equal_headers = {**headers_enroll, "X-Proxy-Secret": _USER_SECRET}
            assert closed.post("/enroll/v1/start", headers=equal_headers, content=b"{}").status_code == 403
            equal_user = {**headers_user, "X-Request-ID": str(uuid4())}
            assert closed.post("/user/v1/login", headers=equal_user, content=b"{}").status_code == 403
            assert closed.post("/user/v1/account/get", headers=equal_user, content=b"{}").status_code == 403
            short = _settings(enroll_secret="weak-enroll-secret")
        with TestClient(create_edge_app(settings=short), follow_redirects=False) as closed:
            weak_headers = {**headers_enroll, "X-Proxy-Secret": "weak-enroll-secret"}
            assert closed.post("/enroll/v1/start", headers=weak_headers, content=b"{}").status_code == 403


def test_enroll_forwards_raw_body(monkeypatch: pytest.MonkeyPatch) -> None:
    """Передаёт точные байты регистрации, адрес прокси и запрещает кэш."""
    captured: dict[str, object] = {}
    _install_upstream(monkeypatch, captured)
    body = b'{"attempt_id":"keep-spaces and raw bytes"}'
    headers = {
        "X-Proxy-Secret": _ENROLL_SECRET,
        "X-Request-ID": str(uuid4()),
        "X-Device-Proof": "proof-value",
        "X-Real-IP": "198.51.100.4",
        "Content-Type": "application/json",
        "X-Forwarded-For": "198.51.100.4",
    }
    with TestClient(create_edge_app(settings=_settings()), follow_redirects=False) as client:
        response = client.post("/enroll/v1/complete", headers=headers, content=body)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert captured["body"] == body
        assert captured["path"] == "/enroll/v1/complete"
        assert captured["uds"] == "/app/user-enroll/enroll.sock"
        forwarded = captured["headers"]
        assert forwarded["x-real-ip"] == "198.51.100.4"
        assert forwarded["x-device-proof"] == "proof-value"
        assert "authorization" not in forwarded
        assert "x-client-cert-der" not in forwarded
        denied = {**headers, "Authorization": "Bearer stolen"}
        assert client.post("/enroll/v1/start", headers=denied, content=body).status_code == 400
        denied = {**headers, **_cert_header()}
        assert client.post("/enroll/v1/verify", headers=denied, content=body).status_code == 400
        denied = {**headers, "X-Client-Cert-Subject": "CN=spoof"}
        assert client.post("/enroll/v1/verify", headers=denied, content=body).status_code == 400
        denied = {**headers, "X-Edge-Client-Subject": "OU=user_device"}
        assert client.post("/enroll/v1/complete", headers=denied, content=body).status_code == 400
        spoofed = {**headers, "X-Owner-ID": "other"}
        assert client.post("/enroll/v1/recover", headers=spoofed, content=body).status_code == 400


def test_association_documents_fail_closed() -> None:
    """Отдаёт настроенный JSON без секрета прокси и закрывает пустую конфигурацию."""
    with TestClient(create_edge_app(settings=_settings()), follow_redirects=False) as client:
        assetlinks = client.get("/.well-known/assetlinks.json")
        assertion = client.get("/.well-known/apple-app-site-association")
        assert assetlinks.status_code == 200
        assert assertion.status_code == 200
        assert assetlinks.headers["content-type"].startswith("application/json")
        assert assertion.headers["content-type"].startswith("application/json")
        assert assetlinks.text == _ASSETLINKS
        assert assertion.text == _AASA
        assert client.post("/.well-known/assetlinks.json").status_code == 405
    empty = _settings(association_assetlinks="", association_aasa="")
    with TestClient(create_edge_app(settings=empty), follow_redirects=False) as client:
        assert client.get("/.well-known/assetlinks.json").status_code == 404
        assert client.get("/.well-known/apple-app-site-association").status_code == 404
    invalid = _settings(association_assetlinks="not-json", association_aasa="[]")
    with TestClient(create_edge_app(settings=invalid), follow_redirects=False) as client:
        assert client.get("/.well-known/assetlinks.json").status_code == 404
        assert client.get("/.well-known/apple-app-site-association").status_code == 200


def test_user_and_platform_ca_device_certificates(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Принимает листы платформенного и пользовательского CA и отвергает чужого издателя."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", "11" * 20)
    platform_engine = RootCAEngine(tmp_path / "platform", key_size=2048)
    user_engine = RootCAEngine(tmp_path / "user-ca", key_size=2048)
    foreign_engine = RootCAEngine(tmp_path / "foreign", key_size=2048)
    platform_root, _ = platform_engine.initialize()
    user_root, _ = user_engine.initialize()
    foreign_engine.initialize()
    now = datetime.now(UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    platform_leaf = CertificateIssuer(platform_engine).issue_user_device_certificate(key, now)
    user_leaf = CertificateIssuer(user_engine).issue_user_device_certificate(key, now)
    foreign_leaf = CertificateIssuer(foreign_engine).issue_user_device_certificate(key, now)
    platform_file = tmp_path / "ca.crt"
    user_file = tmp_path / "user-ca.crt"
    platform_file.write_bytes(platform_root.public_bytes(serialization.Encoding.PEM))
    user_file.write_bytes(user_root.public_bytes(serialization.Encoding.PEM))
    trusted = load_trusted_issuers((str(platform_file), str(user_file)))
    with pytest.raises(ValueError):
        load_trusted_issuers((str(tmp_path / "missing-ca.crt"),))
    for leaf in (platform_leaf, user_leaf):
        der = leaf.public_bytes(serialization.Encoding.DER)
        header = {"X-Client-Cert-Der": b64encode(der).decode("ascii")}
        assert extract_device_der(header, trusted) == der
    with pytest.raises(ValueError):
        extract_device_der(
            {"X-Client-Cert-Der": b64encode(foreign_leaf.public_bytes(serialization.Encoding.DER)).decode("ascii")},
            trusted,
        )
    captured: dict[str, object] = {}
    _install_upstream(monkeypatch, captured)
    settings = _settings(trusted_ca_files=(str(platform_file), str(user_file)))
    request_id = str(uuid4())
    with TestClient(create_edge_app(settings=settings), follow_redirects=False) as client:
        for leaf in (platform_leaf, user_leaf):
            headers = {
                "X-Proxy-Secret": _USER_SECRET,
                "X-Request-ID": request_id,
                "X-Client-Cert-Der": b64encode(leaf.public_bytes(serialization.Encoding.DER)).decode("ascii"),
            }
            assert client.post("/user/v1/login", headers=headers, content=b"{}").status_code == 200
        headers = {
            "X-Proxy-Secret": _USER_SECRET,
            "X-Request-ID": request_id,
            "X-Client-Cert-Der": b64encode(foreign_leaf.public_bytes(serialization.Encoding.DER)).decode("ascii"),
        }
        assert client.post("/user/v1/login", headers=headers, content=b"{}").status_code == 401


def test_rejects_spoofed_headers_and_unknown_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет подмену владельца и неизвестные пути после проверки секрета."""
    captured: dict[str, object] = {}
    _install_upstream(monkeypatch, captured)
    headers = {
        "X-Proxy-Secret": _USER_SECRET,
        "X-Request-ID": str(uuid4()),
        **_cert_header(),
    }
    with TestClient(create_edge_app(settings=_settings()), follow_redirects=False) as client:
        assert client.post("/user/v1/account/get", headers={**headers, "X-Owner-ID": "x"}, content=b"{}").status_code == 400
        assert client.post("/user/v1/account/get", headers={**headers, "X-Subject": "x"}, content=b"{}").status_code == 400
        assert client.post("/user/v1/account/get", headers={**headers, "X-User-ID": "x"}, content=b"{}").status_code == 400
        assert client.post("/user/v1/unknown", headers=headers, content=b"{}").status_code == 404
        captured.clear()
        spoofed_ip = client.post(
            "/user/v1/account/get", headers={**headers, "X-Real-IP": "198.51.100.9"}, content=b"{}",
        )
        assert spoofed_ip.status_code == 200
        assert "x-real-ip" not in captured["headers"]
        admin = {**headers, **_cert_header(_device_der(ou="admin_device"))}
        assert client.post("/user/v1/login", headers=admin, content=b"{}").status_code == 401


@pytest.mark.parametrize(("status", "body", "expected"), [
    (204, b"", None), (502, b"", None), (200, b"{}", "application/json"),
])
def test_content_type_only_with_body(
    monkeypatch: pytest.MonkeyPatch, status: int, body: bytes, expected: str | None,
) -> None:
    """Не объявляет JSON в ответе без тела."""
    async def chunks() -> AsyncIterator[bytes]:
        """Передаёт тело потоком, как сокет user-server."""
        yield body

    upstream = httpx.MockTransport(lambda request: httpx.Response(
        status, headers={"content-type": "application/json"} if body else {}, content=chunks(),
    ))
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **options: upstream)
    request = Request({"type": "http", "method": "GET", "path": "/user/v1/profile", "headers": []})
    response = asyncio.run(forward_request("unused", request, b"", b"der"))
    assert (response.status_code, response.body) == (status, body)
    assert response.headers.get("content-type") == expected
    assert response.headers["cache-control"] == "no-store"


def test_bank_routes_only_on_mobile_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    """Разрешает только четыре точных POST с мобильным секретом и сертификатом."""
    captured = {}
    _install_upstream(monkeypatch, captured)
    headers = {"X-Proxy-Secret": _USER_SECRET, "X-Request-ID": str(uuid4()), **_cert_header()}
    with TestClient(create_edge_app(settings=_settings()), follow_redirects=False) as client:
        for suffix in ("list", "add", "remove", "onboarding/dismiss"):
            path = "/user/v1/banks/" + suffix
            captured.clear()
            assert client.get(path, headers=headers).status_code == 405
            assert client.post(path + "/", headers=headers, json={}).status_code == 404
            assert client.post(path + "?a=1", headers=headers, json={}).status_code == 400
            enroll = {**headers, "X-Proxy-Secret": _ENROLL_SECRET}
            assert client.post(path, headers=enroll, json={}).status_code == 403
            assert client.post(path, headers={"X-Proxy-Secret": _USER_SECRET}, json={}).status_code == 401
            assert client.post(path, headers={**headers, **_cert_header(_device_der(ou="admin"))},
                               json={}).status_code == 401
            assert not captured
            assert client.post(path, headers=headers, json={}).status_code == 200
            assert captured["path"] == path and captured["uds"] == "/app/user-mobile/mobile.sock"
        assert client.post("/user/v1/banks/dismiss", headers=headers, json={}).status_code == 404


def test_android_assetlinks_public_exact_get(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отдаёт настроенный DAL локально без проксирования на защищённые сокеты."""
    captured = {}
    _install_upstream(monkeypatch, captured)
    path = "/.well-known/assetlinks.json"
    document = (
        '[{"relation":["delegate_permission/common.get_login_creds"],"target":{"namespace":"android_app",'
        '"package_name":"org.example.test","sha256_cert_fingerprints":["' + ":".join(["AB"] * 32) + '"]}}]'
    )
    with TestClient(create_edge_app(settings=_settings(association_assetlinks=document)), follow_redirects=False) as client:
        assert client.get(path).text == document
        for invalid in (path + "/", path + "?query=1", path.replace("asset", "%61sset")):
            assert client.get(invalid).status_code == 404
    assert not captured


@pytest.mark.parametrize("enabled", [True, False])
def test_live_allowlist(monkeypatch: pytest.MonkeyPatch, enabled: bool) -> None:
    """Проверяет точный набор путей и отсутствие пересылки при выключенном флаге."""
    captured = {}
    _install_upstream(monkeypatch, captured)
    monkeypatch.setenv("USER_LIVE_PROVIDERS", str(enabled).lower())
    monkeypatch.setenv("PROXY_USER_SECRET", _USER_SECRET)
    headers = {"X-Proxy-Secret": _USER_SECRET, "X-Request-ID": str(uuid4()), **_cert_header()}
    base = "/user/v1/banks/live/"
    with TestClient(create_edge_app(), follow_redirects=False) as client:
        for suffix in ("list", "connect", "login/start", "login/frame", "login/input", "token", "disconnect"):
            captured.clear()
            path = base + suffix
            assert client.get(path, headers=headers).status_code == (405 if enabled else 404)
            assert client.post(path + "/", headers=headers, json={}).status_code == 404
            assert client.post(base + "probe", headers=headers, json={}).status_code == 404
            assert not captured
            response = client.post(path, headers=headers, json={})
            assert response.headers["cache-control"] == "no-store"
            if enabled:
                assert response.status_code == 200 and captured["path"] == path
            else:
                assert response.status_code == 404 and not captured
        assert client.post("/user/v1/banks/list", headers=headers, json={}).status_code == 200
