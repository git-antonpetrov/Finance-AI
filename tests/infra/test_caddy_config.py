"""Проверяет раздельные границы публичного и системного шлюзов."""

from pathlib import Path

import pytest
import yaml


CADDY = Path(__file__).resolve().parents[2] / "src" / "infra" / "caddy"


def _site(name: str) -> str:
    """Выделяет один внешний сайт без соседних обработчиков."""
    config = (CADDY / "Caddyfile.app").read_text(encoding="utf-8")
    start = config.index("{$" + name + "_DOMAIN:")
    return config[start:config.index("\n}", start) + 2]


@pytest.mark.parametrize("site", ["app", "rag"])
def test_proxy_contract(site: str) -> None:
    """Проверяет очистку подставленных заголовков перед передачей проверенных атрибутов."""
    content = _site("ADMIN") if site == "app" else (CADDY / "Caddyfile.rag").read_text(encoding="utf-8")
    assert "protocols tls1.3" in content and "tls1.2" not in content
    assert "client_auth" in content and "mode {$CADDY_CLIENT_AUTH_MODE:require_and_verify}" in content
    services = yaml.safe_load((CADDY.parents[2] / "docker-compose.yml").read_bytes())["services"]
    modes = [entry for entry in services[f"caddy-{site}"]["environment"] if entry.startswith("CADDY_CLIENT_AUTH_MODE=")]
    assert modes == ["CADDY_CLIENT_AUTH_MODE=require_and_verify"]
    assert "/etc/caddy/certs/ca.crt" in content
    assert "header_up -X-Client-Cert-*" not in content
    app_section = content[content.index("@retired_client header_regexp"):] if site == "app" else content
    strip = app_section.index("request_header -X-Client-Cert-*")
    for field, value in {
        "Verify": "SUCCESS",
        "Subject": "{tls_client_subject}",
        "Issuer": "{tls_client_issuer}",
        "Serial": "{tls_client_serial}",
        "Fingerprint": "{tls_client_fingerprint}",
        "Pem": "{tls_client_escaped_cert}",
        "Der": "{tls_client_certificate_der_base64}",
    }.items():
        assert strip < app_section.index(f"header_up X-Client-Cert-{field} {value}")
    assert "PROXY_INTERNAL_SECRET" not in content
    assert app_section.index("request_header -X-Proxy-Secret") < app_section.index(
        f'header_up X-Proxy-Secret "{{$PROXY_{site.upper()}_SECRET}}"'
    )
    assert content.count("reverse_proxy ") == 2 if site == "app" else content.count("reverse_proxy ") == 1
    for timeout in ("response_header_timeout", "read_timeout", "write_timeout"):
        assert f"{timeout} 180s" in content
    for header in ("Strict-Transport-Security", 'X-Content-Type-Options "nosniff"', 'X-Frame-Options "DENY"', "-Server"):
        assert header in content


def test_public_site_isolated_from_runtime() -> None:
    """Проверяет привязку публичного входа и отказ устаревшим клиентам."""
    content = _site("ADMIN")
    assert "admin.fin-ai-agent.ru" in content and "bind 10.90.10.10" in content
    assert "path /user/v1/*" in content and "respond @user_api_disabled \"Not Found\" 404" in content
    assert "tls /etc/caddy/edge/caddy.crt /etc/caddy/edge/caddy.key" in content
    assert "reverse_proxy app-server:8000" in content
    assert "request_header X-Edge-Client-Subject {tls_client_subject}" in content
    assert "header_regexp X-Edge-Client-Subject bank_service|bank_operator|bank-simulation" in content
    assert "header_up -X-Edge-Client-Subject" in content and "abort @retired_client" in content
    assert "rag-api" not in content and "PROXY_RAG_SECRET" not in content
    assert "user.fin-ai-agent.ru" not in content


def test_user_api_order_and_admin_body_limits() -> None:
    """Проверяет ответ 404 до обрыва соединения и ограничения тела административных запросов."""
    content = _site("ADMIN")
    section = content[content.index("handle @user_api {"):content.index("@retired_client header_regexp")]
    steps = [
        "route {", "respond @user_api_disabled", "abort @non_user_client", "request_header -X-Client-Cert-*",
        "request_header -X-Proxy-Secret", "request_body {", "max_size 64KB", "reverse_proxy user-edge:8080",
        "response_header_timeout 20s", "read_timeout 20s", "write_timeout 20s",
    ]
    positions = [section.index(step) for step in steps]
    assert positions == sorted(positions)
    # Внутри внешнего route порядок записи совпадает с порядком исполнения.
    assert content.index("    route {") < content.index("Strict-Transport-Security") < content.index("handle @user_api {")
    assert content.count("        header {") == 1 and "-Server" in content[:content.index("handle @user_api {")]
    limits = [content.index("request_body @document_upload"), content.index("request_body @device_renewal")]
    assert "max_size 3145728" in content and content.count("max_size 64KB") == 2
    assert max(limits) < content.index("reverse_proxy app-server:8000")


def test_internal_site_binds_only_private_networks() -> None:
    """Проверяет внутренние имена, сетевые ограничения и единственный адрес назначения RAG."""
    content = (CADDY / "Caddyfile.rag").read_text(encoding="utf-8")
    assert "admin-server.internal, rag-api.internal" in content
    assert "bind 10.90.40.10 10.90.60.10" in content
    assert "remote_ip 10.90.40.1 10.90.60.1" in content
    assert "abort @docker_proxy" in content and "abort @outside" in content
    assert "not remote_ip 10.90.40.0/24 10.90.60.0/24" in content
    assert "tls /etc/caddy/internal/caddy_internal.crt /etc/caddy/internal/caddy_internal.key" in content
    assert "reverse_proxy rag-api:8000" in content
    assert "app-server" not in content and "PROXY_APP_SECRET" not in content


def test_mobile_sites_are_opt_in_and_do_not_extend_admin_trust() -> None:
    """Сверяет отдельные пулы доверия, привязку роли и порядок очистки заголовков."""
    config = (CADDY / "Caddyfile.app").read_text(encoding="utf-8")
    assert "strict_sni_host on" in config
    assert "import mobile-{$USER_API_ENABLED:false}" in config
    enabled = config.split("(mobile-true) {")[1].split("import mobile-")[0]
    assert _site("USER") in enabled and _site("ENROLL") in enabled
    assert "user-ca" not in config.replace(enabled, "")
    for name, ca in (("ADMIN", "admin-device-renewal"), ("USER", "user-ca")):
        site = _site(name)
        assert site.count("pem_file ") == 2
        assert "pem_file /etc/caddy/certs/ca.crt" in site
        assert f"pem_file /etc/caddy/{ca}/ca.crt" in site
        assert site.index("request_header X-Edge-Client-Subject {tls_client_subject}") < site.index("abort @non_user_client")
        assert "OU=user_device" in site
        assert "PROXY_ENROLL_SECRET" not in site
        assert site.count('header_up X-Proxy-Secret "{$PROXY_USER_SECRET}"') == 1
        assert "header_up X-Client-Cert-Der {tls_client_certificate_der_base64}" in site
    user = _site("USER")
    assert "mode require_and_verify" in user and "protocols tls1.3" in user
    assert "app-server" not in user and "PROXY_APP_SECRET" not in user
    assert user.count("reverse_proxy ") == 1 and "reverse_proxy user-edge:8080" in user
    assert "@user_api path /user/v1/*" in user
    user_steps = [
        "abort @non_user_client",
        "abort @unsafe_user_path",
        "request_header -X-Client-Cert-*",
        "request_header -X-Proxy-Secret",
        "max_size 64KB",
        "reverse_proxy user-edge:8080",
        "header_up -X-Edge-Client-Subject",
        "header_up X-Client-Cert-Verify SUCCESS",
        "header_up X-Client-Cert-Subject {tls_client_subject}",
        "header_up X-Client-Cert-Issuer {tls_client_issuer}",
        "header_up X-Client-Cert-Serial {tls_client_serial}",
        "header_up X-Client-Cert-Fingerprint {tls_client_fingerprint}",
        "header_up X-Client-Cert-Pem {tls_client_escaped_cert}",
        "header_up X-Client-Cert-Der {tls_client_certificate_der_base64}",
        "response_header_timeout 20s",
        "read_timeout 20s",
        "write_timeout 20s",
    ]
    user_positions = [user.index(step) for step in user_steps]
    assert user_positions == sorted(user_positions)


def test_enrollment_is_exact_and_separate_from_mtls() -> None:
    """Ограничивает публичную регистрацию точными URI и изолирует секрет регистрации."""
    site = _site("ENROLL")
    assert "client_auth" not in site and "protocols tls1.3" in site
    assert "app-server" not in site and "/user/" not in site
    assert "PROXY_APP_SECRET" not in site and "PROXY_USER_SECRET" not in site
    assert 'method POST\n        expression `{http.request.orig_uri} in ["/enroll/v1/start", "/enroll/v1/verify", ' \
           '"/enroll/v1/complete", "/enroll/v1/recover"]`' in site
    assert 'method GET\n        expression `{http.request.orig_uri} in ["/.well-known/assetlinks.json", ' \
           '"/.well-known/apple-app-site-association"]`' in site
    assert site.count("reverse_proxy ") == site.count("reverse_proxy user-edge:8080") == 2
    assert site.count("PROXY_ENROLL_SECRET") == 1
    assert site.index("max_size 64KB") < site.index("handle @enroll") < site.index("PROXY_ENROLL_SECRET")
    assert site.index("PROXY_ENROLL_SECRET") < site.index("handle @association")
    for name in ("USER", "ENROLL", "ADMIN"):
        block = _site(name)
        assert "{http.request.host} != {http.request.tls.server_name}" in block
        for field in ("X-Client-Cert-*", "X-Proxy-Secret", "X-Owner-ID", "X-Subject", "X-User-ID"):
            assert block.index(f"request_header -{field}") < block.index("reverse_proxy ")


def test_edge_has_authenticated_catch_all_and_trusted_enrollment_ip() -> None:
    """Не оставляет неописанным SNI и не принимает IP из клиентских заголовков."""
    config = (CADDY / "Caddyfile.app").read_text(encoding="utf-8")
    assert "10.90.10.10:443" in config and "10.90.10.10:80" in config
    catch_all = config[config.index("10.90.10.10:443"):config.index("# Локальный healthcheck")]
    assert "protocols tls1.3" in catch_all and "mode require_and_verify" in catch_all
    assert catch_all.count("pem_file ") == 2
    enrollment = _site("ENROLL")
    assert "request_header -X-Real-IP" in enrollment
    assert "request_header -X-Forwarded-For" in enrollment
    assert enrollment.count("header_up X-Real-IP {remote_host}") == 2
    assert enrollment.count("header_up X-Forwarded-For {remote_host}") == 2
    assert enrollment.count("response_header_timeout 20s") == 2
