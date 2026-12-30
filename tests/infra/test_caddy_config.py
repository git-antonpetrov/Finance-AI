"""Проверяет раздельные границы публичного и системного шлюзов."""

from pathlib import Path

import pytest
import yaml


CADDY = Path(__file__).resolve().parents[2] / "src" / "infra" / "caddy"


@pytest.mark.parametrize("site", ["app", "rag"])
def test_proxy_contract(site: str) -> None:
    """Проверяет очистку подставленных заголовков перед передачей проверенных атрибутов."""
    content = (CADDY / f"Caddyfile.{site}").read_text(encoding="utf-8")
    assert "protocols tls1.3" in content and "tls1.2" not in content
    assert "client_auth" in content and "mode {$CADDY_CLIENT_AUTH_MODE:require_and_verify}" in content
    services = yaml.safe_load((CADDY.parents[2] / "docker-compose.yml").read_bytes())["services"]
    modes = [entry for entry in services[f"caddy-{site}"]["environment"] if entry.startswith("CADDY_CLIENT_AUTH_MODE=")]
    assert modes == ["CADDY_CLIENT_AUTH_MODE=require_and_verify"]
    assert "/etc/caddy/certs/ca.crt" in content
    assert "header_up -X-Client-Cert-*" not in content
    strip = content.index("request_header -X-Client-Cert-*")
    for field, value in {
        "Verify": "SUCCESS",
        "Subject": "{tls_client_subject}",
        "Issuer": "{tls_client_issuer}",
        "Serial": "{tls_client_serial}",
        "Fingerprint": "{tls_client_fingerprint}",
        "Der": "{tls_client_certificate_der_base64}",
    }.items():
        assert strip < content.index(f"header_up X-Client-Cert-{field} {value}")
    assert "PROXY_INTERNAL_SECRET" not in content
    assert content.index("request_header -X-Proxy-Secret") < content.index(f'header_up X-Proxy-Secret "{{$PROXY_{site.upper()}_SECRET}}"')
    assert content.count("reverse_proxy ") == 2 if site == "app" else content.count("reverse_proxy ") == 1
    for timeout in ("response_header_timeout", "read_timeout", "write_timeout"):
        assert f"{timeout} 180s" in content
    for header in ("Strict-Transport-Security", 'X-Content-Type-Options "nosniff"', 'X-Frame-Options "DENY"', "-Server"):
        assert header in content


def test_public_site_isolated_from_runtime() -> None:
    """Проверяет привязку публичного входа и отказ устаревшим клиентам."""
    content = (CADDY / "Caddyfile.app").read_text(encoding="utf-8")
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
    content = (CADDY / "Caddyfile.app").read_text(encoding="utf-8")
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
