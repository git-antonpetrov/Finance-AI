from pathlib import Path
import json
import os
import re
import shutil
import subprocess

import pytest
import yaml

from scripts.deploy.setup_env import setup_vps
from src.connectors.browser.banks import ORIGINS


def test_provider_driver_isolation() -> None:
    """Проверяет изоляцию сокетов, каталогов, сетей и учётных данных поставщиков."""
    services = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))["services"]
    providers = {"digital_demo": "sandbox", "tinvest_mcp": "mcp", **dict.fromkeys(ORIGINS, "browser")}
    for provider, kind in providers.items():
        name = provider.replace("_", "-") + "-driver"
        driver = services[name]
        env = dict(item.split("=", 1) for item in driver["environment"])
        assert env["CONNECTOR_KIND"] == provider
        assert env["CONNECTOR_SOCKET"] == f"/app/drivers/{provider}.sock"
        assert env["CONNECTOR_CATALOG"] == "/app/catalog/catalog.json"
        assert env["AGENT_RUNTIME_CONNECTOR_KEY"] == "${AGENT_RUNTIME_CONNECTOR_KEY:-}"
        assert driver["read_only"] and driver["user"] == "10001:10001"
        assert driver["cap_drop"] == ["ALL"] and "no-new-privileges:true" in driver["security_opt"]
        assert not any(driver.get(key) for key in ("cap_add", "privileged", "ports", "devices"))
        if kind != "browser":
            assert f"connector_{kind}_drivers:/app/drivers" in driver["volumes"]
        assert f"./.secrets/connectors/{kind}:/app/catalog:ro" in driver["volumes"]
        if kind == "sandbox":
            assert driver["profiles"] == ["connectors"] and driver["network_mode"] == "none"
            assert driver["command"] == ["python", "-m", "src.connectors.sandbox.driver"]
            continue
        assert driver["profiles"] and "connectors" not in driver["profiles"]
        assert driver["networks"] == [f"{provider}_net"]
        assert [n for n, svc in services.items() if f"{provider}_net" in svc.get("networks", [])] == [name]
        if kind == "mcp":
            assert driver["command"] == ["python", "-m", "src.connectors.mcp.tinvest_driver"]
            assert env["TINVEST_TOKEN_DIR"] == "/app/tokens"
            assert env["TINVEST_CA_FILE"] == "${TINVEST_CA_FILE:-}"
            private = [".secrets/tinvest/tokens:/app/tokens:ro", ".secrets/tinvest/ca:/app/ca:ro"]
        else:
            assert driver["command"] == ["python", "-m", "src.connectors.browser.bank_driver", provider]
            assert env["BROWSER_PROFILE_DIR"] == "/app/profiles"
            assert env["BROWSER_KEY_FILE"] == "/app/keys/profile.key"
            assert "seccomp=./src/connectors/browser/seccomp.json" in driver["security_opt"]
            assert driver["ipc"] == "private" and driver["shm_size"] and driver["tmpfs"]
            assert driver["mem_limit"] and driver["cpus"] and driver["pids_limit"]
            private = [
                f".secrets/banks/{provider}/profiles:/app/profiles",
                f".secrets/banks/{provider}/keys:/app/keys:ro",
            ]
        for mount in private:
            assert "./" + mount in driver["volumes"]
            source = mount.split(":")[0]
            assert [n for n, svc in services.items() if source in str(svc.get("volumes", []))] == [name]


def test_bank_socket_volumes() -> None:
    """Проверяет всех владельцев и читателей томов при одновременном запуске четырёх банков."""
    config = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    services = config["services"]
    for provider in ORIGINS:
        name = provider.replace("_", "-") + "-driver"
        volume = f"{provider}_driver_socket"
        assert volume in config["volumes"]
        mounts = sorted(
            (service, mount) for service, spec in services.items()
            for mount in spec.get("volumes", [])
            if (mount.split(":")[0] if isinstance(mount, str) else mount.get("source")) == volume
        )
        assert mounts == sorted([
            (name, f"{volume}:/app/drivers"),
            ("connector-browser", f"{volume}:/app/{provider}:ro"),
        ])
        assert set(services[name]["volumes"]) == {
            f"{volume}:/app/drivers",
            "./.secrets/connectors/browser:/app/catalog:ro",
            f"./.secrets/banks/{provider}/profiles:/app/profiles",
            f"./.secrets/banks/{provider}/keys:/app/keys:ro",
        }


def test_browser_security_settings() -> None:
    """Сверяет адреса банков и разрешения пространства имён Chromium."""
    example = Path(".env.example").read_text(encoding="utf-8").splitlines()
    setting = next(line for line in example if line.startswith("CONNECTOR_BROWSER_ORIGINS="))
    assert json.loads(setting.split("=", 1)[1].strip("'")) == ORIGINS
    profile = json.loads(Path("src/connectors/browser/seccomp.json").read_text(encoding="utf-8"))
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    allowed = {
        syscall
        for rule in profile["syscalls"]
        if rule["action"] == "SCMP_ACT_ALLOW" and not rule.get("includes") and not rule.get("args")
        for syscall in rule["names"]
    }
    assert {"clone", "unshare", "setns", "chroot"} <= allowed
    assert allowed.isdisjoint({"mount", "bpf", "init_module"})


def test_knowledge_driver_isolation() -> None:
    """Сверяет отдельные сети, сокеты и ключи двух драйверов знаний."""
    config = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    services = config["services"]
    assert config["networks"]["connectors_net"]["internal"]
    assert services["connector-api"]["network_mode"] == "none"
    assert services["rag-connector"]["networks"] == ["connectors_net"]
    assert services["tavily-driver"]["networks"] == ["tavily_net"]
    for name, service in services.items():
        volumes = service.get("volumes", [])
        assert ("connectors_net" in service.get("networks", [])) == (name in {"caddy-rag", "rag-connector"})
        assert ("tavily_net" in service.get("networks", [])) == (name == "tavily-driver")
        assert ("TAVILY_API_KEY" in str(service.get("environment", []))) == (name == "tavily-driver")
        assert any(str(v).startswith("rag_driver_certs:") for v in volumes) == (name in {"root-ca", "rag-connector"})
        for provider, svc_name in (("rag", "rag-connector"), ("tavily", "tavily-driver")):
            mounted = any(str(v).startswith(f"{provider}_driver_socket:") for v in volumes)
            assert mounted == (name in {"connector-api", svc_name})


def test_document_worker_isolation() -> None:
    """Ограничивает воркер внутренней сетью, собственными ролями, памятью и временным диском."""
    root = Path(__file__).resolve().parents[2]
    services = yaml.safe_load((root / "docker-compose.yml").read_text("utf-8"))["services"]
    worker = services["document-worker"]
    assert worker["container_name"] == "document-worker"
    assert worker["networks"] == ["data_net"]
    assert worker["read_only"] and worker["cap_drop"] == ["ALL"]
    assert worker["user"] == "10001:10001" and "ports" not in worker
    assert all(volume.endswith(":ro") for volume in worker["volumes"])
    tmpfs = worker["tmpfs"][0]
    assert "size=1g" in tmpfs
    assert all(flag in tmpfs for flag in ("noexec", "nosuid", "nodev"))
    assert "healthcheck" in worker and "/tmp/registry" in " ".join(worker["healthcheck"]["test"])
    assert worker["mem_limit"] == worker["memswap_limit"] == "8704m"
    assert worker["cpus"] == 2.5
    env = dict(item.split("=", 1) for item in worker["environment"])
    assert env["PYTHONUNBUFFERED"] == "1"
    assert env["POSTGRES_USER"] == "document_app"
    assert env["MINIO_ACCESS_KEY"] == "document-worker"
    assert env["DOCUMENT_MIN_FREE_BYTES"] == "268435456"
    assert "DOCUMENT_MIN_MEMORY_BYTES" not in env
    assert "DOCUMENT_HOST_RESERVE_BYTES" not in env
    assert "REDIS_DOCUMENT_PASSWORD" in env["REDIS_PASSWORD"]
    assert not {"GOOGLE_APPLICATION_CREDENTIALS", "CHROMA_AUTH_TOKEN", "MINIO_ROOT_PASSWORD"}.intersection(env)
    assert "user document_app reset on #%s ~document_jobs -@all" in services["redis"]["command"][-1]


def test_storage_services_and_application_roles() -> None:
    """Проверяет изоляцию хранилищ и передачу только собственных паролей прикладным ролям."""
    root = Path(__file__).resolve().parents[2]
    compose = yaml.safe_load((root / "docker-compose.yml").read_text("utf-8"))
    services = compose["services"]
    retired = {"bank-worker", "digital-worker", "invest-worker", "simulation-api", "simulations-seeder"}
    assert retired.isdisjoint(services)
    assert "simulation_net" not in compose["networks"]
    postgres = services["postgres-db"]
    assert postgres["networks"] == ["data_net", "runtime_pg_net", "user_pg_net"]
    assert postgres["environment"]["POSTGRES_DB"] == "admin_db"
    assert "./src/agent_runtime/storage/migrations:/runtime-migrations:ro" in postgres["volumes"]
    assert any((root / "src/agent_runtime/storage/migrations").glob("*.sql"))
    assert "./src/infra/storage/postgres/document_registry.sql:/docker-entrypoint-initdb.d/document_registry.sql.inc:ro" in (
        postgres["volumes"]
    )
    assert services["chromadb"]["volumes"] == ["chroma_data:/data"]
    for setting in (
        "log_min_error_statement=panic", "log_statement=none",
        "log_parameter_max_length_on_error=0", "log_error_verbosity=terse",
    ):
        assert setting in postgres["command"]
    assert all(
        "RUNTIME_DB_PASSWORD" not in str(svc.get("environment"))
        for name, svc in services.items() if name not in {"postgres-db", "agent-runtime"}
    )
    assert compose["networks"]["runtime_pg_net"]["internal"] is True
    assert compose["networks"]["runtime_pg_net"]["ipam"]["config"] == [{"subnet": "10.90.50.0/24"}]
    assert {name for name, svc in services.items() if "runtime_pg_net" in svc.get("networks", [])} == {
        "postgres-db", "agent-runtime"
    }
    for service in ("minio", "redis", "chromadb", "pgadmin"):
        assert services[service]["networks"] == ["data_net"]
    for name, role, password in (
        ("app-server", "admin_app", "ADMIN_DB_PASSWORD"),
        ("rag-api", "rag_api_app", "RAG_API_DB_PASSWORD"),
        ("vector-worker", "vector_app", "VECTOR_DB_PASSWORD"),
    ):
        env = dict(item.split("=", 1) for item in services[name]["environment"])
        assert env["POSTGRES_USER"] == role
        assert env["POSTGRES_DB"] == "admin_db"
        assert "RUNTIME_DB_PASSWORD" not in str(env)
        assert env["POSTGRES_PASSWORD"] == "${" + password + ":?" + password + " is required}"
        assert {"MINIO_KMS_SECRET_KEY", "ROOT_CA_PASSPHRASE", "POSTGRES_SUPERUSER"}.isdisjoint(env)
        assert "env_file" not in services[name]
        assert env["POSTGRES_SSLMODE"] == "verify-full"
        if name == "vector-worker":
            assert not any(key.startswith("REDIS_") for key in env)
            assert "redis" not in services[name]["depends_on"]
        else:
            assert env["REDIS_SSL"] == "true"
        if name == "rag-api":
            assert not any(key.startswith("MINIO_") for key in env)
            assert "minio" not in services[name]["depends_on"]
            assert env["REDIS_PASSWORD"] == "${REDIS_RAG_PASSWORD:?REDIS_RAG_PASSWORD is required}"
        else:
            assert env["MINIO_SECURE"] == env["MINIO_SSE_ENABLED"] == "true"
    assert services["rag-api"]["depends_on"]["app-server"]["condition"] == "service_healthy"
    assert services["rag-api"]["depends_on"]["redis"]["condition"] == "service_healthy"
    assert services["rag-api"]["restart"] == "unless-stopped"
    assert services["vector-worker"]["depends_on"]["app-server"]["condition"] == "service_healthy"
    assert "agent_runtime_certs:/legacy-runtime:ro" in services["root-ca"]["volumes"]
    for name, service in services.items():
        if name != "root-ca":
            assert not any(v.startswith("agent_runtime_certs:") for v in service.get("volumes", []))
    assert "agent_runtime_rag_certs:/app/certs:ro" in services["agent-runtime"]["volumes"]


def test_rag_redis_acl() -> None:
    """Проверяет раздельные разрешения Redis для отзывов, nonce и отчёта ядра."""
    services = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))["services"]
    command = services["redis"]["command"][-1]
    acl = command.split("user rag_api_app ", 1)[1].split(r"\n", 1)[0]
    assert acl == (
        "reset on #%s -@all +ping (+exists ~revoked:cert:* ~revoked:agent:*) (+set ~admin:nonce:rag:*) "
        "(+setex ~rag:runtime-report) (+subscribe &security:revocations)"
    )
    assert {name for name, svc in services.items() if "REDIS_RAG_PASSWORD" in str(svc.get("environment"))} == {
        "redis", "rag-api",
    }


def test_docker_compose_zero_trust_in_transit_encryption():
    """
    Проверяет, что docker-compose.yml полностью сконфигурирован под Zero-Trust:
    1. postgres-db запускается с ssl=on и примонтированными сертификатами;
    2. redis запускается с --tls-port 6379, --port 0 и сертификатами;
    3. minio монтирует certs/minio в /root/.minio/certs;
    4. app-server, vector-worker монтируют /certs и имеют включенный TLS.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]

    # 1. PostgreSQL
    pg = services["postgres-db"]
    pg_command = pg.get("command", "")
    if isinstance(pg_command, list):
        pg_command = " ".join(str(part) for part in pg_command)
    assert "ssl=on" in pg_command
    assert "ssl_cert_file=/certs/postgres.crt" in pg_command
    assert "postgres-wrapper.sh" in " ".join(pg.get("entrypoint", []))
    assert any("postgres_certs:/certs:ro" in v or "certs_data:/certs:ro" in v for v in pg.get("volumes", []))

    # 2. Redis
    redis_svc = services["redis"]
    redis_cmd = " ".join(redis_svc["command"])
    assert "--tls-port 6379" in redis_cmd
    assert "--tls-protocols TLSv1.3" in redis_cmd
    assert "--port 0" in redis_cmd
    assert "user vector_app reset on" not in redis_cmd
    assert "--requirepass" not in redis_cmd
    assert "--tls-cert-file /certs/redis.crt" in redis_cmd
    assert any("redis_certs:/certs:ro" in v or "certs_data:/certs:ro" in v for v in redis_svc.get("volumes", []))

    # 3. MinIO
    minio_svc = services["minio"]
    assert any("minio_certs:/certs:ro" in v or "certs_data:/certs:ro" in v for v in minio_svc.get("volumes", []))
    assert "--certs-dir /certs/minio" in minio_svc.get("command", "")

    # 4. Клиентские сервисы с изолированными томами PKI (SEC-02)
    admin_vols = services["app-server"].get("volumes", [])
    assert any("admin_certs:/certs:ro" in v for v in admin_vols), "app-server должен монтировать admin_certs:/certs:ro"

    assert "CRL_PATH=/certs/ca.crl" in services["app-server"].get("environment", [])

    assert "ca_public:/certs:ro" in services["vector-worker"]["volumes"]
    assert "rag_api_certs:/certs:ro" in services["rag-api"]["volumes"]


def test_docker_compose_root_ca_service_and_pki_network():
    """
    Проверяет сервис root-ca в docker-compose.yml:
    - Сборка на базе src/pki/Dockerfile;
    - Изоляция в подсети pki_net;
    - Монтирование тома root_ca_data:/data/ca и certs_data:/shared_certs;
    - restart: 'no' (разовая инициализация при bootstrap).
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    assert "root-ca" in services, "Сервис root-ca должен быть объявлен в docker-compose.yml"

    ca_svc = services["root-ca"]
    assert ca_svc.get("build", {}).get("dockerfile") == "src/pki/Dockerfile"
    assert ca_svc.get("container_name") == "root-ca-service"
    assert ca_svc.get("restart") == "no"
    assert ca_svc.get("networks") == ["pki_net"]

    vols = ca_svc.get("volumes", [])
    assert "root_ca_data:/data/ca" in vols
    assert "certs_data:/shared_certs" in vols
    assert "certs_data" in compose_data.get("volumes", {})


def test_docker_compose_isolated_networks():
    """Проверяет изоляцию хранилищ, центра сертификации и выхода ядра к Vertex AI."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    networks = compose_data.get("networks", {})
    required_nets = {
        "pki_net",
        "edge_net",
        "admin_net",
        "data_net",
        "agent_runtime_net",
        "connectors_net",
        "rag_api_net",
        "runtime_pg_net",
        "vertex_net",
    }
    for net_name in required_nets:
        assert net_name in networks, f"Сеть {net_name} отсутствует в docker-compose.yml"

    # Проверка флагов internal: true
    assert networks["pki_net"].get("internal") is True, "pki_net должна быть строго изолирована (internal: true)"
    assert networks["admin_net"].get("internal") is True, "admin_net должна быть строго изолирована (internal: true)"
    assert networks["data_net"].get("internal") is True, "data_net должна быть строго изолирована (internal: true)"
    assert networks["agent_runtime_net"]["internal"] is True
    assert networks["connectors_net"]["internal"] is True
    assert networks["rag_api_net"]["internal"] is True

    # Проверка изоляции Root CA и сети agent_runtime_net
    services = compose_data["services"]
    runtime_net_services = []
    rag_api_net_services = []
    for svc_name, svc_conf in services.items():
        svc_nets = svc_conf.get("networks", [])
        if isinstance(svc_nets, dict):
            svc_nets = list(svc_nets.keys())
        if svc_name == "root-ca":
            assert "pki_net" in svc_nets
        else:
            assert "pki_net" not in svc_nets, f"Сервис {svc_name} не должен иметь доступа к изолированной сети pki_net"
        if "agent_runtime_net" in svc_nets:
            runtime_net_services.append(svc_name)
        if "rag_api_net" in svc_nets:
            rag_api_net_services.append(svc_name)

    assert sorted(runtime_net_services) == ["agent-runtime", "caddy-rag", "vertex-egress"]
    assert sorted(rag_api_net_services) == ["caddy-rag", "rag-api"]
    assert sorted(k for k, v in services.items() if "vertex_net" in v.get("networks", [])) == (
        ["rag-api", "vector-worker", "vertex-egress"]
    )
    gateway = services["vertex-egress"]
    assert set(gateway["networks"]) == {"vertex_net", "agent_runtime_net"}
    assert not gateway.get("ports") and not gateway.get("env_file")
    assert set(gateway["environment"]) == {"VERTEX_LOCATION"}
    assert gateway["volumes"] == ["./src/infra/vertex_egress/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro"]
    assert gateway["read_only"] and gateway["cap_drop"] == ["ALL"]
    assert not gateway.get("privileged")
    runtime = services["agent-runtime"]
    assert all(networks[net]["internal"] for net in runtime["networks"])
    assert runtime["depends_on"]["vertex-egress"]["condition"] == "service_healthy"
    assert set(runtime["extra_hosts"]) == {
        "oauth2.googleapis.com=10.90.40.20",
        "aiplatform.googleapis.com=10.90.40.20",
        "${VERTEX_LOCATION:-global}-aiplatform.googleapis.com=10.90.40.20",
    }


def test_docker_compose_caddy_and_volumes_configuration():
    """
    Проверяет конфигурацию шлюзов caddy-app и caddy-rag и персистентных томов:
    - caddy-app зависит от app-server и root-ca, подключён к edge_net, admin_net и user_net;
    - caddy-rag зависит от rag-api и root-ca, подключён к agent_runtime_net, connectors_net и rag_api_net;
    - Наличие персистентных томов и выделенных сертификатных томов.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    assert "caddy" not in services

    caddy_app = services["caddy-app"]
    app_deps = list(caddy_app.get("depends_on", {}).keys())
    assert "app-server" in app_deps
    assert "root-ca" in app_deps

    caddy_app_nets = list(caddy_app.get("networks", {}).keys())
    assert set(caddy_app_nets) == {"edge_net", "admin_net", "user_net"}

    caddy_rag = services["caddy-rag"]
    rag_deps = list(caddy_rag.get("depends_on", {}).keys())
    assert "rag-api" in rag_deps
    assert "root-ca" in rag_deps

    caddy_rag_nets = list(caddy_rag.get("networks", {}).keys())
    assert set(caddy_rag_nets) == {"agent_runtime_net", "connectors_net", "rag_api_net"}

    # Проверяем, что edge_net не имеет никаких других сервисов, кроме caddy-app
    for s_name, s_conf in services.items():
        s_nets = s_conf.get("networks", [])
        if isinstance(s_nets, dict):
            s_nets = list(s_nets.keys())
        if s_name == "caddy-app":
            assert "edge_net" in s_nets
        else:
            assert "edge_net" not in s_nets, f"Сервис {s_name} не должен быть в публичной edge_net"

    vols = compose_data.get("volumes", {})
    for vol in [
        "root_ca_data", "postgres_data", "redis_data", "chroma_data", "minio_data",
        "caddy_data", "caddy_config", "caddy_rag_data", "caddy_rag_config",
        "ca_public", "admin_certs", "caddy_internal_certs", "agent_runtime_certs", "agent_runtime_data",
    ]:
        assert vol in vols, f"Том {vol} должен быть объявлен в volumes"


def test_user_services_share_only_dedicated_networks() -> None:
    """Проверяет связность пользовательского контура и отсутствие лишних сетей, портов и прав."""
    compose = yaml.safe_load((Path(__file__).resolve().parents[2] / "docker-compose.yml").read_text(encoding="utf-8"))
    services, networks = compose["services"], compose["networks"]
    members = {
        network: {name for name, service in services.items() if network in service.get("networks", ())}
        for network in ("user_net", "user_pg_net")
    }
    assert members == {"user_net": {"caddy-app", "user-edge"}, "user_pg_net": {"postgres-db", "user-server"}}
    assert all(networks[name]["internal"] for name in members)
    assert services["user-edge"]["networks"] == ["user_net"]
    assert services["user-server"]["networks"] == ["user_pg_net"]
    for name in ("user-edge", "user-server"):
        service = services[name]
        assert service["profiles"] == ["user"] and not service.get("ports")
        assert service["read_only"] and service["cap_drop"] == ["ALL"] and service["user"] == "10001:10001"
    # Без кавычек YAML делит параметры по запятым, и Docker отклоняет контейнер.
    mount, = services["user-server"]["tmpfs"]
    assert mount.startswith("/tmp:") and "noexec" in mount and "mode=700" in mount
    assert {"user_server_keys:/app/keys:ro", "user_state:/app/state:ro"} <= set(services["user-server"]["volumes"])
    probe = services["user-server"]["healthcheck"]["test"][-1]
    for path in ("user-mobile/mobile", "user-issue/issue", "user-check/check", "run/runtime", "user-delivery/delivery"):
        assert f"test -S /app/{path}.sock" in probe
    probe = services["user-edge"]["healthcheck"]["test"][-1]
    assert "('127.0.0.1', 8080)" in probe and "/app/user-mobile/mobile.sock" in probe
    compile(probe, "healthcheck", "exec")


def test_declared_volumes_are_mounted_once_per_service() -> None:
    """Проверяет отсутствие неиспользуемых томов и повторного монтирования тома в одном сервисе."""
    compose = yaml.safe_load((Path(__file__).resolve().parents[2] / "docker-compose.yml").read_text(encoding="utf-8"))
    used = {
        name: [mount.split(":")[0] for mount in service.get("volumes", ()) if not mount.startswith((".", "$"))]
        for name, service in compose["services"].items()
    }
    assert set(compose["volumes"]) == {volume for volumes in used.values() for volume in volumes}
    assert len(used["caddy-app"]) == len(set(used["caddy-app"]))


@pytest.mark.parametrize("service", ["edge", "server"])
def test_user_build_context_is_an_allowlist(service: str) -> None:
    """Передаёт сборке только код сервиса, общие модули и список зависимостей."""
    path = Path(__file__).resolve().parents[2] / "src" / "user" / service / "Dockerfile.dockerignore"
    assert path.read_text(encoding="utf-8").splitlines() == [
        "**", "!src/common/**/*.py", "!src/user/__init__.py", f"!src/user/{service}/**/*.py",
        f"!src/user/{service}/requirements.txt", "**/__pycache__/",
    ]


def test_user_delivery_build_context_is_an_allowlist() -> None:
    """Передаёт сборке доставки только её код и список зависимостей."""
    path = Path(__file__).resolve().parents[2] / "src" / "user" / "delivery" / "Dockerfile.dockerignore"
    assert path.read_text(encoding="utf-8").splitlines() == [
        "**", "!src/user/__init__.py", "!src/user/delivery/**/*.py", "!src/user/delivery/requirements.txt",
        "**/__pycache__/",
    ]


def test_docker_compose_host_process_isolation_no_internal_ports():
    """
    Проверяет защиту от других процессов на хосте:
    Внутренние сервисы (postgres, redis, minio, chroma, app-server, rag-api, caddy-rag)
    НЕ должны пробрасывать порты на хост (ports:).
    Единственный сервис с портами на хост — caddy-app (80, 443).
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    for s_name, s_conf in services.items():
        ports = s_conf.get("ports", [])
        if s_name == "caddy-app":
            assert len(ports) > 0, "caddy-app должен иметь порты 80 и 443"
            assert "80:80" in ports
            assert "443:443" in ports
        else:
            assert len(ports) == 0, f"Уязвимость изоляции процессов: сервис {s_name} имеет проброшенные порты на хост: {ports}"


def test_docker_compose_root_ca_race_condition_protection():
    """
    Проверяет устранение гонок холодного старта:
    Все сервисы, использующие сертификаты PKI, должны дожидаться успешного завершения root-ca.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    dependent_on_ca = [
        "postgres-db", "redis", "minio", "app-server", "rag-api", "vector-worker",
        "caddy-app", "caddy-rag", "rag-connector", "agent-runtime",
    ]
    for s_name in dependent_on_ca:
        assert s_name in services, f"Сервис {s_name} отсутствует"
        deps = services[s_name].get("depends_on", {})
        assert isinstance(deps, dict), f"Сервис {s_name} должен использовать словарь depends_on с condition"
        assert "root-ca" in deps, f"Сервис {s_name} должен зависеть от root-ca"
        assert deps["root-ca"].get("condition") == "service_completed_successfully", (
            f"Сервис {s_name} должен ожидать condition: service_completed_successfully для root-ca"
        )


def test_env_example_pki_and_mtls_variables():
    """Проверяет наличие параметров центрального Root CA, mTLS и 2FA в .env.example."""
    env_example_path = Path(__file__).resolve().parents[2] / ".env.example"
    assert env_example_path.exists()

    with open(env_example_path, "r", encoding="utf-8") as f:
        env_content = f.read()

    assert "ROOT_CA_PASSPHRASE=" in env_content
    assert "FORCE_REGENERATE=" in env_content
    assert "ADMIN_DOMAIN=" in env_content
    assert "ADMIN_LOCAL_DOMAIN=" in env_content
    assert "CADDY_CLIENT_AUTH_MODE=require_and_verify" in env_content
    assert "REQUIRE_MTLS=true" in env_content
    assert "REQUIRE_2FA=true" in env_content


def test_docker_compose_admin_client_key_isolation():
    """
    SEC-02: Проверяет, что закрытый ключ супер-администратора (admin_client.key)
    НЕ монтируется в прикладные сервисы платформы.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    app_services = [
        "app-server", "rag-api", "vector-worker", "caddy-app", "caddy-rag", "agent-runtime",
    ]
    for s_name in app_services:
        vols = services[s_name].get("volumes", [])
        for v in vols:
            assert "admin_client_certs" not in v, f"Сервис {s_name} не должен монтировать закрытый ключ администратора!"
            assert "certs_data:/certs:ro" not in v, f"Сервис {s_name} не должен монтировать общий неразделенный том certs_data!"
            if s_name != "caddy-rag":
                assert "caddy_internal_certs" not in v
            if s_name != "agent-runtime":
                assert "agent_runtime_certs" not in v


def test_docker_compose_resource_limits_sec22():
    """
    SEC-22: Проверяет наличие лимитов ресурсов (mem_limit, cpus, pids_limit или deploy.resources.limits)
    для всех объявленных сервисов.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    for s_name, s_conf in services.items():
        has_direct_limits = "mem_limit" in s_conf and "cpus" in s_conf
        has_deploy_limits = False
        deploy = s_conf.get("deploy", {})
        if isinstance(deploy, dict):
            limits = deploy.get("resources", {}).get("limits", {})
            if "memory" in limits and "cpus" in limits:
                has_deploy_limits = True

        assert has_direct_limits or has_deploy_limits, (
            f"Сервис {s_name} должен иметь настроенные лимиты ресурсов (mem_limit, cpus или deploy.resources.limits)!"
        )


def test_vector_worker_does_not_receive_proxy_secret():
    """Проверяет, что vector-worker не получает PROXY_INTERNAL_SECRET через env_file."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        services = yaml.safe_load(f)["services"]

    worker = services["vector-worker"]
    assert "env_file" not in worker
    worker_env = worker["environment"]
    for forbidden in ("PROXY_INTERNAL_SECRET", "PROXY_APP_SECRET", "PROXY_RAG_SECRET"):
        assert not any(forbidden in item for item in worker_env)
    for required in (
        "MINIO_ACCESS_KEY=",
        "MINIO_SECRET_KEY=",
        "DATA_ENCRYPTION_KEY=",
        "VERTEX_PROJECT=",
    ):
        assert any(required in item for item in worker_env), required

    recipients = {
        "PROXY_APP_SECRET": {"app-server", "caddy-app"},
        "PROXY_RAG_SECRET": {"rag-api", "caddy-rag"},
        "PROXY_USER_SECRET": {"user-edge", "caddy-app"},
        "PROXY_ENROLL_SECRET": {"user-edge", "caddy-app"},
        "USER_SIGNER_SECRET": {"user-server", "user-signer"},
        "USER_DELIVERY_SECRET": {"user-server", "user-delivery"},
    }
    for service, spec in services.items():
        assert "env_file" not in spec
        env = spec.get("environment", {})
        entries = env.items() if isinstance(env, dict) else (item.split("=", 1) for item in env)
        received = {
            key: value
            for key, value in entries
            if key.startswith("PROXY_") or key in {"USER_SIGNER_SECRET", "USER_DELIVERY_SECRET"}
        }
        assert set(received) == {key for key, names in recipients.items() if service in names}, service
        for key, value in received.items():
            assert value.startswith("${" + key + ":"), service
        for key, names in recipients.items():
            assert (("${" + key + ":") in str(spec)) == (service in names)
    assert "rag_api_certs:/certs:ro" in services["rag-api"]["volumes"]
    admin_env = services["app-server"]["environment"]
    assert any("PROXY_APP_SECRET" in item for item in admin_env)
    assert "env_file" not in services["app-server"]

    rag_env = services["rag-api"]["environment"]
    assert any("PROXY_RAG_SECRET" in item for item in rag_env)
    assert "env_file" not in services["rag-api"]
    for forbidden in ("ADMIN_PASSWORD_HASH", "ADMIN_TOTP_SECRET", "JWT_PRIVATE_KEY", "ADMIN_DB_PASSWORD"):
        assert not any(forbidden in item for item in rag_env)


def test_caddy_mounts_platform_cert_on_docker_addresses():
    """Проверяет разделённые тома сертификатов и внутренние адреса caddy-app и caddy-rag."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    caddy_app = compose_data["services"]["caddy-app"]
    assert "./src/infra/caddy/Caddyfile.app:/etc/caddy/Caddyfile:ro" in caddy_app["volumes"]
    assert "edge_certs:/etc/caddy/edge:ro" in caddy_app["volumes"]
    assert not any("caddy_internal_certs" in item for item in caddy_app["volumes"])
    assert not any("admin_certs" in item or "admin_server.key" in item for item in caddy_app["volumes"])
    assert "ALL" in caddy_app.get("cap_drop", [])
    assert "NET_BIND_SERVICE" in caddy_app.get("cap_add", [])
    assert "no-new-privileges:true" in caddy_app.get("security_opt", [])
    assert "443:443" in caddy_app["ports"]
    assert "80:80" in caddy_app["ports"]
    for volume in caddy_app["volumes"]:
        assert "admin_client" not in volume
        assert "bank.key" not in volume

    assert caddy_app["networks"]["edge_net"]["ipv4_address"] == "10.90.10.10"
    assert caddy_app["networks"]["admin_net"]["ipv4_address"] == "10.90.20.10"
    assert caddy_app["networks"]["edge_net"]["gw_priority"] > caddy_app["networks"]["admin_net"]["gw_priority"]

    caddy_rag = compose_data["services"]["caddy-rag"]
    assert "./src/infra/caddy/Caddyfile.rag:/etc/caddy/Caddyfile:ro" in caddy_rag["volumes"]
    assert "caddy_internal_certs:/etc/caddy/internal:ro" in caddy_rag["volumes"]
    assert not any("edge_certs" in item or "admin_device_renewal" in item for item in caddy_rag["volumes"])
    assert not caddy_rag.get("ports")
    assert caddy_rag["networks"]["agent_runtime_net"]["ipv4_address"] == "10.90.40.10"
    assert caddy_rag["networks"]["connectors_net"]["ipv4_address"] == "10.90.60.10"
    assert caddy_rag["networks"]["rag_api_net"]["ipv4_address"] == "10.90.70.10"

    networks = compose_data["networks"]
    assert networks["edge_net"]["ipam"]["config"][0]["gateway"] == "10.90.10.1"
    assert networks["admin_net"]["ipam"]["config"][0]["gateway"] == "10.90.20.1"
    assert networks["agent_runtime_net"]["ipam"]["config"][0]["gateway"] == "10.90.40.1"
    assert networks["connectors_net"]["ipam"]["config"][0]["gateway"] == "10.90.60.1"
    assert networks["rag_api_net"]["ipam"]["config"][0]["gateway"] == "10.90.70.1"


def test_agent_runtime_starts_without_simulation_dependencies() -> None:
    """Проверяет, что даже косвенные зависимости ядра не запускают учебные финансовые сервисы."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    services = yaml.safe_load(compose_path.read_text(encoding="utf-8"))["services"]
    pending = ["agent-runtime"]
    seen: set[str] = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        pending.extend(services[name].get("depends_on", ()))
    assert seen.isdisjoint({"simulation-api", "simulations-seeder", "bank-worker", "invest-worker", "digital-worker"})


def test_agent_runtime_service_isolation_environment_and_db_sentinel():
    """Проверяет изоляцию agent-runtime, полный набор переменных, образ MinIO и sentinel postgres-db."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    compose_data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = compose_data["services"]

    runtime = services["agent-runtime"]
    assert runtime["build"]["dockerfile"] == "src/agent_runtime/Dockerfile"
    assert runtime["user"] == "10001:10001"
    assert runtime["read_only"] is True
    assert "ALL" in runtime["cap_drop"]
    assert "no-new-privileges:true" in runtime["security_opt"]
    assert "/tmp:rw,noexec,nosuid,size=64m" in runtime["tmpfs"]
    assert runtime["networks"] == ["agent_runtime_net", "runtime_pg_net"]
    assert runtime["depends_on"]["postgres-db"]["condition"] == "service_healthy"
    assert "env_file" not in runtime
    assert runtime["volumes"] == [
        "agent_runtime_data:/legacy-state:ro",
        "agent_runtime_socket:/app/run",
        "user_issue_socket:/app/user-issue:ro",
        "user_check_socket:/app/user-check:ro",
        "agent_runtime_jobs_key:/app/jobs-key",
        "connector_api_socket:/app/connectors/api:ro",
        "connector_mcp_socket:/app/connectors/mcp:ro",
        "connector_browser_socket:/app/connectors/browser:ro",
        "connector_sandbox_socket:/app/connectors/sandbox:ro",
        "agent_runtime_rag_certs:/app/certs:ro",
        "./data:/app/data:ro",
    ]
    assert "simulation-api" not in services
    assert runtime["depends_on"]["root-ca"]["condition"] == "service_completed_successfully"
    assert runtime["depends_on"]["caddy-rag"]["condition"] == "service_healthy"
    assert runtime["depends_on"]["rag-api"]["condition"] == "service_healthy"
    assert "simulation-api" not in runtime["depends_on"]

    assert not runtime.get("ports")
    assert runtime["healthcheck"]["test"] == ["CMD", "python", "/app/src/agent_runtime/api/healthcheck.py"]
    assert (compose_path.parent / runtime["healthcheck"]["test"][-1].removeprefix("/app/")).is_file()
    assert runtime["stop_grace_period"] == "30s"
    runtime_env = runtime["environment"]
    for param in ("PROXY_INTERNAL_SECRET", "AGENT_RUNTIME_STATE_DB", "ADMIN_DB_PASSWORD", "VECTOR_DB_PASSWORD"):
        assert not any(param in item for item in runtime_env)
    expected_prefixes = (
        "AGENT_RUNTIME_CLIENT_ID=",
        "AGENT_RUNTIME_ISSUER_KEY=",
        "AGENT_RUNTIME_CONNECTOR_KEY=",
        "AGENT_RUNTIME_CONNECTOR_DIR=/app/connectors",
        "AGENT_RUNTIME_CONNECTOR_WRITES=${AGENT_RUNTIME_CONNECTOR_WRITES:-false}",
        "AGENT_RUNTIME_JOBS_KEY_FILE=/app/jobs-key/jobs.key",
        "AGENT_RUNTIME_PRIVACY_KEY_FILE=/app/jobs-key/privacy.key",
        "AGENT_RUNTIME_SOCKET=/app/run/runtime.sock",
        "AGENT_RUNTIME_DB_HOST=postgres-db",
        "AGENT_RUNTIME_DB_PORT=5432",
        "AGENT_RUNTIME_DB_NAME=runtime_db",
        "AGENT_RUNTIME_DB_USER=runtime_app",
        "AGENT_RUNTIME_DB_PASSWORD=${RUNTIME_DB_PASSWORD:?RUNTIME_DB_PASSWORD is required}",
        "AGENT_RUNTIME_DB_CA=/app/certs/ca.crt",
        "AGENT_RUNTIME_LEGACY_STATE=/legacy-state/agent_runtime.db",
        "AGENT_RUNTIME_RAG_URL=",
        "AGENT_RUNTIME_RAG_CA=",
        "AGENT_RUNTIME_RAG_CLIENT_CERT=",
        "AGENT_RUNTIME_RAG_CLIENT_KEY=",
        "AGENT_RUNTIME_RAG_SERVER_CERT=",
        "GOOGLE_APPLICATION_CREDENTIALS=/app/data/gcp-service-account.json",
        "VERTEX_PROJECT=",
        "VERTEX_LOCATION=",
        "MAIN_MODEL_NAME=",
    )
    for prefix in expected_prefixes:
        assert any(item.startswith(prefix) for item in runtime_env), prefix

    assert "AGENT_RUNTIME_RAG_PROVIDER=${AGENT_RUNTIME_RAG_PROVIDER:-}" in runtime_env
    assert not any(
        item.startswith(("AGENT_RUNTIME_BANK_", "AGENT_RUNTIME_INVEST_", "AGENT_RUNTIME_DIGITAL_"))
        for item in runtime_env
    )

    pg_test = " ".join(str(part) for part in services["postgres-db"]["healthcheck"]["test"])
    assert "/var/run/postgresql/.app_roles_ready" in pg_test
    assert "PGSSLMODE=verify-full" in pg_test and "psql -h" in pg_test.replace("-X ", "")

    assert services["minio"]["image"] == "${MINIO_IMAGE:-elestio/minio:latest}"


def test_vertex_services_use_adc_and_public_tls_roots():
    """Проверяет read-only ADC и отсутствие переопределения публичного TLS для Vertex AI."""
    root = Path(__file__).resolve().parents[2]
    compose_data = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose_data["services"]
    networks = compose_data["networks"]
    template_variables = {
        line.partition("=")[0]
        for line in (root / ".env.example").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    }

    blocked_variables = {"SSL_CERT_FILE", "VERTEX_BASE_URL", "GATEWAY_SECRET"}
    assert blocked_variables.isdisjoint(template_variables)
    for service_name in ("rag-api", "vector-worker", "agent-runtime"):
        service = services[service_name]
        environment = set(service["environment"])
        env_keys = {item.partition("=")[0] for item in environment}
        assert blocked_variables.isdisjoint(env_keys), service_name
        assert "GOOGLE_APPLICATION_CREDENTIALS=/app/data/gcp-service-account.json" in environment
        assert "./data:/app/data:ro" in service["volumes"], service_name
        external = {name for name in service["networks"] if not networks[name].get("internal")}
        assert external == (set() if service_name == "agent-runtime" else {"vertex_net"})

    app_env_keys = {item.partition("=")[0] for item in services["app-server"]["environment"]}
    assert {
        "GOOGLE_APPLICATION_CREDENTIALS",
        "VERTEX_PROJECT",
        "VERTEX_LOCATION",
        "EMBEDDING_MODEL_NAME",
        "CHROMA_HOST",
        "CHROMA_PORT",
        "CHROMA_AUTH_TOKEN",
    }.isdisjoint(app_env_keys)
    assert "./data:/app/data:ro" not in services["app-server"]["volumes"]
    assert not networks["vertex_net"].get("internal", False)

    vector_env = services["vector-worker"]["environment"]
    assert "EMBEDDING_MODEL_NAME=${EMBEDDING_MODEL_NAME:-vertex_ai/gemini-embedding-2}" in vector_env
    runtime_env = services["agent-runtime"]["environment"]
    assert "MAIN_MODEL_NAME=${MAIN_MODEL_NAME:-vertex_ai/gemini-4-neon}" in runtime_env


def test_docker_compose_passes_admin_domains_and_cors_origins():
    """Проверяет передачу настраиваемых доменов в PKI, Caddy и API."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    services = yaml.safe_load(compose_path.read_text(encoding="utf-8"))["services"]

    for name in ("root-ca", "app-server", "caddy-app"):
        environment = services[name]["environment"]
        assert "ADMIN_DOMAIN=${ADMIN_DOMAIN:-admin.fin-ai-agent.ru}" in environment
        assert "ADMIN_LOCAL_DOMAIN=${ADMIN_LOCAL_DOMAIN:-admin.fin-ai-agent.local}" in environment
        if name == "app-server":
            assert "CORS_ALLOWED_ORIGINS=${CORS_ALLOWED_ORIGINS:-}" in environment


def test_env_example_has_no_duplicate_keys() -> None:
    """Проверяет отсутствие дублирующихся ключей и каноническую модель эмбеддингов в .env.example."""
    env_example = Path(__file__).resolve().parents[2] / ".env.example"
    content = env_example.read_text(encoding="utf-8")
    seen: dict[str, list[int]] = {}
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key = stripped.split("=", 1)[0].strip()
        seen.setdefault(key, []).append(line_no)

    duplicates = {key: lines for key, lines in seen.items() if len(lines) > 1}
    assert not duplicates, f"Обнаружены дублирующиеся ключи в .env.example: {duplicates}"
    assert "EMBEDDING_MODEL_NAME=vertex_ai/gemini-embedding-2" in content.splitlines()
    assert "EMBEDDING_MODEL_NAME=gemini-embedding-2" not in content.splitlines()
    for stage3_key in (
        "AGENT_RUNTIME_RAG_PROVIDER",
        "ADMIN_DB_PASSWORD", "VECTOR_DB_PASSWORD", "RAG_API_DB_PASSWORD",
        "PROXY_APP_SECRET", "PROXY_RAG_SECRET", "AGENT_RUNTIME_CONNECTOR_KEY",
    ):
        assert stage3_key in seen, f"Отсутствует ключ Stage 3: {stage3_key}"


def test_docker_compose_env_files_optional_without_physical_dotenv() -> None:
    """Проверяет отсутствие env_file и наличие всех обязательных ссылок в .env.example."""
    root = Path(__file__).resolve().parents[2]
    compose_text = (root / "docker-compose.yml").read_text(encoding="utf-8")
    compose_data = yaml.safe_load(compose_text)
    services = compose_data["services"]

    assert not any("env_file" in service for service in services.values())

    env_keys = {
        line.split("=", 1)[0].strip()
        for line in (root / ".env.example").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#") and "=" in line
    }
    required_refs = set(re.findall(r"\$\{([A-Z0-9_]+)(?::\?[^}]*)?\}", compose_text))
    missing = sorted(required_refs - env_keys)
    assert not missing, f"Переменные без значений по умолчанию отсутствуют в .env.example: {missing}"


def _resolve_compose_command() -> list[str] | None:
    """Возвращает доступную и рабочую команду Docker Compose либо None."""
    for candidate in (["docker", "compose"], ["docker-compose"]):
        if not shutil.which(candidate[0]):
            continue
        probe = subprocess.run([*candidate, "version"], capture_output=True, text=True, check=False)
        if probe.returncode == 0:
            return candidate
    return None


def test_docker_compose_cli_validates_without_physical_dotenv(tmp_path: Path) -> None:
    """Проверяет валидацию docker-compose.yml через CLI с --env-file .env.example при отсутствии .env."""
    compose_cmd = _resolve_compose_command()
    if compose_cmd is None:
        pytest.skip("Docker Compose CLI недоступен в текущей тестовой среде")

    root = Path(__file__).resolve().parents[2]
    shutil.copy2(root / "docker-compose.yml", tmp_path / "docker-compose.yml")
    shutil.copy2(root / ".env.example", tmp_path / ".env.example")
    assert not (tmp_path / ".env").exists()

    result = subprocess.run(
        [*compose_cmd, "--env-file", ".env.example", "config", "--quiet"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_compose_requires_chroma_auth_token() -> None:
    """Требует непустой CHROMA_AUTH_TOKEN у rag-api, chromadb и vector-worker."""
    root = Path(__file__).resolve().parents[2]
    compose_text = (root / "docker-compose.yml").read_text(encoding="utf-8")
    required = "${CHROMA_AUTH_TOKEN:?CHROMA_AUTH_TOKEN is required}"
    assert compose_text.count(required) == 3
    assert "CHROMA_AUTH_TOKEN=${CHROMA_AUTH_TOKEN:-}" not in compose_text
    services = yaml.safe_load(compose_text)["services"]
    rag_env = dict(item.split("=", 1) for item in services["rag-api"]["environment"])
    chroma_env = dict(item.split("=", 1) for item in services["chromadb"]["environment"])
    vector_env = dict(item.split("=", 1) for item in services["vector-worker"]["environment"])
    assert rag_env["CHROMA_AUTH_TOKEN"] == required
    assert chroma_env["CHROMA_SERVER_AUTHN_CREDENTIALS"] == required
    assert vector_env["CHROMA_AUTH_TOKEN"] == required

    compose_cmd = _resolve_compose_command()
    if compose_cmd is None:
        pytest.skip("Docker Compose CLI недоступен в текущей тестовой среде")
    env = os.environ.copy()
    env.pop("CHROMA_AUTH_TOKEN", None)
    result = subprocess.run(
        [*compose_cmd, "--env-file", str(root / ".env.example"), "-f", str(root / "docker-compose.yml"),
         "config", "--quiet"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
        env={**env, "CHROMA_AUTH_TOKEN": ""},
    )
    assert result.returncode != 0


def test_app_server_and_vector_worker_hardening_and_minio_least_privilege() -> None:
    """Проверяет hardening app-server и vector-worker, а также read-only права MinIO для vector-worker."""
    root = Path(__file__).resolve().parents[2]
    services = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))["services"]

    expected_limits = {
        "app-server": ("size=1024m", "2048m", "2048M"),
        "vector-worker": ("size=768m", "2048m", "2048M"),
    }
    for service_name, (tmp_size, mem_limit, deploy_mem) in expected_limits.items():
        service = services[service_name]
        assert service["user"] == "10001:10001"
        assert service["read_only"] is True
        assert service["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in service["security_opt"]
        assert service["mem_limit"] == mem_limit
        assert service["deploy"]["resources"]["limits"]["memory"] == deploy_mem
        tmpfs_entries = service["tmpfs"]
        tmp_mount = next((entry for entry in tmpfs_entries if entry.startswith("/tmp:")), None)
        assert tmp_mount is not None, f"{service_name} должен монтировать ограниченный tmpfs /tmp"
        assert all(flag in tmp_mount for flag in ("noexec", "nosuid", "nodev", tmp_size))

    vector = services["vector-worker"]
    assert any(entry.startswith("/run/vector-health:") for entry in vector["tmpfs"])
    assert vector["depends_on"]["document-storage-init"]["condition"] == "service_completed_successfully"
    vector_env = dict(item.split("=", 1) for item in vector["environment"])
    assert vector_env["PYTHONUNBUFFERED"] == "1"
    assert vector_env["MINIO_ACCESS_KEY"] == "vector-worker"
    assert vector_env["MINIO_SECRET_KEY"] == "${VECTOR_MINIO_PASSWORD:?VECTOR_MINIO_PASSWORD is required}"
    assert "${MINIO_SECRET_KEY}" not in vector_env["MINIO_SECRET_KEY"]

    storage_init = services["document-storage-init"]
    assert "./src/infra/storage/minio/vector-policy.json:/vector-policy.json:ro" in storage_init["volumes"]
    init_env = dict(item.split("=", 1) for item in storage_init["environment"])
    assert init_env["VECTOR_MINIO_PASSWORD"] == "${VECTOR_MINIO_PASSWORD:?VECTOR_MINIO_PASSWORD is required}"

    policy = json.loads((root / "src/infra/storage/minio/vector-policy.json").read_text(encoding="utf-8"))
    statements = policy["Statement"]
    bucket_stmt = next(s for s in statements if s["Resource"] == ["arn:aws:s3:::document-registry"])
    object_stmt = next(s for s in statements if s["Resource"] == ["arn:aws:s3:::document-registry/*"])
    assert set(bucket_stmt["Action"]) == {"s3:GetBucketLocation", "s3:ListBucket"}
    assert object_stmt["Action"] == ["s3:GetObject"]

    setup_bytes = (root / "src/infra/storage/minio/document-user.sh").read_bytes()
    assert b"\r\n" not in setup_bytes, "Shell-скрипт document-user.sh должен использовать окончания строк LF"
    setup_text = setup_bytes.decode("utf-8")
    assert 'test "$DOCUMENT_MINIO_PASSWORD" != "$VECTOR_MINIO_PASSWORD"' in setup_text
    assert "mc admin policy create storage vector-worker /vector-policy.json" in setup_text
    assert "mc admin user add storage vector-worker" in setup_text
    assert "mc admin policy attach storage vector-worker --user vector-worker" in setup_text



def test_user_signer_has_private_storage_and_restricted_socket() -> None:
    """Проверяет владельцев томов, отсутствие сети и зависимость запуска от подписанта."""
    services = yaml.safe_load((Path(__file__).resolve().parents[2] / "docker-compose.yml").read_bytes())["services"]
    signer = services["user-signer"]
    assert signer["profiles"] == ["user"] and signer["network_mode"] == "none"
    assert "networks" not in signer and "ports" not in signer
    assert signer["read_only"] and signer["user"] == "10001:10001" and signer["cap_drop"] == ["ALL"]
    assert signer["entrypoint"] == ["python", "user_device_issuer.py"]
    assert set(signer["volumes"]) == {
        "user_signer_data:/var/lib/user-signer", "user_signer_socket:/run/user-signer", "user_ca_public:/export/user-ca",
    }
    for volume, owners in {
        "user_signer_data": {"user-signer"},
        "user_signer_socket": {"user-signer", "user-server"},
        "user_ca_public": {"user-signer", "user-server", "caddy-app"},
        "user_enroll_socket": {"user-edge", "user-server"},
    }.items():
        mounts = {name: mount for name, spec in services.items() for mount in spec.get("volumes", [])
                  if isinstance(mount, str) and mount.startswith(volume + ":")}
        assert set(mounts) == owners
        for owner, mount in mounts.items():
            if owner != ("user-server" if volume == "user_enroll_socket" else "user-signer"):
                assert mount.endswith(":ro")
    assert services["user-server"]["depends_on"]["user-signer"] == {"condition": "service_healthy"}
    assert services["caddy-app"]["depends_on"]["user-signer"] == {"condition": "service_healthy", "required": False}


def test_user_delivery_has_private_storage_restricted_socket_and_egress() -> None:
    """Проверяет изоляцию доставки: свой том, сокет только с user-server и исходящая сеть."""
    compose = yaml.safe_load((Path(__file__).resolve().parents[2] / "docker-compose.yml").read_bytes())
    services, networks = compose["services"], compose["networks"]
    delivery = services["user-delivery"]
    assert delivery["profiles"] == ["user"] and delivery["networks"] == ["user_delivery_net"]
    assert "ports" not in delivery and not networks["user_delivery_net"].get("internal")
    assert delivery["read_only"] and delivery["user"] == "10001:10001" and delivery["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in delivery["security_opt"]
    assert delivery["environment"]["PYTHONDONTWRITEBYTECODE"] == "1"
    assert set(delivery["volumes"]) == {
        "user_delivery_data:/var/lib/user-delivery", "user_delivery_socket:/app/user-delivery",
    }
    forbidden_volumes = {
        "postgres_data", "redis_data", "minio_data", "root_ca_data", "certs_data", "user_signer_socket",
        "user_signer_data", "user_server_keys", "user_state", "agent_runtime_socket",
    }
    mounted = {mount.split(":")[0] for spec in (delivery,) for mount in spec.get("volumes", [])}
    assert mounted.isdisjoint(forbidden_volumes)
    env = delivery["environment"]
    assert "USER_DELIVERY_SECRET" in env and "USER_SIGNER_SECRET" not in env
    assert "USER_DB_PASSWORD" not in env and "POSTGRES_PASSWORD" not in env
    for volume, owners in {
        "user_delivery_data": {"user-delivery"},
        "user_delivery_socket": {"user-delivery", "user-server"},
    }.items():
        mounts = {name: mount for name, spec in services.items() for mount in spec.get("volumes", [])
                  if isinstance(mount, str) and mount.startswith(volume + ":")}
        assert set(mounts) == owners
        for owner, mount in mounts.items():
            if owner != "user-delivery":
                assert mount.endswith(":ro")
    members = {name for name, spec in services.items() if "user_delivery_net" in spec.get("networks", ())}
    assert members == {"user-delivery"}
    assert services["user-server"]["depends_on"]["user-delivery"] == {"condition": "service_healthy"}
    assert "user_delivery_socket:/app/user-delivery:ro" in services["user-server"]["volumes"]


@pytest.mark.parametrize("settings", [
    "ADMIN_LOCAL_DOMAIN=admin.example.org\nUSER_DOMAIN=ADMIN.EXAMPLE.ORG",
    "ADMIN_DOMAIN=admin.example.org\nENROLL_DOMAIN=admin.example.org",
    "USER_DOMAIN=user.example.org\nENROLL_DOMAIN=USER.example.org",
    "PROXY_ENROLL_SECRET=duplicate\nPROXY_USER_SECRET=duplicate",
    "PROXY_ENROLL_SECRET=duplicate\nUSER_SIGNER_SECRET=duplicate",
    "PROXY_ENROLL_SECRET=duplicate\nUSER_DELIVERY_SECRET=duplicate",
])
def test_setup_rejects_shared_mobile_authority(tmp_path: Path, settings: str) -> None:
    """Не сохраняет конфигурацию, смешивающую домены или полномочия сервисов."""
    path = tmp_path / ".env"
    path.write_text(settings, encoding="utf-8")
    with pytest.raises(ValueError, match="USER_DOMAIN|PROXY_ENROLL_SECRET"):
        setup_vps(str(tmp_path))
    assert path.read_text(encoding="utf-8") == settings


def _service_env(service: dict) -> dict[str, str]:
    """Приводит environment сервиса Compose к словарю строк."""
    env = service.get("environment", {})
    if isinstance(env, dict):
        return {str(key): str(value) for key, value in env.items()}
    return dict(item.split("=", 1) for item in env)


def test_user_association_and_webauthn_are_forwarded_to_single_consumers() -> None:
    """Передаёт DAL только в user-edge, а RP и origin WebAuthn только в user-server."""
    root = Path(__file__).resolve().parents[2]
    services = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    example = (root / ".env.example").read_text(encoding="utf-8")
    assert "USER_ASSOCIATION_ASSETLINKS=" in example
    assert "USER_WEBAUTHN_RP_ID=enroll.finance-ai.site" in example
    assert "USER_WEBAUTHN_ORIGINS=https://enroll.finance-ai.site" in example
    edge_env = _service_env(services["user-edge"])
    server_env = _service_env(services["user-server"])
    assert edge_env["USER_ASSOCIATION_ASSETLINKS"] == "${USER_ASSOCIATION_ASSETLINKS:-}"
    assert "USER_WEBAUTHN_RP_ID" not in edge_env and "USER_WEBAUTHN_ORIGINS" not in edge_env
    assert server_env["USER_WEBAUTHN_RP_ID"] == "${USER_WEBAUTHN_RP_ID:-${ENROLL_DOMAIN:-enroll.finance-ai.site}}"
    assert server_env["USER_WEBAUTHN_ORIGINS"] == (
        "${USER_WEBAUTHN_ORIGINS:-https://${ENROLL_DOMAIN:-enroll.finance-ai.site}}"
    )
    assert "USER_ASSOCIATION_ASSETLINKS" not in server_env
    for name, spec in services.items():
        blob = str(spec.get("environment", {}))
        if name != "user-edge":
            assert "USER_ASSOCIATION_ASSETLINKS" not in blob
        if name != "user-server":
            assert "USER_WEBAUTHN_RP_ID" not in blob and "USER_WEBAUTHN_ORIGINS" not in blob


def test_compose_preserves_compact_assetlinks_json(tmp_path: Path) -> None:
    """Проверяет, что компактный JSON DAL переживает dotenv и раскрытие Compose."""
    compose_cmd = _resolve_compose_command()
    if compose_cmd is None:
        pytest.skip("Docker Compose CLI недоступен в текущей тестовой среде")
    root = Path(__file__).resolve().parents[2]
    fingerprint = ":".join(["AB"] * 32)
    assetlinks = (
        '[{"relation":["delegate_permission/common.get_login_creds"],'
        '"target":{"namespace":"android_app","package_name":"org.financeai.client",'
        f'"sha256_cert_fingerprints":["{fingerprint}"]}}}}]'
    )
    env_text = (root / ".env.example").read_text(encoding="utf-8")
    env_text = env_text.replace("USER_ASSOCIATION_ASSETLINKS=\n", f"USER_ASSOCIATION_ASSETLINKS='{assetlinks}'\n")
    env_text = env_text.replace(
        "USER_WEBAUTHN_ORIGINS=https://enroll.finance-ai.site\n",
        "USER_WEBAUTHN_ORIGINS=https://enroll.finance-ai.site,android:apk-key-hash:"
        + ("A" * 43) + "\n",
    )
    (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    shutil.copy2(root / "docker-compose.yml", tmp_path / "docker-compose.yml")
    result = subprocess.run(
        [*compose_cmd, "--profile", "user", "config", "--format", "json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    rendered = json.loads(result.stdout)
    edge = rendered["services"]["user-edge"]["environment"]["USER_ASSOCIATION_ASSETLINKS"]
    server = rendered["services"]["user-server"]["environment"]
    assert json.loads(edge) == json.loads(assetlinks)
    assert server["USER_WEBAUTHN_RP_ID"] == "enroll.finance-ai.site"
    assert server["USER_WEBAUTHN_ORIGINS"].startswith("https://enroll.finance-ai.site,android:apk-key-hash:")
    assert "USER_ASSOCIATION_ASSETLINKS" not in rendered["services"]["user-server"]["environment"]
    assert "USER_WEBAUTHN_ORIGINS" not in rendered["services"]["user-edge"]["environment"]


def test_live_mount_matrix() -> None:
    """Проверяет границы приватных томов и единственного писателя для каждого сокета."""
    base = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf8"))["services"]
    overlay = yaml.safe_load(Path("docker-compose.live.yml").read_text(encoding="utf8"))
    services = overlay["services"]
    assert set(services) - set(base) == {"tinvest-token-writer", "provider-publisher"}
    assert "/app/live/" not in str(base)
    for name in ("user-edge", "user-server"):
        assert base[name]["environment"]["USER_LIVE_PROVIDERS"] == "${USER_LIVE_PROVIDERS:-false}"
    for name in ("tinvest-token-writer", "provider-publisher"):
        assert services[name]["read_only"] and services[name]["network_mode"] == "none"
        assert services[name]["healthcheck"]["test"] and not services[name].get("ports")
    for volume in overlay["volumes"]:
        peers = {name: mount.endswith(":ro") for name, spec in services.items()
                 for mount in spec.get("volumes", []) if isinstance(mount, str) and mount.startswith(volume + ":")}
        assert list(peers.values()).count(False) == 1
        if volume == "live_tinvest_mcp_probe":
            assert peers == {"tinvest-mcp-driver": False, "tinvest-token-writer": True}
        elif volume == "live_tinvest_mcp_check":
            assert peers == {"user-server": False, "tinvest-token-writer": True, "tinvest-mcp-driver": True}
        else:
            assert len(peers) == 2 and "user-server" in peers
    binds = {(name, m["target"]): m.get("read_only", False) for name, spec in services.items()
             for m in spec.get("volumes", []) if isinstance(m, dict)}
    assert binds == {
        ("tinvest-token-writer", "/app/tokens"): False,
        ("provider-publisher", "/app/publisher"): True,
        ("provider-publisher", "/app/publisher/state"): False,
        ("provider-publisher", "/app/catalog/browser"): False,
        ("provider-publisher", "/app/catalog/mcp"): False,
    }
