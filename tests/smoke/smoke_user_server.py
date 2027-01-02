"""Проверяет пользовательский контур в Docker командой python tests/smoke/smoke_user_server.py.

Стенд собирается из штатного docker-compose.yml с готовыми образами. Подменяются три внешние
стороны: ответ модели, драйвер банка и app-server, который возвращает полученные заголовки.
Caddy, user-edge, user-server, user-signer, user-delivery, PostgreSQL, Gramine и шлюз коннектора
работают без изменений.
"""

from __future__ import annotations

from base64 import b64encode
from collections.abc import Iterator
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from typing import Any, NamedTuple
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import yaml

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.common.wire.connector import canonical_json  # noqa: E402
from tests.smoke.smoke_core import _HOST_KEYS  # noqa: E402
from tests.smoke.smoke_dynamic import _MODEL, public_key, publish_tools  # noqa: E402

_RUNTIME = "faa-runtime-smoke:local"
_IMAGES = {
    "root-ca": "faa-root-ca-smoke:local",
    "admin-device-renewal": "faa-root-ca-smoke:local",
    "user-signer": "faa-root-ca-smoke:local",
    "user-delivery": "faa-user-delivery:local",
    "user-server": "faa-user-server:local",
    "user-edge": "faa-user-edge:local",
    "connector-api": "faa-connector-smoke:local",
}
_SERVICES = (*_IMAGES, "postgres-db", "caddy-app", "agent-runtime")
_HOST = "admin.fin-ai-agent.local"
_ENROLL_HOST = "enroll.finance-ai.site"
_DAL_FINGERPRINT = ":".join(["AB"] * 32)
_DAL_DOCUMENT = (
    '[{"relation":["delegate_permission/common.get_login_creds"],'
    '"target":{"namespace":"android_app","package_name":"org.financeai.client",'
    f'"sha256_cert_fingerprints":["{_DAL_FINGERPRINT}"]}}}}]'
)
_USER_SERVICES = ("user-signer", "user-delivery", "user-server", "user-edge")
_PAGE = {"limit": 10, "cursor": None}
_PASSWORD = "smoke-password-" + secrets.token_hex(8)
_PLAN = {"goal_id": "goal-1", "plan_version": 1, "source_task": "task-1"}
_GRANT = {
    "action": "transfer_self", "agent_id": "bank", "instrument": "account", "payee": "self",
    "risk": "low", "currency": "RUB", "grant_id": "smoke-grant",
    "source": {"provider": "bank", "connection": "primary", "account": "a"},
    "destination": {"provider": "bank", "connection": "secondary", "account": "b"},
}

# Возвращает полученные заголовки, чтобы проверить их подмену на границе Caddy.
_ADMIN = """
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def reply(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        data = json.dumps({"path": self.path, "headers": [[k.lower(), v] for k, v in self.headers.items()]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    do_GET = do_POST = reply
    def log_message(self, *args):
        pass

ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
"""

# Записывает каждый вызов провайдера. Номер строки журнала равен числу фактических исполнений.
_DRIVER = """
import json, os, socketserver
from http.server import BaseHTTPRequestHandler

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with open("/tmp/events", "a") as events:
            print(self.path, call["mode"], call["client_id"], call["operation_id"], file=events)
        data = json.dumps({"operation_id": call["operation_id"], "status": "succeeded",
                           "data": {"message": "ok"}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *args):
        pass

open("/tmp/events", "w").close()
os.umask(0o177)
with socketserver.UnixStreamServer("/app/drivers/bank.sock", Handler) as server:
    server.serve_forever()
"""

# Отправляет запросы через TLS 1.3 с сертификатом устройства. Разрыв соединения отличает от HTTP-ответа.
_HTTP = """
import httpx, json, ssl, sys
out = []
for call in json.load(sys.stdin):
    context = ssl.create_default_context(cafile="/ca/ca.crt")
    if call["cert"]:
        context.load_cert_chain(*call["cert"])
    with httpx.Client(verify=context, trust_env=False, timeout=30) as client:
        try:
            reply = client.request(call["method"], call["url"], headers=call["headers"], content=call["body"].encode())
            out.append([reply.status_code, reply.text, dict(reply.headers)])
        except (httpx.RemoteProtocolError, httpx.ReadError, httpx.ConnectError) as error:
            out.append([0, type(error).__name__, {}])
print(json.dumps(out))
"""

_PORTS = """
import json, socket, sys
result = {}
for host, port in json.load(sys.stdin):
    try:
        socket.create_connection((host, port), timeout=2).close()
        state = "open"
    except socket.gaierror:
        state = "unknown"
    except OSError:
        state = "closed"
    result[f"{host}:{port}"] = state
print(json.dumps(result))
"""

# Встроенный DNS Docker слушает 127.0.0.11 в каждом контейнере и не относится к сервису.
_LISTENERS = """
from pathlib import Path
found = set()
for name in ("tcp", "tcp6"):
    for line in Path("/proc/net/" + name).read_text().splitlines()[1:]:
        fields = line.split()
        address, port = fields[1].split(":")
        if fields[3] == "0A" and address != "0B00007F":
            found.add(int(port, 16))
print(sorted(found))
"""

_PROVISION = """
import base64, json, os, sys
for path, value in json.load(sys.stdin).items():
    with open(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400), "wb") as target:
        target.write(base64.b64decode(value))
"""

# Ставит поручение в штатную очередь той же записью, что и расчёт цели. Исполняет его процесс Gramine.
_ENQUEUE = """
import json, sys
from contextlib import closing
from src.agent_runtime.jobs.proactive import DelegatedDispatch
from src.agent_runtime.jobs.scheduler import Scheduler
from src.agent_runtime.storage import postgres
dispatch = DelegatedDispatch(**json.load(sys.stdin))
path = postgres.state_locator()
with closing(postgres.open_postgres(path, require_entitlements=True)) as db, db:
    store = Scheduler(db, postgres.resolve_state_cipher(path))
    owner, task = dispatch.client_id, dispatch.operation_id
    db.execute(
        "INSERT INTO scheduled_tasks (client_id,task_id,dedup_key,status,due_at,payload) "
        "VALUES (%s,%s,%s,'queued',%s,%s)",
        (owner, task, f"dispatch:{dispatch.source_task}:{dispatch.source_fence}", store.now(),
         store.seal(owner, "scheduled_tasks", task, dispatch.model_dump())),
    )
    store.notify()
"""

# Получает доказательство через мост Gramine тем же клиентом, что и исполнитель ядра.
_PROOF = """
import json, sys
from src.agent_runtime.api.user_issuer import _exchange
from src.common.wire.user_issuer import Issue
print(json.dumps(_exchange(Issue.model_validate(json.load(sys.stdin)))))
"""

_CONNECTOR = """
import httpx, json, sys
reply = httpx.post("http://127.0.0.1:17001/v1/execute", json=json.load(sys.stdin), trust_env=False, timeout=20)
print(json.dumps([reply.status_code, reply.json()]))
"""


class Device(NamedTuple):
    """Связывает путь сертификата в клиентском контейнере с его публичным DER."""

    path: tuple[str, ...]
    der: bytes = b""

    @property
    def fingerprint(self) -> str:
        """Возвращает SHA-256 сертификата в формате команд оператора."""
        return hashlib.sha256(self.der).hexdigest()


_SERVICE_DEVICE = Device(("/service/rag_runtime.crt", "/service/rag_runtime.key"))


class UserStack:
    """Управляет одноразовым проектом Compose и освобождает только его ресурсы."""

    def __init__(self, root: Path) -> None:
        """Создаёт отдельные ключи каждого назначения и изолирует окружение от переменных хоста."""
        self.root = root
        self.project = "faa-user-" + uuid4().hex[:12]
        self.runtime_image = f"{self.project}-runtime:local"
        self.admin = Device(())
        self.headers: dict[str, str] = {}
        self.api, self.proof, self.catalog = (Ed25519PrivateKey.generate() for _ in range(3))
        self.proxy_secret = _strong_secret()
        self.enroll_secret = _strong_secret()
        self.signer_secret = _strong_secret()
        self.delivery_secret = _strong_secret()
        self.app_secret = _strong_secret()
        contour = (
            self.proxy_secret, self.enroll_secret, self.signer_secret, self.delivery_secret, self.app_secret,
        )
        assert len(set(contour)) == len(contour)
        self.env = {key: os.environ[key] for key in _HOST_KEYS if key in os.environ}
        passwords = ("POSTGRES", "RUNTIME_DB", "ADMIN_DB", "VECTOR_DB", "DOCUMENT_DB", "RAG_API_DB")
        self.env.update({f"{name}_PASSWORD": secrets.token_hex(24) for name in passwords})
        self.env.update(
            POSTGRES_USER="smoke_owner",
            ROOT_CA_PASSPHRASE=secrets.token_urlsafe(32),
            PROXY_APP_SECRET=self.app_secret,
            AGENT_RUNTIME_ISSUER_KEY=public_key(self.api),
            AGENT_RUNTIME_PROOF_KEY=public_key(self.proof),
            AGENT_RUNTIME_CONNECTOR_KEY=public_key(self.catalog),
            AGENT_RUNTIME_CONNECTOR_WRITES="true",
            VERTEX_PROJECT="test-local",
            MAIN_MODEL_NAME="vertex_ai/gemini-test",
        )

    def docker(self, *args: str, data: bytes | None = None, timeout: int = 120, check: bool = True) -> str:
        """Вызывает Docker без вывода окружения. Секреты передаются только через stdin или переменные."""
        result = subprocess.run(
            ["docker", *args], cwd=self.root, env=self.env, input=data,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        )
        if check and result.returncode:
            raise RuntimeError(f"docker {args[0]} завершился с кодом {result.returncode}: "
                               + result.stderr.decode("utf-8", "replace")[-2000:])
        return result.stdout.decode("utf-8").strip()

    def compose(self, *args: str, data: bytes | None = None, timeout: int = 120, check: bool = True) -> str:
        """Выполняет команду Compose только в проекте стенда."""
        return self.docker(
            "compose", "--progress", "quiet", "-p", self.project, *args, data=data, timeout=timeout, check=check,
        )

    def python(self, service: str, code: str, data: object = None, *options: str) -> str:
        """Исполняет проверочный код внутри работающего контейнера и передаёт данные через stdin."""
        return self.compose("exec", "-T", *options, service, "python", "-c", code, data=json.dumps(data).encode())

    def prepare(self) -> None:
        """Оставляет исследуемые сервисы штатной конфигурации и закрывает стенд от внешней сети."""
        endpoint = self.docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
        if not endpoint.startswith(("unix:///", "npipe:////./pipe/")):
            raise RuntimeError("Для проверки нужен локальный Docker Engine")
        shipped = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        published = {name: item["ports"] for name, item in shipped["services"].items() if item.get("ports")}
        assert published == {"caddy-app": ["80:80", "443:443"]}, published
        for name in _USER_SERVICES:
            assert shipped["services"][name]["profiles"] == ["user"]
        services = {name: shipped["services"][name] for name in _SERVICES}
        for folder in ("data", "catalog", "devices", "model"):
            (self.root / folder).mkdir()
            (self.root / folder).chmod(0o755)
        for name, service in services.items():
            for key in ("container_name", "ports", "build"):
                service.pop(key, None)
            if service.get("profiles") != ["user"]:
                service.pop("profiles", None)
            service["image"] = _IMAGES.get(name, service.get("image"))
            service["volumes"] = [self._mount(item) for item in service["volumes"]]
            service["security_opt"] = [
                item.replace("seccomp=./", f"seccomp={ROOT.as_posix()}/") for item in service.get("security_opt", [])
            ]
        runtime = services["agent-runtime"]
        runtime["image"] = self.runtime_image
        # RAG и Vertex не участвуют в сценарии. Их зависимости заменяет ответ модели из тестового слоя.
        runtime["depends_on"] = {key: runtime["depends_on"][key] for key in ("root-ca", "postgres-db")}
        services.update(self._fixtures())
        used = {name for service in services.values() for name in service.get("networks", ())}
        networks = {name: dict(shipped["networks"][name], internal=True) for name in sorted(used)}
        config = {"services": services, "networks": networks, "volumes": shipped["volumes"]}
        path = self.root / "docker-compose.yml"
        path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
        self.compose("--profile", "*", "config", "--quiet")

    def _mount(self, mount: str) -> str:
        """Переводит исходники на абсолютный путь, а данные и каталог во временный каталог стенда."""
        if mount == "./data:/app/data:ro":
            return mount
        if mount.startswith("./.secrets/connectors/api:"):
            return mount.replace("./.secrets/connectors/api", "./catalog")
        if mount.startswith("./src/"):
            return ROOT.as_posix() + mount[1:]
        if mount.startswith("."):
            raise RuntimeError("Точка монтирования находится за пределами стенда")
        return mount

    def _fixtures(self) -> dict[str, dict[str, Any]]:
        """Описывает двойника app-server, драйвер, клиента публичной сети и загрузчик ключей."""
        client = _IMAGES["user-server"]
        return {
            "app-server": {
                "image": client, "entrypoint": ["python", "-u", "-c", _ADMIN.replace("$", "$$")],
                "networks": ["admin_net"], "init": True,
                "healthcheck": {
                    "test": ["CMD", "python", "-c", "import urllib.request as r; r.urlopen('http://127.0.0.1:8000/')"],
                    "interval": "2s", "timeout": "3s", "retries": 15,
                },
            },
            "bank-driver": {
                "image": _IMAGES["connector-api"], "entrypoint": ["python", "-u", "-c", _DRIVER.replace("$", "$$")],
                "network_mode": "none", "init": True, "volumes": ["connector_api_drivers:/app/drivers"],
            },
            # Root нужен только для чтения выпущенных ключей с их исходными правами.
            "client": {
                "image": client, "entrypoint": ["python", "-c", "import signal; signal.pause()"], "user": "0:0",
                "init": True, "networks": ["edge_net"],
                "extra_hosts": [f"{_HOST}=10.90.10.10", f"{_ENROLL_HOST}=10.90.10.10"],
                "depends_on": {"root-ca": {"condition": "service_completed_successfully"}},
                "volumes": [
                    "ca_public:/ca:ro", "agent_runtime_rag_certs:/service:ro", "./devices:/devices:ro",
                ],
            },
            "provision": {
                "image": client, "profiles": ["setup"], "network_mode": "none",
                "entrypoint": ["python", "-c", _PROVISION],
                "volumes": ["user_server_keys:/app/keys", "user_state:/app/state"],
            },
        }

    def build(self) -> None:
        """Добавляет в проверенный образ ядра автономный ответ модели и обновляет манифест Gramine."""
        module = "src/agent_runtime/llm/vertex.py"
        folder = self.root / "model"
        source = (ROOT / module).read_text(encoding="utf-8")
        (folder / "vertex.py").write_text(source + "\n" + _MODEL, encoding="utf-8", newline="\n")
        (folder / "Dockerfile").write_text(
            f"FROM {_RUNTIME}\nUSER root\nCOPY vertex.py /app/{module}\nRUN chmod 644 /app/{module} && "
            "python -I -B /app/src/agent_runtime/enclave/build_manifest.py\nUSER 10001:10001\n",
            encoding="utf-8", newline="\n",
        )
        self.docker("build", "-q", "--network", "none", "-t", self.runtime_image, str(folder), timeout=300)

    def up(self, *profiles: str) -> None:
        """Дожидается готовности всех сервисов выбранных профилей."""
        self.compose(*profiles, "up", "-d", "--no-build", "--wait", "--wait-timeout", "240", timeout=300)

    def cleanup(self) -> None:
        """Удаляет проект и сообщает об ошибке, если остались контейнер, сеть, том или образ."""
        self.compose(
            "--profile", "*", "down", "--volumes", "--remove-orphans", "--timeout", "15", timeout=180, check=False,
        )
        self.docker("image", "rm", "-f", self.runtime_image, check=False)
        label = f"label=com.docker.compose.project={self.project}"
        left = [
            self.docker("ps", "-aq", "--filter", label), self.docker("network", "ls", "-q", "--filter", label),
            self.docker("volume", "ls", "-q", "--filter", label), self.docker("image", "ls", "-q", self.runtime_image),
        ]
        if any(left):
            raise RuntimeError(f"После проверки остались ресурсы проекта {self.project}")
        print("PASS cleanup without leftovers", flush=True)

    def diagnose(self) -> None:
        """Показывает состояние сервисов и конец журнала неготовых. Все данные стенда одноразовые."""
        status = self.compose("--profile", "*", "ps", "-a", "--format", "{{.Service}} {{.Status}}", check=False)
        print(status, file=sys.stderr, flush=True)
        for line in status.splitlines():
            service = line.split()[0]
            if "(healthy)" not in line and service in (
                "user-signer", "user-delivery", "user-server", "user-edge", "agent-runtime", "caddy-app",
            ):
                log = self.compose("--profile", "*", "logs", "--no-log-prefix", "--tail", "25", service, check=False)
                print(f"--- {service}\n{log}", file=sys.stderr, flush=True)

    # Команды стенда

    def issue_device(self, name: str, role: str = "user") -> Device:
        """Выпускает сертификат user или admin штатной командой Root CA по одобренному CSR."""
        key = rsa.generate_private_key(65537, 2048)
        csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, hashes.SHA256())
        der = csr.public_bytes(serialization.Encoding.DER)
        pem = self.compose(
            "run", "--rm", "--no-deps", "-T", "--entrypoint", "python", "root-ca", f"issue_{role}_device.py",
            "--approved-sha256", hashlib.sha256(der).hexdigest(), data=der,
        )
        secret = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        )
        (self.root / "devices" / f"{name}.pem").write_bytes(pem.encode() + b"\n" + secret)
        leaf = x509.load_pem_x509_certificate(pem.encode())
        return Device((f"/devices/{name}.pem",), leaf.public_bytes(serialization.Encoding.DER))

    def provision_keys(self) -> None:
        """Записывает закрытые ключи user-server в его тома до первого запуска."""
        files = {
            "/app/keys/api.key": self.api.private_bytes_raw(), "/app/keys/proof.key": self.proof.private_bytes_raw(),
            "/app/state/user.key": secrets.token_bytes(32),
        }
        data = json.dumps({path: b64encode(raw).decode() for path, raw in files.items()}).encode()
        self.compose("--profile", "setup", "run", "--rm", "-T", "provision", data=data)

    def operator(self, command: str, data: dict[str, Any], *, denied: bool = False) -> None:
        """Выполняет закрытую команду оператора и сверяет признак успеха."""
        try:
            self.compose(
                "exec", "-T", "user-server", "python", "-m", "src.user.server.operator", command,
                data=json.dumps(data).encode(),
            )
        except RuntimeError:
            if not denied:
                raise
        else:
            assert not denied, f"Команда {command} должна быть отклонена"

    def sql(self, database: str, query: str) -> str:
        """Читает базу от имени владельца кластера через локальный сокет."""
        return self.compose(
            "exec", "-T", "postgres-db", "sh", "-c",
            'PGPASSWORD="$POSTGRES_PASSWORD" psql -XqAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$0"', database,
            data=query.encode(),
        )

    def call(
        self, device: Device | None, method: str, path: str, body: dict | None = None, *,
        token: str = "", headers: dict[str, str] | None = None, request_id: bool = True, host: str = _HOST,
    ) -> tuple[int, Any]:
        """Отправляет один HTTPS-запрос из публичной сети. Код 0 означает разрыв соединения."""
        fields = {"X-Request-ID": str(uuid4())} if request_id else {}
        if body is not None:
            fields["Content-Type"] = "application/json"
        if token:
            fields["Authorization"] = "Bearer " + token
        fields.update(headers or {})
        call = {
            "cert": device.path if device else None, "method": method, "url": f"https://{host}{path}",
            "headers": fields, "body": json.dumps(body) if body is not None else "",
        }
        (status, text, self.headers), = json.loads(self.python("client", _HTTP, [call]))
        try:
            return status, json.loads(text)
        except ValueError:
            return status, text


class Owner:
    """Хранит устройство и действующую пару токенов одного владельца."""

    def __init__(self, stack: UserStack, device: Device, login: str) -> None:
        """Связывает владельца с его устройством до регистрации."""
        self.stack, self.device, self.login = stack, device, login
        self.access = self.refresh = self.subject = ""

    def session(self, action: str, body: dict, expected: int = 200) -> None:
        """Обновляет токены после регистрации, входа или ротации."""
        status, data = self.stack.call(self.device, "POST", "/user/v1/" + action, body, request_id=False)
        assert status == expected, (action, status)
        self.access, self.refresh = data["access_token"], data["refresh_token"]

    def call(self, method: str, path: str, body: dict | None = None, **options: Any) -> tuple[int, Any]:
        """Вызывает мобильный API от имени текущей сессии."""
        options.setdefault("token", self.access)
        return self.stack.call(self.device, method, "/user/v1" + path, body, **options)

    def ok(self, method: str, path: str, body: dict | None = None, expected: int = 200) -> dict:
        """Требует конкретный успешный статус и возвращает тело ответа."""
        status, data = self.call(method, path, body)
        assert status == expected, (path, status, data)
        return data


def _strong_secret() -> str:
    """Создаёт одноразовый секрет, который проходит проверку длины и разнообразия алфавита."""
    while True:
        value = secrets.token_urlsafe(32)
        if value.isascii() and value.isprintable() and len(value) >= 32 and len(set(value)) >= 16:
            return value


def _expect(actual: tuple[int, Any], *statuses: int) -> None:
    """Сравнивает статус и показывает фактический ответ при расхождении."""
    assert actual[0] in statuses, actual


def verify_edge_secret(stack: UserStack) -> None:
    """Проверяет отказ user-edge при слабом или совпадающем секрете прокси."""
    options = (
        "--network", "none", "--read-only", "--cap-drop", "ALL", "-e", "USER_API_ENABLED=true",
        "-e", "PROXY_USER_SECRET", "-e", "PROXY_ENROLL_SECRET",
    )
    image = _IMAGES["user-edge"]
    strong_user, strong_enroll = _strong_secret(), _strong_secret()
    cases = (
        ("", strong_enroll), ("weak-secret", strong_enroll), ("a" * 64, strong_enroll), ("секрет" * 8, strong_enroll),
        (strong_user, ""), (strong_user, "weak-secret"), (strong_user, "a" * 64), (strong_user, "секрет" * 8),
        (strong_user, strong_user),
    )
    for user_secret, enroll_secret in cases:
        name = f"{stack.project}-weak"
        stack.env["PROXY_USER_SECRET"] = user_secret
        stack.env["PROXY_ENROLL_SECRET"] = enroll_secret
        try:
            result = subprocess.run(
                ["docker", "run", "--name", name, *options, image],
                env=stack.env, capture_output=True, timeout=60,
            )
            assert result.returncode == 1 and b"must be distinct high-entropy ASCII values" in result.stderr
            assert b"Uvicorn running" not in result.stderr
        finally:
            stack.docker("rm", "-f", name, check=False)
            stack.env.pop("PROXY_USER_SECRET", None)
            stack.env.pop("PROXY_ENROLL_SECRET", None)
    print("PASS user-edge refuses empty, short, repetitive, non-ASCII and duplicated secrets", flush=True)


def _assert_admin_headers(stack: UserStack) -> None:
    """Проверяет замену каждого доверенного заголовка на административном маршруте."""
    forged = {
        "X-Proxy-Secret": "forged", "X-Client-Cert-Verify": "FORGED", "X-Client-Cert-Subject": "CN=forged",
        "X-Client-Cert-Der": "Zm9yZ2Vk", "X-Client-Cert-Extra": "forged", "X-Edge-Client-Subject": "CN=forged",
        "X-Real-IP": "203.0.113.7", "X-Forwarded-For": "203.0.113.7",
    }
    status, data = stack.call(stack.admin, "GET", "/api/probe", headers=forged)
    assert status == 200, status
    fields = data["headers"]
    values = {name: [value for key, value in fields if key == name] for name, _ in fields}
    assert values["x-proxy-secret"] == [stack.app_secret]
    assert values["x-client-cert-verify"] == ["SUCCESS"]
    assert len(values["x-client-cert-subject"]) == 1 and "OU=admin_operator" in values["x-client-cert-subject"][0]
    assert len(values["x-client-cert-der"]) == 1 and values["x-client-cert-der"] != [forged["X-Client-Cert-Der"]]
    assert not {"x-client-cert-extra", "x-edge-client-subject"} & values.keys()
    assert "203.0.113.7" not in json.dumps(fields) and "forged" not in json.dumps(fields).lower()


def _assert_security_headers(stack: UserStack) -> None:
    """Проверяет защитные заголовки последнего ответа и отсутствие сведений о сервере."""
    assert "max-age=31536000" in stack.headers["strict-transport-security"], stack.headers
    assert stack.headers["x-content-type-options"] == "nosniff" and stack.headers["x-frame-options"] == "DENY"
    assert "server" not in stack.headers, stack.headers


def verify_disabled(stack: UserStack, device: Device) -> None:
    """Проверяет отказ префикса без секрета, пользовательских сервисов и базы."""
    missing = ("PROXY_USER_SECRET", "PROXY_ENROLL_SECRET", "USER_SIGNER_SECRET", "USER_DELIVERY_SECRET", "USER_DB_PASSWORD")
    assert not set(missing) & stack.env.keys()
    running = stack.compose("--profile", "user", "ps", "-a", "--services").split()
    assert "caddy-app" in running and not set(_USER_SERVICES) & set(running), running
    lengths = stack.compose(
        "exec", "-T", "caddy-app", "sh", "-c", 'printf %s:%s "${#PROXY_USER_SECRET}" "${#PROXY_ENROLL_SECRET}"',
    )
    assert lengths == "0:0"
    for client in (device, stack.admin, _SERVICE_DEVICE):
        for method, path in (("GET", "/user/v1/profile"), ("POST", "/user/v1/register"), ("GET", "/user/v1/health")):
            actual = stack.call(client, method, path)
            assert actual == (404, "Not Found"), (client.path, path, actual)
            _assert_security_headers(stack)
    _expect(stack.call(None, "GET", "/.well-known/assetlinks.json", host=_ENROLL_HOST, request_id=False), 0)
    _assert_admin_headers(stack)
    assert stack.sql("postgres", "SELECT count(*) FROM pg_database WHERE datname='user_db'") == "0"
    print("PASS disabled mode returns 404 without a proxy secret, services or user_db", flush=True)


def verify_perimeter(stack: UserStack, device: Device) -> None:
    """Проверяет роли сертификатов, закрытые маршруты и фактические сетевые слушатели."""
    _expect(stack.call(device, "GET", "/user/v1/profile"), 401)
    _assert_security_headers(stack)
    _expect(stack.call(device, "POST", "/user/v1/login", {"login": "a" * 64000}), 413)
    for client in (stack.admin, _SERVICE_DEVICE):
        _expect(stack.call(client, "GET", "/user/v1/profile"), 0)
        forged = {"X-Edge-Client-Subject": "CN=user-forged,OU=user_device,O=Finance AI Platform,C=RU"}
        _expect(stack.call(client, "GET", "/user/v1/profile", headers=forged), 0)
    for path in ("/", "/api/probe", "/health", "/user/v2/profile"):
        forged = {"X-Edge-Client-Subject": "CN=superadmin-workstation,OU=admin_operator"}
        _expect(stack.call(device, "GET", path, headers=forged), 0)
    _expect(stack.call(None, "GET", "/user/v1/profile"), 0)
    _assert_admin_headers(stack)
    for path in (
        "health", "ready", "docs", "openapi.json", "issue", "check", "entitlements/sync", "events/ingest", "metrics",
    ):
        for method in ("GET", "POST"):
            actual = stack.call(device, method, "/user/v1/" + path)
            # Caddy обрывает URI с точкой; остальные закрытые пути user-edge отвечает 404.
            _expect(actual, 0 if "." in path else 404)
    print("PASS certificate roles, forged headers and private routes", flush=True)

    targets = [["10.90.10.10", port] for port in (443, 2019, 8000, 8080)]
    targets += [["user-edge", 8080], ["user-server", 8080], ["postgres-db", 5432], ["agent-runtime", 17000]]
    ports = json.loads(stack.python("client", _PORTS, targets))
    assert ports.pop("10.90.10.10:443") == "open", ports
    assert "open" not in ports.values(), ports
    # Порт 80 публичного адреса допускает только перенаправление Caddy на HTTPS.
    plain = json.loads(stack.python("client", _HTTP, [
        {"cert": None, "method": "GET", "url": f"http://{_HOST}{path}", "headers": {}, "body": ""}
        for path in ("/health", "/user/v1/profile")
    ]))
    assert all(status in (0, 308) for status, *_ in plain), plain
    assert stack.python("user-server", _LISTENERS) == "[]"
    assert stack.python("user-edge", _LISTENERS) == "[8080]"
    for container in stack.compose("--profile", "user", "ps", "-q").split():
        bindings = json.loads(stack.docker("inspect", "--format", "{{json .HostConfig.PortBindings}}", container))
        assert not bindings, bindings
    direct = (
        "import json,urllib.request,urllib.error\n"
        "codes=[]\n"
        "for secret in (None,'forged'):\n"
        "    request=urllib.request.Request('http://127.0.0.1:8080/user/v1/profile')\n"
        "    if secret: request.add_header('X-Proxy-Secret',secret)\n"
        "    try: codes.append(urllib.request.urlopen(request).status)\n"
        "    except urllib.error.HTTPError as error: codes.append(error.code)\n"
        "print(codes)"
    )
    assert stack.python("user-edge", direct) == "[403, 403]"
    print("PASS no published, health, issuer or extra ports", flush=True)


def verify_contour(stack: UserStack, device: Device) -> None:
    """Проверяет готовность signer/delivery, изоляцию UDS и закрытый документ ассоциации."""
    status = stack.compose("--profile", "user", "ps", "--format", "{{.Service}} {{.Status}}")
    healthy = {line.split()[0] for line in status.splitlines() if "(healthy)" in line}
    assert {"user-signer", "user-delivery", "user-server", "user-edge"} <= healthy, status
    assert stack.python(
        "user-signer", "import os,stat; print(stat.S_ISSOCK(os.stat('/run/user-signer/signer.sock').st_mode))",
    ) == "True"
    assert stack.python(
        "user-delivery", "import os,stat; print(stat.S_ISSOCK(os.stat('/app/user-delivery/delivery.sock').st_mode))",
    ) == "True"
    assert stack.python(
        "user-server",
        "import os,stat; print([stat.S_ISSOCK(os.stat(path).st_mode) for path in "
        "('/app/user-signer/signer.sock','/app/user-delivery/delivery.sock')])",
    ) == "[True, True]"
    assert stack.python("user-signer", _LISTENERS) == "[]"
    assert stack.python("user-delivery", _LISTENERS) == "[]"
    signer_mode = stack.docker(
        "inspect", "--format", "{{.HostConfig.NetworkMode}}",
        stack.compose("--profile", "user", "ps", "-q", "user-signer"),
    )
    assert signer_mode == "none", signer_mode
    delivery_nets = json.loads(stack.docker(
        "inspect", "--format", "{{json .NetworkSettings.Networks}}",
        stack.compose("--profile", "user", "ps", "-q", "user-delivery"),
    ))
    assert len(delivery_nets) == 1 and next(iter(delivery_nets)).endswith("user_delivery_net"), delivery_nets
    ports = json.loads(stack.python("client", _PORTS, [["user-signer", 8080], ["user-delivery", 8080]]))
    assert "open" not in ports.values(), ports
    association = stack.call(None, "GET", "/.well-known/assetlinks.json", host=_ENROLL_HOST, request_id=False)
    # В изолированной сети без ACME Caddy обрывает TLS (0); при наличии сертификата отдаёт 200 и точный JSON.
    assert association[0] in (0, 200), association
    if association[0] == 200:
        assert association[1] == json.loads(_DAL_DOCUMENT), association
        assert stack.headers.get("content-type", "").startswith("application/json"), stack.headers
        assert "location" not in stack.headers
        _assert_security_headers(stack)
    edge_dal = json.loads(stack.python(
        "user-edge",
        "import json, urllib.error, urllib.request as r\n"
        "with r.urlopen('http://127.0.0.1:8080/.well-known/assetlinks.json', timeout=5) as resp:\n"
        "    get_res = {'status': resp.status, 'ct': resp.headers.get('content-type', ''), "
        "'loc': resp.headers.get('location'), 'body': json.loads(resp.read().decode())}\n"
        "try:\n"
        "    r.urlopen(r.Request('http://127.0.0.1:8080/.well-known/assetlinks.json', method='POST'), timeout=5)\n"
        "    post_status = 200\n"
        "except urllib.error.HTTPError as exc:\n"
        "    post_status = exc.code\n"
        "print(json.dumps({'get': get_res, 'post': post_status}))\n",
    ))
    assert edge_dal["get"]["status"] == 200, edge_dal
    assert edge_dal["get"]["body"] == json.loads(_DAL_DOCUMENT), edge_dal
    assert edge_dal["get"]["ct"].startswith("application/json"), edge_dal
    assert edge_dal["get"]["loc"] is None, edge_dal
    assert edge_dal["post"] == 405, edge_dal
    _expect(stack.call(None, "POST", "/.well-known/assetlinks.json", host=_ENROLL_HOST, request_id=False), 405, 0)
    _expect(stack.call(device, "GET", "/.well-known/assetlinks.json", request_id=False), 0)
    secrets_in_caddy = stack.compose(
        "exec", "-T", "caddy-app", "sh", "-c",
        'printf "%s\\n%s\\n" "$PROXY_USER_SECRET" "$PROXY_ENROLL_SECRET"',
    ).splitlines()
    assert secrets_in_caddy == [stack.proxy_secret, stack.enroll_secret]
    contour = (stack.proxy_secret, stack.enroll_secret, stack.signer_secret, stack.delivery_secret, stack.app_secret)
    assert len(set(contour)) == len(contour)
    print("PASS signer and delivery health, UDS isolation, association and secret separation", flush=True)


def verify_sessions(stack: UserStack, first: Device, second: Device) -> tuple[Owner, Owner]:
    """Проверяет регистрацию, привязку к устройству, ротацию, выход и повторный вход."""
    owners = Owner(stack, first, "alice-smoke@example.test"), Owner(stack, second, "bob-smoke@example.test")
    alice, bob = owners
    form = {"login": alice.login, "password": _PASSWORD, "consent": True, "profile": {"name": "Smokeprofile"}}
    _expect(stack.call(first, "POST", "/user/v1/register", form, request_id=False), 401)
    for owner in owners:
        stack.operator("enroll", {"der": b64encode(owner.device.der).decode()})
        owner.session("register", {**form, "login": owner.login}, 201)
        profile = owner.ok("GET", "/profile")
        assert profile["profile"] == {"name": "Smokeprofile"}
        owner.subject = profile["subject"]
    assert alice.subject != bob.subject
    _expect(stack.call(first, "POST", "/user/v1/register", form, request_id=False), 409)
    _expect(bob.call("GET", "/profile", token=alice.access), 401)
    # Чужие DER и секрет из запроса не должны заменить сертификат соединения.
    status, data = alice.call("GET", "/profile", headers={
        "X-Client-Cert-Der": b64encode(second.der).decode(), "X-Proxy-Secret": "forged",
        "X-Client-Cert-Subject": "CN=forged", "X-Edge-Client-Subject": "CN=forged",
    })
    assert status == 200 and data["subject"] == alice.subject, status
    status, data = alice.call("GET", "/profile", headers={"X-Owner-ID": bob.subject})
    assert status == 200 and data["subject"] == alice.subject, status
    old = alice.access, alice.refresh
    alice.session("refresh", {"refresh_token": alice.refresh})
    _expect(alice.call("GET", "/profile", token=old[0]), 401)
    _expect(alice.call("POST", "/refresh", {"refresh_token": old[1]}, token=""), 401)
    _expect(bob.call("POST", "/refresh", {"refresh_token": alice.refresh}, token=""), 401)
    assert alice.ok("POST", "/logout") == {"logged_out": True}
    _expect(alice.call("GET", "/profile"), 401)
    _expect(alice.call("POST", "/login", {"login": alice.login, "password": _PASSWORD + "x"}, token=""), 401)
    _expect(bob.call("POST", "/login", {"login": alice.login, "password": _PASSWORD}, token=""), 401)
    alice.session("login", {"login": alice.login, "password": _PASSWORD})
    assert alice.ok("GET", "/profile")["subject"] == alice.subject
    plain = stack.sql("user_db", (
        "SELECT count(*), bool_or(position(convert_to('Smokeprofile','UTF8') IN profile_ciphertext) > 0) "
        "FROM user_service.profiles;"
    ))
    assert plain == "2|f", plain
    print("PASS registration, device binding, rotation, logout and login", flush=True)
    return owners


def verify_runtime(stack: UserStack, alice: Owner, bob: Owner) -> None:
    """Проверяет доставку тарифа, выполнение диалога в Gramine и изоляцию владельцев."""
    for owner in (alice, bob):
        assert owner.ok("POST", "/activity/list", {"limit": 10})["entitlements"] == {"tier": "Free", "modes": {}}
    modes = {"transfer_self": "automatic"}
    stack.operator("tier", {"subject": alice.subject, "tier": "Max", "modes": modes})
    assert alice.ok("POST", "/activity/list", {"limit": 10})["entitlements"] == {"tier": "Max", "modes": modes}
    assert bob.ok("POST", "/activity/list", {"limit": 10})["entitlements"]["tier"] == "Free"
    print("PASS trusted entitlement sync", flush=True)

    thread = alice.ok("POST", "/dialogs", expected=201)["thread_id"]
    marker = "probe-user-amber"
    receipt = alice.ok("POST", f"/dialogs/{thread}/messages", {"message": marker}, 202)
    task = f"/tasks/{receipt['task_id']}"
    deadline = time.monotonic() + 150
    while (state := alice.ok("GET", task))["status"] in ("queued", "running"):
        assert time.monotonic() < deadline, "Задание не завершено за 150 секунд"
        time.sleep(0.5)
    assert state["status"] == "succeeded" and state["result"]["model_text"] == marker, state
    for method, path, body in (
        ("GET", task, None), ("POST", task + "/cancel", None),
        ("POST", f"/dialogs/{thread}/messages", {"message": "foreign"}),
    ):
        assert bob.call(method, path, body) == (404, {"detail": "not_found"}), path
    _expect(bob.call("GET", task, token=alice.access), 401)
    print("PASS dialog through Gramine and cross-owner denial", flush=True)
    listed = alice.ok("POST", "/dialogs/list", _PAGE)
    assert set(listed) == {"items", "next_cursor"} and any(item["thread_id"] == thread for item in listed["items"]), listed
    history = alice.ok("POST", f"/dialogs/{thread}/history", _PAGE)
    assert set(history) == {"items", "next_cursor"}
    assert any(item.get("text") == marker for item in history["items"]), history
    unresolved = alice.ok("POST", "/decisions/unresolved", _PAGE)
    assert set(unresolved) == {"items", "next_cursor"}
    analytics = alice.ok("POST", "/analytics/list", {**_PAGE, "from_at": None, "to_at": None, "currency": None})
    assert set(analytics) == {"items", "next_cursor"}
    for path, body in (
        ("/dialogs/list", _PAGE), (f"/dialogs/{thread}/history", _PAGE),
        ("/decisions/unresolved", _PAGE), ("/analytics/list", {**_PAGE, "from_at": None, "to_at": None, "currency": None}),
    ):
        foreign = bob.call("POST", path, body)
        if path.endswith("/history"):
            assert foreign == (404, {"detail": "not_found"}), (path, foreign)
        else:
            assert foreign[0] == 200 and foreign[1]["items"] == [], (path, foreign)
        _expect(bob.call("POST", path, body, token=alice.access), 401)
    print("PASS signed runtime reads through Caddy, user-edge and user-server", flush=True)


class Delegation:
    """Готовит поручения с подписями двух подключений и отслеживает вызовы провайдера."""

    def __init__(self, stack: UserStack, owner: Owner) -> None:
        """Публикует каталог с одной записью и привязывает ключи обоих счетов."""
        self.stack, self.owner = stack, owner
        self.keys = {name: Ed25519PrivateKey.generate() for name in ("primary", "secondary")}
        text = {"type": "string"}
        account = {
            "type": "object", "additionalProperties": False,
            "properties": dict.fromkeys(("provider", "connection", "account"), text),
        }
        fields = dict.fromkeys(("action", "instrument", "amount", "currency", "payee"), text)
        self.tool = {
            "tool_id": "smoke.transfer", "domain": "bank", "version": 1, "description": "Smoke transfer",
            "effect": "write", "supports_status": True, "delegated_write": True, "owners": [owner.subject],
            "connection_id": "primary", "provider_id": "bank",
            "input_schema": {
                "type": "object", "additionalProperties": False,
                "properties": {**fields, "source": account, "destination": account},
            },
            "output_schema": {
                "type": "object", "additionalProperties": False, "properties": {"message": text}, "required": ["message"],
            },
        }
        folder = stack.root / "catalog"
        # Тип канала в publish_tools берётся из имени каталога.
        staging = stack.root / "api"
        staging.mkdir()
        self.digest = publish_tools(staging, stack.catalog, 1, [self.tool], protocol=2)
        target = folder / "catalog.json"
        target.write_bytes((staging / "catalog.json").read_bytes())
        target.chmod(0o644)
        for name, key in self.keys.items():
            stack.operator("bind", {
                "subject": owner.subject, "provider": "bank", "connection_id": name, "public_key": public_key(key),
            })
        self.version = 2

    def plan(self, fence: int) -> dict[str, Any]:
        """Отличает поручения номером поколения исходной задачи."""
        return {**_PLAN, "source_fence": fence}

    def approve(self, operation: str, fence: int) -> dict[str, Any]:
        """Регистрирует подписанное подтверждение и возвращает точный запрос драйверу."""
        leg = {**_GRANT, "amount": "10", "entitlement_version": self.version}
        arguments = {key: leg[key] for key in (
            "action", "instrument", "source", "destination", "payee", "currency", "amount",
        )}
        request = {
            "protocol": 2, "mode": "delegated", "tool_id": self.tool["tool_id"], "client_id": self.owner.subject,
            "provider_id": "bank", "connection_id": "primary", "digest": self.digest, "operation_id": operation,
            "arguments": arguments,
        }
        now = int(time.time())
        evidence = {
            **self.plan(fence), "subject": self.owner.subject, "request": request, "grant_version": 1,
            "operation": {
                "operation_id": operation, "registry_version": 1, "action": leg["action"],
                "legs": [{**leg, "distribution_grant_id": None}],
            },
            "observed_at": now - 1, "expires_at": now + 240, "approved_plan": True, "automatic": True,
            "supported": True, "externally_enabled": True,
        }
        raw = canonical_json(evidence)
        self.stack.operator("approve-evidence", {
            "evidence": evidence,
            "signature": b64encode(self.keys["primary"].sign(b"finance-ai:capability:v1:" + raw)).decode(),
            "destination_signature": b64encode(self.keys["secondary"].sign(b"finance-ai:destination:v1:" + raw)).decode(),
        })
        return request

    def dispatch(self, operation: str, fence: int) -> str:
        """Передаёт поручение очереди ядра и возвращает конечный статус исполнения."""
        self.stack.python("agent-runtime", _ENQUEUE, {
            **self.plan(fence), "client_id": self.owner.subject, "operation_id": operation, "amount": "10",
            "entitlement_version": self.version,
            **{key: _GRANT[key] for key in ("grant_id", "agent_id", "action", "currency")},
        })
        query = f"SELECT status FROM jobs.scheduled_tasks WHERE task_id='{operation}';"
        deadline = time.monotonic() + 60
        while (status := self.stack.sql("runtime_db", query)) in ("queued", "running"):
            assert time.monotonic() < deadline, "Поручение не завершено за 60 секунд"
            time.sleep(0.5)
        return status

    def proof(self, request: dict[str, Any], fence: int) -> dict[str, Any]:
        """Запрашивает доказательство через петлевой мост и закрытый сокет издателя."""
        return json.loads(self.stack.python("agent-runtime", _PROOF, {
            **self.plan(fence), "command": "issue", "request": request, "grant_id": _GRANT["grant_id"],
            "grant_version": 1,
        }, "-e", "AGENT_RUNTIME_TRANSPORT=loopback"))

    def connector(self, request: dict[str, Any], proof: dict[str, Any]) -> int:
        """Предъявляет доказательство шлюзу коннектора напрямую и возвращает HTTP-статус."""
        body = {key: value for key, value in request.items() if key != "mode"}
        body["authorization"] = {"mode": "delegated", **proof}
        return json.loads(self.stack.python("agent-runtime", _CONNECTOR, body))[0]

    def events(self) -> list[str]:
        """Возвращает операции, которые действительно дошли до провайдера."""
        log = self.stack.python("bank-driver", "print(open('/tmp/events').read())")
        return [line.split()[-1] for line in log.splitlines() if line.startswith("/v2/execute delegated ")]


def verify_delegation(stack: UserStack, alice: Owner, bob: Owner) -> None:
    """Проверяет исполнение поручения и отказ ядра, издателя и коннектора после отзыва."""
    flow = Delegation(stack, alice)
    grant = {
        **_GRANT, "grant_version": 1, "valid_from": "2020-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z",
        "per_operation": "10", "per_day": "100", "per_month": "100",
    }
    alice.ok("POST", "/authority/grants", grant)
    first, second, third, late = (str(uuid4()) for _ in range(4))
    flow.approve(first, 1)
    assert flow.dispatch(first, 1) == "done"
    assert flow.events() == [first]
    # Контрольный вызов подтверждает, что отказ ниже вызван отзывом, а не форматом запроса.
    request = flow.approve(second, 2)
    assert flow.connector(request, flow.proof(request, 2)) == 200
    assert flow.events() == [first, second]
    request = flow.approve(third, 3)
    issued = flow.proof(request, 3)
    assert issued.keys() == {"proof"}
    flow.approve(late, 4)
    _expect(bob.call("POST", "/authority/revoke", {"grant_id": _GRANT["grant_id"]}), 422)
    assert alice.ok("POST", "/authority/revoke", {"grant_id": _GRANT["grant_id"]}) == {"revoked": True}
    assert flow.connector(request, issued) == 403
    assert flow.proof(request, 3) == {"error": "denied"}
    assert flow.dispatch(late, 4) == "failed"
    assert flow.events() == [first, second]
    print("PASS delegated operation and revoked delegation denial", flush=True)


def verify_revoked_device(stack: UserStack, alice: Owner, bob: Owner) -> None:
    """Проверяет сохранность сессий после перезапуска и немедленный отзыв одного устройства."""
    stack.compose("restart", "user-server", "user-edge", timeout=90)
    stack.up("--profile", "user")
    for owner in (alice, bob):
        assert owner.ok("GET", "/profile")["subject"] == owner.subject
    stack.operator("revoke-device", {"fingerprint": alice.device.fingerprint})
    _expect(alice.call("GET", "/profile"), 401)
    _expect(alice.call("POST", "/dialogs"), 401)
    _expect(alice.call("POST", "/refresh", {"refresh_token": alice.refresh}, token=""), 401)
    _expect(alice.call("POST", "/login", {"login": alice.login, "password": _PASSWORD}, token=""), 401)
    stack.operator("enroll", {"der": b64encode(alice.device.der).decode()}, denied=True)
    assert bob.ok("GET", "/profile")["subject"] == bob.subject
    bob.ok("POST", "/dialogs", expected=201)
    logs = stack.compose("--profile", "user", "logs", "--no-log-prefix")
    for value in (
        stack.proxy_secret, stack.enroll_secret, stack.signer_secret, stack.delivery_secret, stack.app_secret,
        _PASSWORD, bob.access, bob.refresh, alice.login, "Smokeprofile",
    ):
        assert value not in logs, "Секрет или данные профиля попали в журнал"
    print("PASS restart persistence, revoked device denial and clean logs", flush=True)


@contextmanager
def running_stack() -> Iterator[UserStack]:
    """Освобождает ресурсы стенда при любом исходе, включая прерывание сборки."""
    with TemporaryDirectory(prefix="faa-user-") as directory:
        stack = UserStack(Path(directory).resolve())
        try:
            yield stack
        except BaseException:
            stack.diagnose()
            raise
        finally:
            stack.cleanup()


def main() -> None:
    """Проверяет выключенный режим, включение на той же базе и полный пользовательский сценарий."""
    if not __debug__:
        raise RuntimeError("Для проверки требуется Python без -O")
    with running_stack() as stack:
        stack.prepare()
        verify_edge_secret(stack)
        stack.build()
        stack.env["USER_API_ENABLED"] = "false"
        stack.up()
        first, second = stack.issue_device("first"), stack.issue_device("second")
        stack.admin = stack.issue_device("admin", "admin")
        verify_disabled(stack, first)
        stack.provision_keys()
        stack.env.update(
            USER_API_ENABLED="true", PROXY_USER_SECRET=stack.proxy_secret, PROXY_ENROLL_SECRET=stack.enroll_secret,
            USER_SIGNER_SECRET=stack.signer_secret, USER_DELIVERY_SECRET=stack.delivery_secret,
            USER_DB_PASSWORD=secrets.token_hex(24),
            USER_ASSOCIATION_ASSETLINKS=_DAL_DOCUMENT,
            USER_WEBAUTHN_RP_ID=_ENROLL_HOST,
            USER_WEBAUTHN_ORIGINS=f"https://{_ENROLL_HOST}",
        )
        stack.up("--profile", "user")
        verify_perimeter(stack, first)
        verify_contour(stack, first)
        alice, bob = verify_sessions(stack, first, second)
        verify_runtime(stack, alice, bob)
        verify_delegation(stack, alice, bob)
        verify_revoked_device(stack, alice, bob)
    print("PASS user server end-to-end smoke", flush=True)


if __name__ == "__main__":
    main()
