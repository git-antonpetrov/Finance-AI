#!/usr/bin/env python3
"""Поднимает боевой контур на VPS после того, как проект уже лежит на открытом LUKS.

Секреты пишет в .env и не печатает. Сертификаты PKI выпускает контейнер root-ca,
а не хостовый каталог certs.
"""

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from base64 import b64decode
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Подключение локальных скриптов
PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from setup_env import setup_vps, upsert_env_value  # noqa: E402

from src.connectors.browser.banks import ORIGINS  # noqa: E402

CONTAINER_UID = 10001
CONTAINER_GID = 10001
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_DOCKER_STORAGE_FORMAT = '{"root":{{json .DockerRootDir}},"status":{{json .DriverStatus}}}'


def find_docker_compose_cmd() -> list[str]:
    """Определяет команду для вызова Docker Compose."""
    # Проверяет плагин v2: docker compose version
    if shutil.which("docker"):
        try:
            res = subprocess.run(["docker", "compose", "version"], capture_output=True, text=True)
            if res.returncode == 0:
                return ["docker", "compose"]
        except Exception:
            pass

    # Проверяет standalone docker-compose v1
    if shutil.which("docker-compose"):
        return ["docker-compose"]

    return []


def command_output(args: list[str]) -> tuple[int, str]:
    """Запускает команду и возвращает код выхода вместе со стандартным выводом.

    Аргументы:
        args: Аргументы процесса, начиная с имени программы.

    Возвращает:
        Пара из кода выхода и stdout. Если программы нет, код равен 127,
        а текст пустой.

    Побочные эффекты:
        Запускает внешний процесс и не меняет файловую систему.
    """
    try:
        completed = subprocess.run(args, capture_output=True, text=True, check=False)
    except OSError:
        return 127, ""
    return completed.returncode, completed.stdout


def block_source(path: str) -> str:
    """Возвращает блочное устройство, на котором расположен каталог.

    Аргументы:
        path: Каталог данных Docker.

    Возвращает:
        Источник из findmnt либо первая колонка df. Пустая строка, если
        устройство определить не удалось.
    """
    code, output = command_output(["findmnt", "-no", "SOURCE", "-T", path])
    if code == 0 and output.strip():
        return output.splitlines()[0].strip()
    code, output = command_output(["df", "-P", path])
    lines = [line for line in output.splitlines() if line.strip()]
    if code == 0 and len(lines) >= 2:
        parts = lines[1].split()
        if parts:
            return parts[0]
    return ""


def evaluate_luks_status(status_text: str) -> tuple[bool, str]:
    """Проверяет, что вывод cryptsetup status описывает LUKS aes-xts от 512 бит.

    Имя mapper в тексте не сравнивается с константой: важен открытый LUKS и шифр.

    Аргументы:
        status_text: Стандартный вывод ``cryptsetup status``.

    Возвращает:
        Пара из признака соответствия и причины отказа. При успехе причина пустая.
    """
    cipher = ""
    device_type = ""
    key_bits = 0
    for raw_line in status_text.splitlines():
        line = raw_line.strip().lower()
        if ":" not in line:
            continue
        label, raw_value = line.split(":", 1)
        value = raw_value.strip()
        if label == "type":
            device_type = value
        elif label == "cipher":
            cipher = value
        elif label == "keysize":
            digits = "".join(character for character in value if character.isdigit())
            key_bits = int(digits) if digits else 0
    if "luks" not in device_type:
        return False, f"устройство не является LUKS (type={device_type or 'unknown'})"
    if not cipher.startswith("aes-xts") or key_bits < 512:
        return False, (
            "шифр должен быть aes-xts с ключом не меньше 512 бит "
            f"(cipher={cipher or 'unknown'}, keysize={key_bits})"
        )
    return True, ""


def _verify_open_luks_via_sysfs(source: str, luks_name: str) -> str:
    """Подтверждает открытый том LUKS через sysfs без прав суперпользователя.

    Аргументы:
        source: Путь блочного источника вида ``/dev/mapper/<name>``.
        luks_name: Ожидаемое имя mapper в device-mapper.

    Возвращает:
        Строку ``LUKS2`` или ``LUKS1``, если открытое устройство подтверждено, иначе пустую строку.
    """
    if not os.path.exists(source):
        return ""
    try:
        resolved_dev = os.path.basename(os.path.realpath(source))
    except OSError:
        return ""
    if not resolved_dev.startswith("dm-"):
        return ""
    dm_dir = Path("/sys/class/block") / resolved_dev / "dm"
    uuid_path = dm_dir / "uuid"
    name_path = dm_dir / "name"
    suspended_path = dm_dir / "suspended"
    if not uuid_path.is_file() or not name_path.is_file():
        return ""
    try:
        dm_uuid = uuid_path.read_text(encoding="utf-8").strip()
        dm_name = name_path.read_text(encoding="utf-8").strip()
        suspended = suspended_path.read_text(encoding="utf-8").strip() if suspended_path.is_file() else "0"
    except OSError:
        return ""
    if dm_name != luks_name or suspended == "1":
        return ""
    if dm_uuid.startswith("CRYPT-LUKS2-"):
        return "LUKS2"
    if dm_uuid.startswith("CRYPT-LUKS1-"):
        return "LUKS1"
    return ""


def _query_cryptsetup_status(luks_name: str, source: str) -> tuple[int, str]:
    """Запрашивает статус открытого LUKS-устройства через cryptsetup или доступные пути без root.

    Аргументы:
        luks_name: Имя открытого mapper-устройства.
        source: Полный путь ``/dev/mapper/<luks_name>``.

    Возвращает:
        Кортеж ``(exit_code, stdout)`` от ``cryptsetup status``.
    """
    status_code, status_text = command_output(["cryptsetup", "status", luks_name])
    if status_code == 0 and status_text.strip():
        return status_code, status_text

    if status_code == 127:
        for candidate in ("/usr/sbin/cryptsetup", "/sbin/cryptsetup"):
            if os.path.isfile(candidate):
                status_code, status_text = command_output([candidate, "status", luks_name])
                if status_code == 0 and status_text.strip():
                    return status_code, status_text

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if not is_root and os.path.exists(source) and shutil.which("sudo"):
        for binary in ("cryptsetup", "/usr/sbin/cryptsetup", "/sbin/cryptsetup"):
            if binary == "cryptsetup" or os.path.isfile(binary):
                sudo_code, sudo_text = command_output(["sudo", "-n", binary, "status", luks_name])
                if sudo_code == 0 and sudo_text.strip():
                    return sudo_code, sudo_text
    return status_code, status_text


def _read_docker_storage_root(docker_bin: str) -> str:
    """Возвращает data-root классического хранилища или останавливает выпуск."""
    code, output = command_output([docker_bin, "info", "--format", _DOCKER_STORAGE_FORMAT])
    try:
        report = json.loads(output) if code == 0 else None
    except json.JSONDecodeError:
        report = None
    if isinstance(report, dict) and isinstance(report.get("root"), str) and "status" in report:
        root = report["root"].strip()
        status = report["status"]
        if root.startswith("/") and (
            status is None
            or isinstance(status, list) and all(
                isinstance(entry, list) and len(entry) == 2 and all(isinstance(value, str) for value in entry)
                for entry in status
            )
        ):
            if ["driver-type", "io.containerd.snapshotter.v1"] in (status or []):
                print(
                    "[-] Docker использует отдельное хранилище образов containerd вне проверки data-root. "
                    "Выпуск требует классическое хранилище на LUKS. "
                    "См. docs/deploy/vps.md перед сменой драйвера."
                )
                sys.exit(1)
            return root
    print("[-] docker info не подтвердил каталог и тип хранилища Docker. Запуск остановлен.")
    sys.exit(1)


def assert_docker_root_on_open_luks(docker_bin: str = "docker") -> str:
    """Останавливает запуск, если каталог Docker не лежит на открытом LUKS.

    Корень классического хранилища берётся из docker info, источник блока — из findmnt или df.
    При наличии прав вызывает cryptsetup status для подтверждения LUKS и шифра
    aes-xts от 512 бит. Без прав root проверяет открытый маппер через sysfs
    (CRYPT-LUKS1/2) и точку монтирования, не падая из-за ограничений ioctl.

    Аргументы:
        docker_bin: Имя исполняемого файла Docker.

    Возвращает:
        Точку монтирования каталога Docker. Пустую строку, если findmnt её не назвал.

    Вызывает:
        SystemExit: Хранилище не подтверждено, устройство не LUKS или шифр слабее политики.
    """
    docker_root = _read_docker_storage_root(docker_bin)
    if not os.path.exists(docker_root):
        print(f"[-] Каталог данных Docker не найден: {docker_root}")
        sys.exit(1)

    source = block_source(docker_root)
    mapper_prefix = "/dev/mapper/"
    luks_name = source[len(mapper_prefix):] if source.startswith(mapper_prefix) else ""
    if not source.startswith(mapper_prefix) or not luks_name:
        print(
            f"[-] Тома Docker ({docker_root} на {source}) не находятся на расшифрованном LUKS. "
            "Запуск остановлен."
        )
        sys.exit(1)

    status_code, status_text = _query_cryptsetup_status(luks_name, source)
    if status_code == 0 and status_text.strip():
        accepted, reason = evaluate_luks_status(status_text)
        if not accepted:
            print(f"[-] LUKS {source} отклонён: {reason}. Запуск остановлен.")
            print("    Подготовка хоста: sudo bash scripts/deploy/bootstrap_host.sh")
            sys.exit(1)
        print(f"      Каталог Docker находится на LUKS-устройстве {source}.")
        return mount_target(docker_root)

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    mount_point = mount_target(docker_root) if not is_root else ""
    luks_type = _verify_open_luks_via_sysfs(source, luks_name) if not is_root else ""
    if luks_type and mount_point:
        print(
            f"[!] Предупреждение: cryptsetup status недоступен без прав root (код {status_code}); "
            f"открытый том {source} подтверждён через sysfs ({luks_type}) на {mount_point}."
        )
        print("    Для полной проверки шифра aes-xts-512 используйте sudoers или запуск от root.")
        return mount_point

    if status_code == 127:
        print(
            f"[-] Утилита cryptsetup недоступна в PATH, а sysfs не подтвердил открытый LUKS для {source}."
        )
    elif not is_root:
        print(
            f"[-] Нет прав на cryptsetup status и не удалось подтвердить открытый LUKS для {source} "
            "(код выхода "
            f"{status_code}). Запуск остановлен."
        )
        print("    Если том закрыт, выполните: sudo bash scripts/deploy/unlock_volumes.sh")
    else:
        print(
            f"[-] Тома Docker ({docker_root} на {source}) не находятся на расшифрованном LUKS. "
            "Запуск остановлен."
        )
    sys.exit(1)


def mount_target(path: str) -> str:
    """Возвращает точку монтирования каталога.

    Аргументы:
        path: Файл или каталог, который нужно соотнести с томом.

    Возвращает:
        Точку монтирования из findmnt. Пустую строку, если утилита не ответила.
    """
    code, output = command_output(["findmnt", "-no", "TARGET", "-T", path])
    if code == 0 and output.strip():
        return output.splitlines()[0].strip()
    return ""


def assert_project_on_mount(project: str, mount: str) -> None:
    """Останавливает запуск, если каталог проекта лежит не на том же LUKS-томе.

    Аргументы:
        project: Абсолютный путь к корню репозитория.
        mount: Точка монтирования открытого тома, где находится каталог Docker.

    Вызывает:
        SystemExit: Точка монтирования проекта не совпадает с томом Docker
            или findmnt её не определил.

    Побочные эффекты:
        Ничего не записывает. Секреты остаются на зашифрованном томе.
    """
    project_mount = mount_target(project)
    if not mount or not project_mount:
        print("[-] findmnt не определил точку монтирования проекта или Docker. Запуск остановлен.")
        print("    Подготовка хоста: sudo bash scripts/deploy/bootstrap_host.sh")
        sys.exit(1)
    if Path(project_mount).resolve() != Path(mount).resolve():
        print(
            f"[-] Каталог проекта {project} смонтирован на {project_mount}, "
            f"а данные Docker — на {mount}."
        )
        print("    Клон, .env и data/ должны лежать на открытом LUKS-томе.")
        print("    Подготовка хоста: sudo bash scripts/deploy/bootstrap_host.sh")
        sys.exit(1)


def verify_host_private_key_modes(cert_dir: Path) -> None:
    """Проверяет режим 0600 у закрытых ключей, если каталог сертификатов уже есть.

    Отсутствующий каталог остаётся штатным стартом до bootstrap и не останавливает запуск.

    Аргументы:
        cert_dir: Каталог хостовых сертификатов.

    Вызывает:
        SystemExit: Найден закрытый ключ с режимом, отличным от 0600.
    """
    if not cert_dir.is_dir():
        print(f"Каталог сертификатов {cert_dir} ещё не создан. Проверка режима 0600 пропущена до bootstrap.")
        return
    keys = [path for path in cert_dir.rglob("*.key") if path.is_file()]
    if not keys:
        print(f"В {cert_dir} нет закрытых ключей. Проверка режима 0600 нечего подтверждать.")
        return
    for key_file in keys:
        mode = key_file.stat().st_mode & 0o777
        if mode != 0o600:
            print(f"[-] Закрытый ключ {key_file} имеет режим {mode:o}, требуется 0600.")
            sys.exit(1)
    print(f"Закрытые ключи в {cert_dir} имеют режим 0600.")


def remove_legacy_host_certs(project: Path) -> None:
    """Удаляет устаревший хостовый каталог certs после проверки режима ключей.

    Аргументы:
        project: Корень репозитория.

    Побочные эффекты:
        Удаляет project/certs, если каталог существует. Ключи PKI остаются в томах Docker.
    """
    verify_host_private_key_modes(project / "certs")
    legacy = project / "certs"
    if legacy.exists():
        shutil.rmtree(legacy, ignore_errors=True)
        print("      Устаревший хостовый каталог certs/ удалён. Сертификаты выпускает контейнер root-ca.")


def require_gcp_service_account(project: Path) -> None:
    """Проверяет, что ключ GCP доступен контейнерам uid 10001 без прав доступа other.

    Разрешены только режимы без доступа ``other`` и без записи/выполнения для группы:
    ``0400``/``0600`` для владельца ``10001`` либо ``0440``/``0640`` для группы ``10001``.

    Аргументы:
        project: Корень репозитория на открытом LUKS-томе.

    Вызывает:
        SystemExit: Файл отсутствует, является ссылкой, доступен ``other``/на запись группе
            или нечитаем для процессов контейнеров ``uid=10001``.
    """
    data_dir = project / "data"
    key_file = data_dir / "gcp-service-account.json"
    if not key_file.is_file() or key_file.is_symlink():
        print(f"[-] Нет ключа GCP: {key_file}")
        print(
            f"    Положите файл учётной записи на зашифрованный том с владельцем {CONTAINER_UID}:{CONTAINER_GID} "
            "и режимом 0400 (или группой 10001 и режимом 0640)."
        )
        sys.exit(1)

    st = key_file.stat()
    mode = stat.S_IMODE(st.st_mode)
    if mode & (stat.S_IRWXO | stat.S_IWGRP | stat.S_IXGRP):
        print(
            f"[-] Ключ GCP {key_file} имеет слишком широкие права {mode:04o}. "
            "Доступ other и запись группы запрещены "
            "(используйте 0400/0600 для uid 10001 или 0440/0640 для gid 10001)."
        )
        sys.exit(1)

    if os.name == "posix":
        owner_can_read = st.st_uid == CONTAINER_UID and bool(mode & stat.S_IRUSR)
        group_can_read = st.st_gid == CONTAINER_GID and bool(mode & stat.S_IRGRP)
        if not (owner_can_read or group_can_read):
            print(
                f"[-] Ключ GCP {key_file} недоступен контейнерам uid/gid {CONTAINER_UID}:{CONTAINER_GID} "
                f"(uid={st.st_uid}, gid={st.st_gid}, mode={mode:04o})."
            )
            print(
                f"    Выполните: sudo install -D -o {CONTAINER_UID} -g {CONTAINER_GID} -m 0400 "
                f"<path/to/gcp-service-account.json> {key_file}"
            )
            print(
                f"    Либо через группу 10001: sudo chown :{CONTAINER_GID} {key_file} && chmod 0640 {key_file}"
            )
            sys.exit(1)

        dir_st = data_dir.stat()
        dir_mode = stat.S_IMODE(dir_st.st_mode)
        if dir_mode & stat.S_IWOTH:
            print(f"[-] Каталог {data_dir} доступен на запись other ({dir_mode:04o}).")
            sys.exit(1)
        dir_traversable = (
            (dir_st.st_uid == CONTAINER_UID and bool(dir_mode & stat.S_IXUSR))
            or (dir_st.st_gid == CONTAINER_GID and bool(dir_mode & stat.S_IXGRP))
            or bool(dir_mode & stat.S_IXOTH)
        )
        if not dir_traversable:
            print(f"[-] Каталог {data_dir} не допускает проход для uid={CONTAINER_UID} (mode={dir_mode:04o}).")
            sys.exit(1)


PROVIDERS = {"web", "tinvest", "tbank", "sber", "alfa", "vtb"}
ONE_SHOTS = {"root-ca", "document-storage-init"}
PUBLIC_KEYS = ("AGENT_RUNTIME_ISSUER_KEY", "AGENT_RUNTIME_PROOF_KEY", "AGENT_RUNTIME_CONNECTOR_KEY")


def _release_settings(env_path: Path) -> dict[str, str]:
    """Выбирает профили только по явным настройкам проекта и отклоняет противоречия."""
    settings: dict[str, str] = {}
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.strip().partition("=")
            key = key.strip().removeprefix("export ").strip()
            if key not in {"COMPOSE_PROFILES", "USER_API_ENABLED", "USER_LIVE_PROVIDERS"}:
                continue
            if not sep or key in settings or line.strip().startswith("export "):
                sys.exit(f"Некорректная или повторная настройка {key} в .env")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                value = value[1:-1]
            settings[key] = value
    if settings.get("USER_LIVE_PROVIDERS", "false") not in {"true", "false"}:
        sys.exit("Проверьте USER_LIVE_PROVIDERS")
    return settings


def release_profiles(env_path: Path) -> list[str]:
    """Отклоняет неполный набор профилей до подготовки секретов."""
    settings = _release_settings(env_path)
    enabled = settings.get("USER_API_ENABLED", "false")
    raw = settings.get("COMPOSE_PROFILES", "")
    profiles = {item.strip() for item in raw.split(",")} if raw else set()
    if profiles - PROVIDERS - {"user", "tools", "connectors"}:
        sys.exit("Недопустимый профиль в COMPOSE_PROFILES")
    if profiles & PROVIDERS and "connectors" not in profiles:
        sys.exit("Профиль поставщика требует connectors")
    if settings.get("USER_LIVE_PROVIDERS") == "true" and not LIVE_PROFILES <= profiles:
        sys.exit("USER_LIVE_PROVIDERS требует все профили поставщиков и user")
    if enabled == "true":
        profiles.add("user")
    elif enabled != "false" or "user" in profiles:
        sys.exit("Проверьте USER_API_ENABLED и профиль user")
    return sorted(profiles)


def _operator_key(directory: Path, filename: str) -> bytes:
    """Открывает обычный файл только для чтения и проверяет права на открытом дескрипторе."""
    fd = os.open(directory / filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != CONTAINER_UID or stat.S_IMODE(info.st_mode) != 0o400:
            raise ValueError("Недопустимые права ключа")
        raw = stream.read(4097)
        if len(raw) > 4096:
            raise ValueError("Слишком большой файл ключа")
        key = raw if len(raw) == 32 else b64decode(raw.strip(), validate=True)
        if len(key) != 32:
            raise ValueError("Неверная длина ключа")
        return key


def check_operator_keys(config: dict) -> None:
    """Сверяет ключи на локальном Docker-хосте без создания томов и вывода содержимого."""
    try:
        server = config["services"]["user-server"]
        paths = {}
        for source, target in (("user_server_keys", "/app/keys"), ("user_state", "/app/state")):
            mounts = [mount for mount in server["volumes"] if mount["target"] == target]
            mount, = mounts
            if mount["type"] != "volume" or mount["source"] != source or not mount["read_only"]:
                raise ValueError("Неверное подключение тома")
            name = config["volumes"][source]["name"]
            code, output = command_output(["docker", "volume", "inspect", "--format", "{{.Mountpoint}}", name])
            directory = Path(output.strip())
            if code or not directory.is_absolute() or directory.is_symlink() or not directory.is_dir():
                raise ValueError("Том недоступен")
            paths[source] = directory
        state = _operator_key(paths["user_state"], "user.key")
        public = [b64decode(server["environment"][key], validate=True) for key in PUBLIC_KEYS]
        if len(set(state)) < 2 or len(set(public)) != 3 or any(len(key) != 32 for key in public):
            raise ValueError("Неверные ключи")
        for filename, expected in zip(("api.key", "proof.key"), public[:2], strict=True):
            private = Ed25519PrivateKey.from_private_bytes(_operator_key(paths["user_server_keys"], filename))
            if private.public_key().public_bytes_raw() != expected:
                raise ValueError("Несовпадение ключа")
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit("Проверьте доступ к томам user_server_keys и user_state, права и пары ключей оператора.")


LIVE_PROFILES = {"user", "connectors", "tinvest", "tbank", "sber", "alfa", "vtb"}
LIVE_ONLY = {"provider-publisher", "tinvest-token-writer"}


def _private_path(path: Path, *, directory: bool) -> None:
    """Проверяет владельца, тип и права без перехода по ссылкам."""
    info = path.lstat()
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    if (not valid or path.resolve(strict=True) != path or info.st_uid != CONTAINER_UID
            or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600)):
        raise ValueError("Небезопасный путь поставщика")


def _live_keys(root: Path, public: str, ca_file: str) -> None:
    """Проверяет приватные каталоги, ключи профилей и пару издателя до запуска Compose."""
    directories = ["publisher", "publisher/state", "connectors/browser", "connectors/mcp",
                   "tinvest/tokens", "tinvest/ca"]
    for provider in ORIGINS:
        directories.extend([f"banks/{provider}/profiles", f"banks/{provider}/keys"])
    for directory in directories:
        path = root / directory
        _private_path(path, directory=True)
        for child in path.iterdir():
            if child != root / "publisher/state":
                _private_path(child, directory=False)
    if ca_file:
        relative = Path(ca_file).relative_to("/app/ca")
        if len(relative.parts) != 1 or ".." in relative.parts:
            raise ValueError("Недопустимый путь CA")
        _private_path(root / "tinvest/ca" / relative, directory=False)
    profiles = set()
    for provider in ORIGINS:
        key = root / "banks" / provider / "keys/profile.key"
        if key.stat().st_size != 32:
            raise ValueError("Неверная длина ключа профиля")
        raw = key.read_bytes()
        if len(set(raw)) < 2 or raw in profiles:
            raise ValueError("Недопустимый ключ профиля")
        profiles.add(raw)
    publisher = root / "publisher"
    if {p.name for p in publisher.iterdir()} - {"state", "key.pem", "passphrase"}:
        raise ValueError("Посторонний файл в каталоге издателя")
    secret = publisher / "passphrase"
    password = secret.read_bytes().removesuffix(b"\n") if secret.exists() else None
    signer = load_pem_private_key((publisher / "key.pem").read_bytes(), password)
    expected = b64decode(public, validate=True)
    if not isinstance(signer, Ed25519PrivateKey) or signer.public_key().public_bytes_raw() != expected:
        raise ValueError("Несовпадение ключа издателя")


def _live_services(services: dict, profiles: list[str], source: Path, project: Path) -> None:
    """Сверяет эффективную модель, включая обязательные сокеты и права подключений."""
    required = LIVE_ONLY | {"connector-browser", "connector-mcp", "tinvest-mcp-driver"}
    required.update(p.replace("_", "-") + "-driver" for p in ORIGINS)
    if not LIVE_PROFILES <= set(profiles) or not required <= services.keys():
        raise ValueError("Неполный набор поставщиков")
    root = source / ".secrets"
    public = services["user-server"]["environment"]["AGENT_RUNTIME_CONNECTOR_KEY"]
    for name in required:
        service = services[name]
        health = service.get("healthcheck", {})
        if (not service.get("read_only") or service.get("ports") or health.get("disable")
                or not health.get("test") or health["test"][0] == "NONE"):
            raise ValueError("Нет проверки готовности или нарушена изоляция")
        if name in LIVE_ONLY and service.get("network_mode") != "none":
            raise ValueError("Посторонняя сеть")
        if name != "tinvest-token-writer" and service["environment"]["AGENT_RUNTIME_CONNECTOR_KEY"] != public:
            raise ValueError("Несогласованный ключ каталога")
    origins = services["connector-browser"]["environment"]["CONNECTOR_BROWSER_ORIGINS"]
    pairs = json.loads(origins, object_pairs_hook=lambda items: items)
    if not origins.lstrip().startswith("{") or len(pairs) != len(ORIGINS) or dict(pairs) != ORIGINS:
        raise ValueError("Неверные адреса банков")
    publisher = services["provider-publisher"]["environment"]
    allowed = publisher["LIVE_COMMIT_PROVIDERS"].split(",") if publisher["LIVE_COMMIT_PROVIDERS"] else []
    if len(set(allowed)) != len(allowed) or not set(allowed) <= ORIGINS.keys():
        raise ValueError("Неверный список банков")
    writes = publisher["AGENT_RUNTIME_CONNECTOR_WRITES"]
    if writes not in {"true", "false"} or writes != services["agent-runtime"]["environment"][
        "AGENT_RUNTIME_CONNECTOR_WRITES"
    ] or (writes == "true" and not allowed):
        raise ValueError("Проверьте разрешение записи")

    approved: set[tuple[str, str]] = set()

    def mount(name: str, target: str, source: str, readonly: bool) -> None:
        """Проверяет единственное подключение по заданному пути."""
        item, = [m for m in services[name]["volumes"] if m["target"] == target]
        kind = "volume" if source.startswith("live_") else "bind"
        expected = source if kind == "volume" else str(root / source)
        if item["type"] != kind or item["source"] != expected or item.get("read_only", False) != readonly:
            raise ValueError("Неверное подключение")
        approved.add((name, target))

    def endpoint(name: str, variable: str, provider: str, role: str, filename: str, readonly: bool) -> None:
        """Проверяет адрес процесса и соответствующий том."""
        target = f"/app/live/{provider}/{role}"
        if variable and services[name]["environment"].get(variable) != f"{target}/{filename}.sock":
            raise ValueError("Неверный адрес сокета")
        mount(name, target, f"live_{provider}_{role}", readonly)

    for kind in ("browser", "mcp"):
        mount(f"connector-{kind}", "/app/catalog", f"connectors/{kind}", True)
        mount("provider-publisher", f"/app/catalog/{kind}", f"connectors/{kind}", False)
    mount("provider-publisher", "/app/publisher", "publisher", True)
    mount("provider-publisher", "/app/publisher/state", "publisher/state", False)
    for name in ("provider-publisher", "user-server"):
        mount(name, "/app/live/publisher", "live_publisher", name == "provider-publisher")
    for provider in (*ORIGINS, "tinvest_mcp"):
        bank = provider in ORIGINS
        driver = provider.replace("_", "-") + "-driver"
        role = "control" if bank else "writer"
        endpoint("user-server", "", provider, role, "control", True)
        endpoint("user-server", "", provider, "check", "check", False)
        if bank:
            endpoint(driver, "BROWSER_CONTROL_SOCKET", provider, role, "control", False)
            endpoint(driver, "BROWSER_CHECK_SOCKET", provider, "check", "check", True)
            mount(driver, "/app/catalog", "connectors/browser", True)
            mount(driver, "/app/keys", f"banks/{provider}/keys", True)
            mount(driver, "/app/profiles", f"banks/{provider}/profiles", False)
        else:
            writer = "tinvest-token-writer"
            endpoint(writer, "TINVEST_CONTROL_SOCKET", provider, role, "control", False)
            for name in (writer, driver):
                endpoint(name, "PROVIDER_CHECK_SOCKET", provider, "check", "check", True)
                endpoint(name, "TINVEST_PROBE_SOCKET", provider, "probe", "probe", name == writer)
                mount(name, "/app/tokens", "tinvest/tokens", name == driver)
            mount(driver, "/app/catalog", "connectors/mcp", True)
            mount(driver, "/app/ca", "tinvest/ca", True)
    private = [root / name for name in ("publisher", "banks", "tinvest", "connectors/browser", "connectors/mcp")]
    for name, service in services.items():
        for item in service.get("volumes", []):
            if (name, item["target"]) in approved:
                continue
            origin = item.get("source", "")
            if name in LIVE_ONLY or origin.startswith("live_") or item["target"].startswith("/app/live/"):
                raise ValueError("Постороннее подключение закрытого канала")
            if item["type"] == "bind":
                path = Path(origin)
                if any(path.is_relative_to(parent) or parent.is_relative_to(path) for parent in private):
                    raise ValueError("Постороннее подключение приватного каталога")
    _live_keys(project / ".secrets", public, services["tinvest-mcp-driver"]["environment"]["TINVEST_CA_FILE"])


def release_services(
    config: dict, profiles: list[str], live: bool = False, *, source: Path | None = None, project: Path | None = None,
) -> list[str]:
    """Проверяет состав разрешённой модели Compose до запуска контейнеров."""
    services = set(config["services"])
    required = ONE_SHOTS | {"document-worker", "caddy-app", "caddy-rag", "agent-runtime"}
    user = {"user-signer", "user-delivery", "user-server", "user-edge"}
    if not required <= services or services & user != (user if "user" in profiles else set()):
        sys.exit("Состав сервисов Compose не соответствует профилям выпуска")
    expected = "true" if "user" in profiles else "false"
    for name in ("postgres-db", "caddy-app", "user-edge"):
        if name in services and config["services"][name]["environment"]["USER_API_ENABLED"] != expected:
            sys.exit("Значение USER_API_ENABLED в Compose не соответствует профилям выпуска")
    for name in ("user-edge", "user-server"):
        if name in services and config["services"][name]["environment"].get("USER_LIVE_PROVIDERS", "false") != (
            "true" if live else "false"
        ):
            sys.exit("Несоответствие USER_LIVE_PROVIDERS в Compose")
    if live:
        try:
            _live_services(config["services"], profiles, source or PROJECT_ROOT, project or PROJECT_ROOT)
        except (KeyError, OSError, ValueError, TypeError, UnsupportedAlgorithm):
            sys.exit("Проверьте профили, адреса, ключи, права и подключения поставщиков")
    elif services & LIVE_ONLY:
        sys.exit("Неожиданные сервисы поставщиков")
    if "user" in profiles:
        check_operator_keys(config)
    return sorted(services)


def container_is_ready(raw_status: str) -> bool:
    """Сообщает, можно ли считать контейнер готовым.

    Контейнер с healthcheck готов только в состоянии healthy.
    Контейнер без healthcheck готов только в состоянии running.

    Аргументы:
        raw_status: Строка inspect вида health:healthy или state:running.

    Возвращает:
        True, если состояние допускает приём трафика или штатную работу воркера.
    """
    text = raw_status.strip()
    if text.startswith("health:"):
        return text.split(":", 1)[1] == "healthy"
    if text.startswith("state:"):
        return text.split(":", 1)[1] == "running"
    return False


def deployment_succeeded(service_status: dict[str, str], edge_ok: bool) -> bool:
    """Сообщает, что все обязательные сервисы и проверка Caddy /health успешны.

    Аргументы:
        service_status: Имя сервиса и его строка inspect.
        edge_ok: True, если wget внутри контейнера Caddy получил ответ /health.

    Возвращает:
        True, если каждый сервис готов и граница отвечает.
    """
    if not edge_ok:
        return False
    return bool(service_status) and all(service_ready(name, status) for name, status in service_status.items())


def service_ready(name: str, status: str) -> bool:
    """Принимает одноразовую задачу только после успешного завершения."""
    return status == "exited:0" if name in ONE_SHOTS else container_is_ready(status)


INSPECT_FORMAT = (
    '{{if eq .State.Status "exited"}}exited:{{.State.ExitCode}}'
    '{{else if and (eq .State.Status "running") .State.Health}}health:{{.State.Health.Status}}'
    '{{else}}state:{{.State.Status}}{{end}}'
)


def inspect_status(docker_bin: str, name: str) -> str:
    """Читает состояние контейнера и не подменяет healthcheck обычным running.

    Аргументы:
        docker_bin: Исполняемый файл Docker.
        name: Имя или идентификатор контейнера.

    Возвращает:
        Строку health:* или state:*. Пустую строку, если контейнер не найден.
    """
    completed = subprocess.run(
        [docker_bin, "inspect", f"--format={INSPECT_FORMAT}", name],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return ""
    return completed.stdout.strip()


def edge_health_ok(docker_bin: str) -> bool:
    """Проверяет /health на loopback внутри Caddy, а не на опубликованном порту хоста.

    Аргументы:
        docker_bin: Исполняемый файл Docker.

    Возвращает:
        True, если процесс внутри контейнера ответил OK.
    """
    for edge in ("caddy-app", "caddy-rag"):
        completed = subprocess.run(
            [docker_bin, "exec", edge, "wget", "-qO-", "http://127.0.0.1/health"],
            capture_output=True, text=True, check=False,
        )
        if completed.returncode or completed.stdout.strip() != "OK":
            return False
    return True


def read_env_value(env_path: Path, key: str, default: str) -> str:
    """Читает одно значение из .env и не печатает остальные секреты.

    Аргументы:
        env_path: Файл окружения.
        key: Имя переменной.
        default: Значение, если ключ отсутствует.

    Возвращает:
        Значение ключа без кавычек либо default.
    """
    if not env_path.is_file():
        return default
    prefix = f"{key}="
    for line in env_path.read_text(encoding="utf-8").splitlines():
        if line.startswith(prefix):
            return line[len(prefix):].strip().strip('"').strip("'")
    return default


def read_rag_client_cert_sha256(docker_bin: str, compose_cmd: list[str], project: Path) -> str:
    """Читает SHA-256 отпечаток сертификата rag_runtime, выпущенного root-ca.

    Аргументы:
        docker_bin: Исполняемый файл Docker.
        compose_cmd: Команда Docker Compose.
        project: Корень проекта.

    Возвращает:
        Строку из 64 строчных hex-символов или пустую строку, если файл не найден.
    """
    candidates = (
        [docker_bin, "exec", "rag-api", "cat", "/certs/rag_runtime.sha256"],
        compose_cmd + ["exec", "-T", "rag-api", "cat", "/certs/rag_runtime.sha256"],
        [docker_bin, "exec", "app-server", "cat", "/certs/rag_runtime.sha256"],
        compose_cmd + ["exec", "-T", "app-server", "cat", "/certs/rag_runtime.sha256"],
        compose_cmd
        + [
            "run",
            "--rm",
            "-T",
            "--no-deps",
            "--entrypoint",
            "cat",
            "root-ca",
            "/export/ca_public/rag_runtime.sha256",
        ],
    )
    for cmd in candidates:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(project),
            check=False,
        )
        if completed.returncode == 0:
            candidate = completed.stdout.strip().lower()
            if _SHA256_HEX_RE.fullmatch(candidate):
                return candidate
    return ""


def sync_rag_client_cert_sha256(
    project: Path,
    docker_bin: str,
    compose_cmd: list[str],
) -> tuple[str, bool]:
    """Сверяет и синхронизирует RAG_CLIENT_CERT_SHA256 в .env с отпечатком от root-ca.

    Если в .env уже было записано другое непустое значение, пересоздаёт app-server,
    чтобы переменная окружения в процессе обновилась без ручного вмешательства.

    Аргументы:
        project: Корень проекта с файлом ``.env``.
        docker_bin: Исполняемый файл Docker.
        compose_cmd: Команда Docker Compose.

    Возвращает:
        Пару ``(sha256, restarted)``, где ``restarted`` показывает перезапуск app-server.

    Вызывает:
        SystemExit: Отпечаток ``rag_runtime.sha256`` отсутствует или пересоздание не удалось.
    """
    actual_sha = read_rag_client_cert_sha256(docker_bin, compose_cmd, project)
    if not actual_sha:
        print("[-] Не удалось прочитать валидный отпечаток /certs/rag_runtime.sha256 после выпуска root-ca.")
        sys.exit(1)

    env_path = project / ".env"
    previous_sha = read_env_value(env_path, "RAG_CLIENT_CERT_SHA256", "").strip().lower()
    if previous_sha == actual_sha:
        print("[+] RAG_CLIENT_CERT_SHA256 подтверждён и совпадает с rag_runtime.sha256.")
        return actual_sha, False

    upsert_env_value(env_path, "RAG_CLIENT_CERT_SHA256", actual_sha)
    print("[+] RAG_CLIENT_CERT_SHA256 синхронизирован с /certs/rag_runtime.sha256 в .env.")
    if previous_sha:
        print("    Обнаружено изменение отпечатка; пересоздаются rag-api и app-server для обновления окружения...")
        recreated = subprocess.run(
            compose_cmd + ["up", "-d", "--no-build", "--pull", "never", "--no-deps", "rag-api", "app-server"],
            cwd=str(project),
            check=False,
        )
        if recreated.returncode != 0:
            print("[-] Не удалось пересоздать rag-api и app-server после обновления RAG_CLIENT_CERT_SHA256.")
            sys.exit(1)
        return actual_sha, True
    return actual_sha, False


def collect_service_status(docker_bin: str, compose_cmd: list[str], services: list[str]) -> dict[str, str]:
    """Ищет контейнеры текущего проекта, включая завершившиеся задачи."""
    report = {}
    for service in services:
        result = subprocess.run(
            compose_cmd + ["ps", "--all", "--quiet", service],
            capture_output=True, text=True, cwd=str(PROJECT_ROOT), check=False,
        )
        ids = result.stdout.split()
        report[service] = inspect_status(docker_bin, ids[0]) if not result.returncode and len(ids) == 1 else ""
    return report


def wait_ready(compose_cmd: list[str], services: list[str], timeout: int) -> None:
    """Ждёт готовности всех сервисов и обоих шлюзов не дольше заданного числа секунд между опросами."""
    deadline = time.monotonic() + timeout
    pending = services
    while time.monotonic() < deadline:
        report = collect_service_status("docker", compose_cmd, services)
        if deployment_succeeded(report, edge_health_ok("docker")):
            return
        pending = [name for name, status in report.items() if not service_ready(name, status)]
        time.sleep(3)
    sys.exit(f"Сервисы не стали готовы за {timeout} с: {', '.join(pending) or 'граница Caddy'}.")


def run_deployment(skip_build: bool = False, no_docker: bool = False, timeout: int = 180) -> None:
    """Готовит окружение и поднимает стек, если проект и Docker лежат на одном открытом LUKS.

    Пароль администратора и ключи не печатает. Сертификаты PKI выпускает контейнер root-ca.

    Аргументы:
        skip_build: Не передаёт --build в docker compose up.
        no_docker: Готовит только .env и не проверяет LUKS.
        timeout: Сколько секунд ждать готовности сервисов.

    Вызывает:
        SystemExit: Docker Compose недоступен, конфигурация невалидна,
            каталог Docker или проект не на LUKS, нет ключа GCP,
            compose up завершился с ошибкой или сервис не стал готов.

    Побочные эффекты:
        Записывает .env на диске проекта. Боевой запуск допускается только когда
        этот диск уже является открытым LUKS-томом.
    """
    print("=" * 78)
    print("    FINANCE AI — РАЗВЁРТЫВАНИЕ НА VPS")
    print("=" * 78)

    if not no_docker:
        print("\n[1/4] Проверка LUKS для каталога Docker и каталога проекта...")
        mount = assert_docker_root_on_open_luks()
        assert_project_on_mount(str(PROJECT_ROOT.resolve()), mount)
    else:
        print("\n[1/4] Режим --no-docker: проверка LUKS пропущена.")

    print("\n[2/4] Секреты окружения и устаревшие хостовые ключи...")
    profiles = release_profiles(PROJECT_ROOT / ".env")
    live = _release_settings(PROJECT_ROOT / ".env").get("USER_LIVE_PROVIDERS") == "true"
    for key in ("COMPOSE_PROFILES", "USER_API_ENABLED", "USER_LIVE_PROVIDERS", "LIVE_COMMIT_PROVIDERS",
                "USER_DEFAULT_TIER", "USER_DEFAULT_MODES", "CONNECTOR_BROWSER_ORIGINS", "TINVEST_CA_FILE",
                "AGENT_RUNTIME_CONNECTOR_WRITES", *PUBLIC_KEYS):
        os.environ.pop(key, None)
    remove_legacy_host_certs(PROJECT_ROOT)
    sec_info = setup_vps(str(PROJECT_ROOT))
    print(f"      Инициализировано параметров: {len(sec_info)}")
    if no_docker:
        print("\n[+] Флаг --no-docker установлен. Конфигурация .env готова, запуск Docker пропущен.")
        return

    print("\n[3/4] Проверка ключа GCP и запуск контейнеров...")
    require_gcp_service_account(PROJECT_ROOT)
    compose_cmd = find_docker_compose_cmd()
    if not compose_cmd:
        print("[-] Docker Compose не найден.")
        print("    Подготовка хоста: sudo bash scripts/deploy/bootstrap_host.sh")
        sys.exit(1)
    docker_bin = "docker"

    compose_cmd.extend(["--env-file", str(PROJECT_ROOT / ".env"), "-f", str(PROJECT_ROOT / "docker-compose.yml")])
    if live:
        compose_cmd.extend(["-f", str(PROJECT_ROOT / "docker-compose.live.yml")])
    for profile in profiles:
        compose_cmd.extend(["--profile", profile])
    validation = subprocess.run(
        compose_cmd + ["config", "--format", "json"], cwd=str(PROJECT_ROOT), capture_output=True, check=False,
    )
    if validation.returncode:
        sys.exit("Docker Compose не принял конфигурацию.")
    services = release_services(json.loads(validation.stdout), profiles, live)
    up_cmd = compose_cmd + ["up", "-d"]
    up_cmd.extend(["--no-build", "--pull", "never"] if skip_build else ["--build"])
    up_cmd.append("--remove-orphans")
    print(f"      Выполнение команды: {' '.join(up_cmd)}")
    started = subprocess.run(up_cmd, cwd=str(PROJECT_ROOT), check=False)
    if started.returncode != 0:
        print("[-] docker compose up завершился с ошибкой.")
        sys.exit(1)

    print("\n[4/4] Ожидание healthcheck и ответа Caddy /health внутри контейнера...")
    wait_ready(compose_cmd, services, timeout)
    if live:
        verify = (
            "from src.user.server.live_settings import LiveSettings, Provider, get_args; "
            "config = LiveSettings.from_env(); config.validate(); config.check_socket(config.publisher); "
            "[config.check_socket(config.path(p, r)) for p in get_args(Provider) for r in ('control', 'check')]"
        )
        result = subprocess.run(
            compose_cmd + ["exec", "-T", "user-server", "python", "-c", verify],
            cwd=str(PROJECT_ROOT), capture_output=True, check=False,
        )
        if result.returncode:
            sys.exit("Закрытые сокеты поставщиков не готовы")
    _, admin_restarted = sync_rag_client_cert_sha256(PROJECT_ROOT, docker_bin, compose_cmd)
    if admin_restarted:
        wait_ready(compose_cmd, services, timeout)

    domain = read_env_value(PROJECT_ROOT / ".env", "ADMIN_DOMAIN", "admin.fin-ai-agent.ru")
    print("\n" + "=" * 78)
    print("    РАЗВЁРТЫВАНИЕ ЗАВЕРШЕНО")
    print("=" * 78)
    print(f"  • Вход администратора:          https://{domain}")
    print("  • Сертификаты PKI:              тома Docker certs_data и root_ca_data")
    print("  • Секреты:                      .env и data/ на открытом LUKS-томе, в git не входят")
    print("  • Двухфакторная аутентификация: .venv/bin/python scripts/security/setup_2fa.py")
    print(f"  • Журнал:                       {' '.join(compose_cmd)} logs -f app-server caddy-app caddy-rag")
    print("  • После перезагрузки сервера:   sudo bash scripts/deploy/unlock_volumes.sh")
    print("=" * 78)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Zero-Trust VPS Production Deployment Orchestrator")
    parser.add_argument("--skip-build", action="store_true", help="Пропустить сборку Docker образов")
    parser.add_argument(
        "--no-docker",
        action="store_true",
        help="Только настроить окружение и сертификаты без запуска Docker",
    )
    parser.add_argument("--timeout", type=int, default=180, help="Таймаут проверки контейнеров в секундах")

    args = parser.parse_args()
    run_deployment(skip_build=args.skip_build, no_docker=args.no_docker, timeout=args.timeout)
