#!/usr/bin/env python3
"""Локально создаёт хранилище ключей Android и публикует проверенный подписанный APK.

Команды:
    python scripts/workstation/sign_android_local.py init
    python scripts/workstation/sign_android_local.py publish --version-code 2

Хранилище и пароль хранятся вне репозитория. Резервную копию ключа держат в
офлайн-шифрованном виде, а пароль — отдельно от этой копии. Скрипт не
перезаписывает существующее хранилище и не создаёт его повторно.
"""

from __future__ import annotations

import argparse
from base64 import urlsafe_b64encode
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import getpass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

CommandRunner = Callable[[Sequence[str], Path | None, Mapping[str, str] | None], subprocess.CompletedProcess[str]]
PasswordReader = Callable[[str], str]

KEY_ALIAS = "financeai-release"
KEYSTORE_NAME = "financeai-release.p12"
LOCK_NAME = ".android-release.lock"
PASSWORD_PREFIX = "android-pass-"
DEFAULT_PACKAGE = "org.financeai.client"
DEFAULT_ENROLL_ORIGIN = "https://enroll.finance-ai.site"
PROJECT_RELATIVE = Path("src/user/client/FinanceAI.csproj")
ANDROID_FRAMEWORK = "net11.0-android"
KEY_SIZE = 3072
VALIDITY_DAYS = 10000
MIN_PASSWORD_LENGTH = 12
REPARSE_ATTRIBUTE = 0x400
FINGERPRINT_RE = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){31}$")
APK_HASH_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
NEUTRAL_DN = "CN=Finance AI Android Release, OU=Release, O=Finance AI, C=US"
DEBUG_MARKERS = ("androiddebugkey", "android debug", "cn=android debug")
PUBLIC_ENV_ALLOWLIST = frozenset({
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "HOME",
    "USERPROFILE", "LOCALAPPDATA", "APPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
    "DOTNET_ROOT", "DOTNET_CLI_HOME", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE",
    "NUGET_PACKAGES", "JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT",
    "LANG", "LC_ALL", "PYTHONUTF8",
})
SECRET_MARKERS = (
    "storepass", "keypass", "password", "passwd", "secret",
)


class SigningError(ValueError):
    """Описывает отказ локальной подписи Android без раскрытия секретов."""


@dataclass(frozen=True)
class CertificateDigests:
    """Хранит один SHA-256 сертификата в двух публичных представлениях."""

    raw: bytes
    fingerprint: str
    apk_key_hash: str


@dataclass(frozen=True)
class PublishResult:
    """Хранит проверенный путь APK и публичные значения ассоциации."""

    apk_path: Path
    fingerprint: str
    assetlinks: str
    webauthn_origins: str


def repository_root() -> Path:
    """Возвращает корень репозитория относительно этого скрипта."""
    return Path(__file__).resolve().parents[2]


def default_private_root() -> Path:
    """Возвращает пользовательский каталог выпуска Android вне checkout.

    Возвращает:
        Путь `%LOCALAPPDATA%/FinanceAI/AndroidRelease` либо запасной каталог данных.
    """
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        return Path(local_app_data) / "FinanceAI" / "AndroidRelease"
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data:
        return Path(xdg_data) / "FinanceAI" / "AndroidRelease"
    return Path.home() / ".local" / "share" / "FinanceAI" / "AndroidRelease"


def _is_reparse_or_symlink(path: Path) -> bool:
    """Определяет символическую ссылку, junction или иной reparse point."""
    try:
        if path.is_symlink() or os.path.islink(path):
            return True
        status = path.lstat()
    except OSError:
        return False
    attributes = getattr(status, "st_file_attributes", 0)
    return bool(attributes & REPARSE_ATTRIBUTE)


def _walk_existing(path: Path) -> list[Path]:
    """Возвращает существующие компоненты пути от корня к цели."""
    current = path
    items: list[Path] = []
    while True:
        if current.exists() or current.is_symlink() or os.path.lexists(current):
            items.append(current)
        if current.parent == current:
            break
        current = current.parent
    items.reverse()
    return items


def reject_unsafe_path(path: Path, *, must_exist: bool = False) -> Path:
    """Проверяет, что путь не проходит через ссылку, junction или reparse point.

    Аргументы:
        path: Проверяемый путь.
        must_exist: Требовать существование конечного пути.

    Возвращает:
        Абсолютный путь без раскрытия ссылок.

    Вызывает:
        SigningError: Путь небезопасен или отсутствует при обязательном существовании.
    """
    absolute = Path(os.path.abspath(path))
    if must_exist and not absolute.exists():
        raise SigningError(f"Путь не найден: {absolute.name}.")
    for component in _walk_existing(absolute):
        if _is_reparse_or_symlink(component):
            raise SigningError("Путь проходит через символическую ссылку, junction или reparse point.")
    return absolute


def _inside_checkout(path: Path) -> bool:
    """Сообщает, что путь лежит внутри git-checkout."""
    resolved = path if path.exists() else path.parent
    try:
        current = resolved.resolve()
    except OSError:
        current = Path(os.path.abspath(resolved))
    for candidate in (current, *current.parents):
        git_marker = candidate / ".git"
        if git_marker.exists() or git_marker.is_symlink():
            return True
    repo = repository_root()
    try:
        current.relative_to(repo)
        return True
    except ValueError:
        return False


def reject_repository_path(path: Path) -> None:
    """Отклоняет путь внутри checkout репозитория.

    Аргументы:
        path: Каталог хранилища или вывода.

    Вызывает:
        SigningError: Путь принадлежит репозиторию.
    """
    if _inside_checkout(path):
        raise SigningError("Каталог ключей и вывода должен находиться вне checkout репозитория.")


def _posix_permissions_are_private(path: Path) -> bool:
    """Проверяет отсутствие групповых и общих прав на POSIX."""
    mode = path.stat().st_mode
    return (mode & (stat.S_IRWXG | stat.S_IRWXO)) == 0


def _windows_acl_is_private(path: Path) -> bool:
    """Проверяет, что ACL Windows не выдаёт доступ Everyone, Users или Authenticated Users."""
    completed = subprocess.run(
        ["icacls", str(path)],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if completed.returncode != 0:
        return False
    text = (completed.stdout or "") + (completed.stderr or "")
    lowered = text.lower()
    forbidden = ("everyone", "builtin\\users", "authenticated users", "пользователи")
    return not any(marker in lowered for marker in forbidden)


def permissions_are_private(path: Path) -> bool:
    """Сообщает, что существующий путь закрыт для посторонних субъектов.

    Аргументы:
        path: Файл или каталог с уже созданными правами.

    Возвращает:
        True, если права достаточно строгие.
    """
    if os.name == "nt":
        return _windows_acl_is_private(path)
    return _posix_permissions_are_private(path)


def apply_private_permissions(path: Path) -> None:
    """Выставляет закрытые права на каталог или файл.

    Аргументы:
        path: Созданный путь.

    Побочные эффекты:
        Меняет режим POSIX или ACL Windows.
    """
    if os.name == "nt":
        user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
        if not user:
            raise SigningError("Не удалось определить владельца для закрытых прав каталога.")
        grant = f"{user}:(OI)(CI)F" if path.is_dir() else f"{user}:F"
        completed = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", grant],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if completed.returncode != 0:
            raise SigningError("Не удалось выставить закрытые права Windows.")
        return
    os.chmod(path, 0o700 if path.is_dir() else 0o600)


def ensure_private_directory(path: Path) -> Path:
    """Создаёт или проверяет закрытый каталог вне репозитория.

    Аргументы:
        path: Целевой каталог хранилища или вывода.

    Возвращает:
        Абсолютный безопасный путь каталога.

    Вызывает:
        SigningError: Путь небезопасен, лежит в репозитории или имеет широкие права.

    Побочные эффекты:
        Создаёт каталог и выставляет закрытые права, если его ещё нет.
    """
    absolute = reject_unsafe_path(path)
    reject_repository_path(absolute)
    if absolute.exists():
        if not absolute.is_dir():
            raise SigningError("Ожидался каталог с закрытыми правами.")
        if not permissions_are_private(absolute):
            raise SigningError("Каталог имеет слишком широкие права доступа.")
        return absolute
    missing: list[Path] = []
    current = absolute
    while not current.exists():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent
    for created in reversed(missing):
        created.mkdir(exist_ok=False)
        apply_private_permissions(created)
        if not permissions_are_private(created):
            raise SigningError("Не удалось закрыть права созданного каталога.")
    return absolute


class ExclusiveLock:
    """Удерживает эксклюзивную блокировку каталога выпуска на время операции."""

    def __init__(self, directory: Path) -> None:
        """Готовит путь файла блокировки внутри закрытого каталога.

        Аргументы:
            directory: Закрытый каталог хранилища.
        """
        self._path = directory / LOCK_NAME
        self._fd: int | None = None

    def __enter__(self) -> ExclusiveLock:
        """Захватывает блокировку без ожидания чужого владельца.

        Возвращает:
            Текущий объект блокировки.

        Вызывает:
            SigningError: Каталог уже занят другой операцией.
        """
        flags = os.O_RDWR | os.O_CREAT
        self._fd = os.open(self._path, flags, 0o600)
        try:
            if os.name != "nt":
                apply_private_permissions(self._path)
            if os.name == "nt":
                import msvcrt

                if os.fstat(self._fd).st_size == 0:
                    os.write(self._fd, b"0")
                    os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(self._fd)
            self._fd = None
            raise SigningError("Каталог выпуска Android уже занят другой операцией.") from exc
        return self

    def __exit__(self, *_exc: object) -> None:
        """Снимает блокировку и закрывает дескриптор."""
        if self._fd is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            os.close(self._fd)
            self._fd = None


def password_is_strong(password: str) -> bool:
    """Проверяет длину и разнообразие классов символов пароля хранилища."""
    if len(password) < MIN_PASSWORD_LENGTH or password.strip() != password:
        return False
    classes = (
        any(char.islower() for char in password),
        any(char.isupper() for char in password),
        any(char.isdigit() for char in password),
        any(not char.isalnum() for char in password),
    )
    return all(classes) and password.isascii() and password.isprintable()


def read_interactive_password(*, confirm: bool, reader: PasswordReader | None = None) -> str:
    """Читает пароль без эха и при необходимости требует подтверждение.

    Аргументы:
        confirm: Запросить повтор пароля.
        reader: Подменяемый источник для тестов. Без него используется только getpass.

    Возвращает:
        Подтверждённый стойкий пароль.

    Вызывает:
        SigningError: Ввод недоступен без эха, пароль слабый или подтверждение не совпало.
    """
    prompt = reader
    if prompt is None:
        if not sys.stdin.isatty():
            raise SigningError("Пароль хранилища принимается только интерактивно без отображения.")

        def prompt(message: str) -> str:
            """Читает пароль через getpass и не переходит к отображаемому вводу."""
            try:
                return getpass.getpass(message)
            except Exception as exc:
                raise SigningError("Не удалось прочитать пароль без отображения.") from exc

    first = prompt("Пароль хранилища ключей Android: ")
    if confirm:
        second = prompt("Повторите пароль хранилища ключей Android: ")
        if first != second:
            raise SigningError("Подтверждение пароля не совпало.")
    if not password_is_strong(first):
        raise SigningError("Пароль хранилища недостаточно стойкий.")
    return first


def cleanup_stale_password_files(directory: Path) -> None:
    """Удаляет оставшиеся временные файлы пароля после прерванного запуска.

    Аргументы:
        directory: Закрытый каталог хранилища.

    Побочные эффекты:
        Удаляет файлы с префиксом временного пароля.
    """
    if not directory.is_dir():
        return
    for candidate in directory.iterdir():
        if candidate.is_file() and candidate.name.startswith(PASSWORD_PREFIX):
            try:
                candidate.unlink()
            except OSError:
                pass


def write_password_file(directory: Path, password: str) -> Path:
    """Создаёт закрытый временный файл с одной строкой пароля без BOM и перевода строки.

    Аргументы:
        directory: Закрытый каталог хранилища.
        password: Пароль хранилища и ключа.

    Возвращает:
        Путь к временному файлу.

    Побочные эффекты:
        Создаёт файл с закрытыми правами.
    """
    fd, raw_path = tempfile.mkstemp(prefix=PASSWORD_PREFIX, dir=directory)
    path = Path(raw_path)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(password.encode("utf-8"))
        apply_private_permissions(path)
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    return path


def remove_password_file(path: Path | None) -> None:
    """Удаляет временный файл пароля, если он ещё существует."""
    if path is None:
        return
    try:
        path.unlink()
    except OSError:
        pass


def redact_text(text: str, secrets: Sequence[str]) -> str:
    """Удаляет известные секреты и маркеры пароля из диагностического текста."""
    redacted = text
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "***")
    lowered = redacted.lower()
    if any(marker in lowered for marker in SECRET_MARKERS) and "***" not in redacted:
        return "Диагностика скрыта, потому что может содержать секрет."
    return redacted


def sanitized_environment(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Собирает окружение дочернего процесса без секретов подписи."""
    source = os.environ if base is None else base
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        upper = key.upper()
        if upper in PUBLIC_ENV_ALLOWLIST or upper.startswith("DOTNET_") or upper.startswith("NUGET_"):
            cleaned[key] = value
    cleaned["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    cleaned["DOTNET_NOLOGO"] = "1"
    cleaned["DOTNET_SKIP_FIRST_TIME_EXPERIENCE"] = "1"
    return cleaned


def default_runner(
    argv: Sequence[str],
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Запускает внешнюю команду без печати аргументов и возвращает завершённый процесс."""
    return subprocess.run(
        list(argv),
        cwd=None if cwd is None else str(cwd),
        env=None if env is None else dict(env),
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def resolve_tool(name: str) -> str:
    """Находит доверенную утилиту в PATH.

    Аргументы:
        name: Имя исполняемого файла.

    Возвращает:
        Путь или имя, если which не нашёл файл, но имя нужно тестам.

    Вызывает:
        SigningError: Утилита отсутствует.
    """
    found = shutil.which(name)
    if found:
        return found
    raise SigningError(f"Не найдена доверенная утилита {name}.")


def run_checked(
    argv: Sequence[str],
    runner: CommandRunner,
    action: str,
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    secrets: Sequence[str] = (),
) -> subprocess.CompletedProcess[str]:
    """Выполняет команду и поднимает отказ без сырого исключения и секретов."""
    completed = runner(argv, cwd, env)
    if completed.returncode != 0:
        detail = redact_text((completed.stderr or completed.stdout or "").strip(), secrets)
        suffix = f" {detail}" if detail and "***" not in detail and "скрыта" not in detail else ""
        raise SigningError(f"{action} завершилась с кодом {completed.returncode}.{suffix}".rstrip())
    return completed


def certificate_digests(der: bytes) -> CertificateDigests:
    """Считает SHA-256 DER один раз и возвращает hex-отпечаток и base64url.

    Аргументы:
        der: Двоичный сертификат.

    Возвращает:
        Согласованные публичные представления того же хеша.

    Вызывает:
        SigningError: Сертификат пуст.
    """
    if not der:
        raise SigningError("Экспортированный сертификат пуст.")
    digest = sha256(der).digest()
    fingerprint = ":".join(f"{byte:02X}" for byte in digest)
    apk_key_hash = urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return CertificateDigests(raw=digest, fingerprint=fingerprint, apk_key_hash=apk_key_hash)


def compact_assetlinks(fingerprint: str, package_name: str = DEFAULT_PACKAGE) -> str:
    """Собирает компактный JSON массив Digital Asset Links.

    Аргументы:
        fingerprint: SHA-256 в верхнем регистре с двоеточиями.
        package_name: Имя пакета Android.

    Возвращает:
        Компактный JSON без пробелов.

    Вызывает:
        SigningError: Отпечаток имеет недопустимый формат.
    """
    if not FINGERPRINT_RE.fullmatch(fingerprint):
        raise SigningError("Отпечаток сертификата имеет недопустимый формат.")
    payload = [
        {
            "relation": ["delegate_permission/common.get_login_creds"],
            "target": {
                "namespace": "android_app",
                "package_name": package_name,
                "sha256_cert_fingerprints": [fingerprint],
            },
        }
    ]
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def webauthn_origins(apk_key_hash: str, enroll_origin: str = DEFAULT_ENROLL_ORIGIN) -> str:
    """Собирает список origin WebAuthn с HTTPS RP и хешем ключа APK."""
    if not APK_HASH_RE.fullmatch(apk_key_hash):
        raise SigningError("Хеш ключа APK имеет недопустимый формат.")
    return f"{enroll_origin},android:apk-key-hash:{apk_key_hash}"


def read_application_id(project: Path) -> str:
    """Читает ApplicationId из проекта клиента.

    Аргументы:
        project: Путь к FinanceAI.csproj.

    Возвращает:
        Имя пакета Android.

    Вызывает:
        SigningError: Свойство отсутствует.
    """
    try:
        tree = ET.parse(project)
    except ET.ParseError as exc:
        raise SigningError("Не удалось прочитать ApplicationId проекта клиента.") from exc
    for element in tree.iter():
        if element.tag.endswith("ApplicationId") and (element.text or "").strip():
            return element.text.strip()
    raise SigningError("В проекте клиента не задан ApplicationId.")


def extract_signer_fingerprints(output: str) -> list[str]:
    """Извлекает все SHA-256 подписантов из вывода apksigner.

    Аргументы:
        output: Текст проверки APK.

    Возвращает:
        Список нормализованных отпечатков в верхнем регистре с двоеточиями.
    """
    patterns = (
        r"SHA-256 digest:\s*([0-9A-Fa-f:]+)",
        r"SHA256:\s*([0-9A-Fa-f:]+)",
        r"Signer #\d+ certificate SHA-256 digest:\s*([0-9A-Fa-f:]+)",
    )
    found: list[str] = []
    for pattern in patterns:
        for match in re.finditer(pattern, output):
            compact = re.sub(r"[^0-9A-Fa-f]", "", match.group(1)).upper()
            if len(compact) == 64:
                fingerprint = ":".join(compact[index:index + 2] for index in range(0, 64, 2))
                if fingerprint not in found:
                    found.append(fingerprint)
    return found


def parse_aapt_badging(output: str) -> tuple[str, str]:
    """Читает имя пакета и versionCode из вывода aapt.

    Аргументы:
        output: Текст `aapt dump badging`.

    Возвращает:
        Пару имя пакета и код версии.

    Вызывает:
        SigningError: Строка package не найдена.
    """
    match = re.search(r"package:\s+name='([^']+)'\s+versionCode='([^']+)'", output)
    if not match:
        raise SigningError("aapt не вернул имя пакета и код версии.")
    return match.group(1), match.group(2)


def find_single_apk(directory: Path) -> Path:
    """Находит ровно один APK в каталоге публикации.

    Аргументы:
        directory: Свежий каталог вывода.

    Возвращает:
        Путь к единственному APK.

    Вызывает:
        SigningError: APK нет или их несколько.
    """
    apks = sorted(path for path in directory.rglob("*.apk") if path.is_file())
    if len(apks) != 1:
        raise SigningError("Ожидался ровно один итоговый APK.")
    apk = apks[0]
    lowered = apk.name.lower()
    if "unsigned" in lowered or "debug" in lowered:
        raise SigningError("Найден неподписанный или отладочный APK.")
    return apk


def keystore_path(directory: Path) -> Path:
    """Возвращает путь PKCS12 внутри закрытого каталога."""
    return directory / KEYSTORE_NAME


def initialize_keystore(
    directory: Path,
    *,
    password_reader: PasswordReader | None = None,
    runner: CommandRunner | None = None,
    tool_resolver: Callable[[str], str] | None = None,
) -> Path:
    """Создаёт PKCS12 хранилище ключей, если его ещё нет.

    Аргументы:
        directory: Закрытый каталог хранилища.
        password_reader: Подменяемый ввод пароля.
        runner: Подменяемый исполнитель команд.
        tool_resolver: Подменяемый поиск утилит.

    Возвращает:
        Путь созданного хранилища.

    Вызывает:
        SigningError: Хранилище уже есть, путь небезопасен или генерация не удалась.

    Побочные эффекты:
        Создаёт каталог, временный файл пароля и PKCS12. Пароль в журнал не пишет.
    """
    private_dir = ensure_private_directory(directory)
    execute = default_runner if runner is None else runner
    resolve = resolve_tool if tool_resolver is None else tool_resolver
    password_file: Path | None = None
    with ExclusiveLock(private_dir):
        cleanup_stale_password_files(private_dir)
        target = keystore_path(private_dir)
        if target.exists() or target.is_symlink():
            raise SigningError("Хранилище ключей уже существует и не перезаписывается.")
        password = read_interactive_password(confirm=True, reader=password_reader)
        try:
            password_file = write_password_file(private_dir, password)
            keytool = resolve("keytool")
            argv = [
                keytool, "-genkeypair",
                "-alias", KEY_ALIAS,
                "-keyalg", "RSA",
                "-keysize", str(KEY_SIZE),
                "-sigalg", "SHA256withRSA",
                "-validity", str(VALIDITY_DAYS),
                "-storetype", "PKCS12",
                "-keystore", str(target),
                "-dname", NEUTRAL_DN,
                "-storepass:file", str(password_file),
                "-keypass:file", str(password_file),
            ]
            run_checked(
                argv, execute, "Создание хранилища ключей",
                env=sanitized_environment(), secrets=(password, str(password_file)),
            )
            if not target.is_file():
                raise SigningError("Хранилище ключей не появилось после генерации.")
            apply_private_permissions(target)
        finally:
            remove_password_file(password_file)
            cleanup_stale_password_files(private_dir)
    return target


def _fresh_output_directory(path: Path) -> Path:
    """Создаёт пустой внешний каталог публикации и отклоняет коллизию."""
    absolute = reject_unsafe_path(path)
    reject_repository_path(absolute)
    if absolute.exists():
        if not absolute.is_dir():
            raise SigningError("Каталог вывода пересекается с существующим путём.")
        if any(absolute.iterdir()):
            raise SigningError("Каталог вывода уже содержит файлы.")
        if not permissions_are_private(absolute):
            raise SigningError("Каталог вывода имеет слишком широкие права доступа.")
        return absolute
    return ensure_private_directory(absolute)


def publish_signed_apk(
    keystore_dir: Path,
    output_dir: Path,
    version_code: int,
    *,
    password_reader: PasswordReader | None = None,
    runner: CommandRunner | None = None,
    tool_resolver: Callable[[str], str] | None = None,
    project: Path | None = None,
    repo_root: Path | None = None,
) -> PublishResult:
    """Публикует, проверяет и описывает один подписанный APK.

    Аргументы:
        keystore_dir: Закрытый каталог существующего хранилища.
        output_dir: Свежий внешний каталог публикации.
        version_code: Положительный ApplicationVersion.
        password_reader: Подменяемый ввод пароля.
        runner: Подменяемый исполнитель команд.
        tool_resolver: Подменяемый поиск утилит.
        project: Путь к проекту клиента.
        repo_root: Корень репозитория для запуска publish.

    Возвращает:
        Проверенный путь APK и публичные значения ассоциации.

    Вызывает:
        SigningError: Хранилище отсутствует, публикация или проверка не прошли.

    Побочные эффекты:
        Создаёт каталог вывода и временный файл пароля. Существующий ключ не удаляет.
    """
    if version_code < 1:
        raise SigningError("Код версии должен быть положительным целым числом.")
    private_dir = reject_unsafe_path(keystore_dir, must_exist=True)
    reject_repository_path(private_dir)
    if not private_dir.is_dir():
        raise SigningError("Каталог хранилища ключей не найден. Сначала выполните init.")
    if not permissions_are_private(private_dir):
        raise SigningError("Каталог имеет слишком широкие права доступа.")
    execute = default_runner if runner is None else runner
    resolve = resolve_tool if tool_resolver is None else tool_resolver
    root = repository_root() if repo_root is None else repo_root
    project_path = (root / PROJECT_RELATIVE) if project is None else project
    password_file: Path | None = None
    started = time.time()
    with ExclusiveLock(private_dir):
        cleanup_stale_password_files(private_dir)
        store = keystore_path(private_dir)
        reject_unsafe_path(store, must_exist=True)
        if not store.is_file():
            raise SigningError("Хранилище ключей не найдено. Сначала выполните init.")
        if not permissions_are_private(store):
            raise SigningError("Хранилище ключей имеет слишком широкие права доступа.")
        destination = _fresh_output_directory(output_dir)
        password = read_interactive_password(confirm=False, reader=password_reader)
        package_name = read_application_id(project_path)
        der_path = destination / "signer.cer"
        secrets = (password,)
        try:
            password_file = write_password_file(private_dir, password)
            secrets = (password, str(password_file))
            keytool = resolve("keytool")
            run_checked(
                [
                    keytool, "-exportcert",
                    "-alias", KEY_ALIAS,
                    "-keystore", str(store),
                    "-storetype", "PKCS12",
                    "-storepass:file", str(password_file),
                    "-file", str(der_path),
                ],
                execute,
                "Экспорт сертификата",
                env=sanitized_environment(),
                secrets=secrets,
            )
            if not der_path.is_file():
                raise SigningError("Сертификат не экспортирован.")
            digests = certificate_digests(der_path.read_bytes())
            env = sanitized_environment()
            publish_argv = [
                resolve("dotnet"), "publish", str(project_path),
                "-c", "Release",
                "-f", ANDROID_FRAMEWORK,
                "-p:AndroidKeyStore=true",
                "-p:AndroidPackageFormat=apk",
                "-p:AndroidPackageFormats=apk",
                f"-p:AndroidSigningKeyStore={store}",
                f"-p:AndroidSigningKeyAlias={KEY_ALIAS}",
                f"-p:AndroidSigningStorePass=file:{password_file}",
                f"-p:AndroidSigningKeyPass=file:{password_file}",
                f"-p:ApplicationVersion={version_code}",
                "-o", str(destination),
            ]
            if any(password in item for item in publish_argv):
                raise SigningError("Пароль не должен попадать в аргументы публикации.")
            run_checked(
                publish_argv, execute, "Публикация Android",
                cwd=root, env=env, secrets=secrets,
            )
            apk = find_single_apk(destination)
            if apk.stat().st_mtime + 1 < started:
                raise SigningError("Найден устаревший APK.")
            apksigner_out = run_checked(
                [resolve("apksigner"), "verify", "--print-certs", str(apk)],
                execute,
                "Проверка apksigner",
                env=env,
                secrets=secrets,
            )
            combined = f"{apksigner_out.stdout or ''}\n{apksigner_out.stderr or ''}"
            if any(marker in combined.lower() for marker in DEBUG_MARKERS):
                raise SigningError("APK подписан отладочным сертификатом.")
            signers = extract_signer_fingerprints(combined)
            if len(signers) != 1:
                raise SigningError("APK должен иметь ровно одного подписанта.")
            if signers[0] != digests.fingerprint:
                raise SigningError("Отпечаток подписанта APK не совпадает с сертификатом хранилища.")
            aapt_out = run_checked(
                [resolve("aapt"), "dump", "badging", str(apk)],
                execute,
                "Проверка aapt",
                env=env,
                secrets=secrets,
            )
            actual_package, actual_version = parse_aapt_badging(
                f"{aapt_out.stdout or ''}\n{aapt_out.stderr or ''}"
            )
            if actual_package != package_name:
                raise SigningError("Имя пакета APK не совпадает с ApplicationId.")
            if actual_version != str(version_code):
                raise SigningError("Код версии APK не совпадает с ApplicationVersion.")
            der_path.unlink(missing_ok=True)
            return PublishResult(
                apk_path=apk,
                fingerprint=digests.fingerprint,
                assetlinks=compact_assetlinks(digests.fingerprint, package_name),
                webauthn_origins=webauthn_origins(digests.apk_key_hash),
            )
        finally:
            remove_password_file(password_file)
            cleanup_stale_password_files(private_dir)


def emit_publish_result(result: PublishResult) -> None:
    """Печатает только проверенный путь APK и публичные значения конфигурации."""
    print(str(result.apk_path))
    print(result.fingerprint)
    print(f"USER_ASSOCIATION_ASSETLINKS={result.assetlinks}")
    print(f"USER_WEBAUTHN_ORIGINS={result.webauthn_origins}")


def build_parser() -> argparse.ArgumentParser:
    """Создаёт CLI с командами init и publish."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keystore-dir", type=Path, default=None, help="Закрытый каталог хранилища.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    init_parser = subparsers.add_parser("init", help="Создать хранилище ключей.")
    init_parser.add_argument("--keystore-dir", type=Path, default=None)
    publish_parser = subparsers.add_parser("publish", help="Опубликовать и проверить APK.")
    publish_parser.add_argument("--version-code", type=int, required=True)
    publish_parser.add_argument("--keystore-dir", type=Path, default=None)
    publish_parser.add_argument("--output-dir", type=Path, default=None)
    return parser


def _selected_dir(args: argparse.Namespace) -> Path:
    """Возвращает явный или пользовательский каталог хранилища."""
    selected = args.keystore_dir
    return default_private_root() if selected is None else selected


def main(
    argv: list[str] | None = None,
    *,
    password_reader: PasswordReader | None = None,
    runner: CommandRunner | None = None,
    tool_resolver: Callable[[str], str] | None = None,
) -> int:
    """Точка входа локальной подписи Android.

    Аргументы:
        argv: Аргументы без имени программы.
        password_reader: Подменяемый ввод пароля.
        runner: Подменяемый исполнитель команд.
        tool_resolver: Подменяемый поиск утилит.

    Возвращает:
        0 при успехе и 1 при отказе.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    secrets: list[str] = []
    try:
        directory = _selected_dir(args)
        if args.command == "init":
            path = initialize_keystore(
                directory,
                password_reader=password_reader,
                runner=runner,
                tool_resolver=tool_resolver,
            )
            print(f"Хранилище ключей создано: {path}")
            print("Сохраните ключ в офлайн-шифрованной копии, а пароль держите отдельно.")
            return 0
        if args.command == "publish":
            output = args.output_dir
            if output is None:
                stamp = time.strftime("%Y%m%dT%H%M%S")
                output = directory / f"publish-{args.version_code}-{stamp}"
            result = publish_signed_apk(
                directory,
                output,
                args.version_code,
                password_reader=password_reader,
                runner=runner,
                tool_resolver=tool_resolver,
            )
            emit_publish_result(result)
            return 0
    except SigningError as exc:
        print(redact_text(str(exc), secrets), file=sys.stderr)
        return 1
    parser.error("Неизвестная команда.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
