"""Проверяет готовность доверенной подписи клиентов и целостность артефактов выпуска."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]

TRUSTED_SIGNING_ENV = "FINANCE_AI_REQUIRE_TRUSTED_SIGNING"
SIGNING_TARGETS: tuple[str, ...] = (
    "admin-windows",
    "admin-macos",
    "user-android",
    "user-ios",
    "user-maccatalyst",
    "user-windows",
)
ANDROID_TARGETS = frozenset({"user-android"})
APPLE_TARGETS = frozenset({"admin-macos", "user-ios", "user-maccatalyst"})
WINDOWS_TARGETS = frozenset({"admin-windows", "user-windows"})
PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "changeme",
    "placeholder",
    "replace-me",
    "replace_me",
    "todo",
    "example",
    "dummy",
    "not-a-secret",
    "your-password",
    "insert-secret",
)
DEBUG_ANDROID_ALIASES = frozenset({"androiddebugkey", "androiddebug", "debug"})
DEBUG_ANDROID_KEYSTORE_NAMES = frozenset({"debug.keystore", "debug.jks"})
SELF_SIGNED_MARKERS: tuple[str, ...] = (
    "self-signed",
    "self signed",
    "localhost",
    "test certificate",
    "do not trust",
    "untrusted",
)
APPLE_ADHOC_IDENTITIES = frozenset({"-", "adhoc", "ad-hoc", "ad hoc"})
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
RFC3161_TIMESTAMP_MARKERS: tuple[str, ...] = (
    "timestamp",
    "rfc 3161",
    "rfc3161",
    "countersignature",
)
SECRET_ENV_NAMES: frozenset[str] = frozenset(
    {
        "ANDROID_KEYSTORE_PASSWORD",
        "ANDROID_KEY_PASSWORD",
        "ANDROID_KEYSTORE_BASE64",
        "APPLE_CERTIFICATE_PASSWORD",
        "APPLE_CERTIFICATE_BASE64",
        "APPLE_PROVISIONING_PROFILE_BASE64",
        "APPLE_NOTARY_API_KEY_BASE64",
        "APPLE_APP_SPECIFIC_PASSWORD",
        "WINDOWS_SIGNING_PFX_PASSWORD",
        "WINDOWS_SIGNING_PFX_BASE64",
    }
)


class SigningError(ValueError):
    """Описывает отказ проверки подписи без раскрытия секретных значений."""


def trusted_signing_required(environ: Mapping[str, str] | None = None) -> bool:
    """Возвращает истину, если включён fail-closed режим доверенной подписи.

    Аргументы:
        environ: Карта переменных окружения. По умолчанию используется `os.environ`.

    Возвращает:
        `True`, если `FINANCE_AI_REQUIRE_TRUSTED_SIGNING` равно `true`, `1` или `yes`.
    """
    values = os.environ if environ is None else environ
    flag = values.get(TRUSTED_SIGNING_ENV, "").strip().lower()
    return flag in {"1", "true", "yes", "on"}


def normalize_sha256(value: str) -> str:
    """Приводит отпечаток SHA-256 к нижнему регистру без разделителей.

    Аргументы:
        value: Шестнадцатеричный отпечаток, возможно с двоеточиями или пробелами.

    Возвращает:
        64 символа нижнего регистра.

    Вызывает:
        SigningError: Если после нормализации отпечаток не является SHA-256.
    """
    compact = re.sub(r"[^0-9A-Fa-f]", "", value).lower()
    if not SHA256_HEX.fullmatch(compact):
        raise SigningError("Отпечаток SHA-256 сертификата имеет недопустимый формат.")
    return compact


def _env_value(environ: Mapping[str, str], name: str) -> str:
    """Возвращает обрезанное значение переменной окружения без записи секрета в журнал."""
    return environ.get(name, "").strip()


def _is_placeholder(value: str) -> bool:
    """Определяет пустое, шаблонное или отладочное значение настройки подписи."""
    lowered = value.strip().lower()
    if not lowered:
        return True
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def _require_present(environ: Mapping[str, str], names: Sequence[str], errors: list[str]) -> None:
    """Добавляет ошибки для отсутствующих или шаблонных обязательных переменных."""
    for name in names:
        value = _env_value(environ, name)
        if _is_placeholder(value):
            errors.append(f"Не задана или содержит шаблон переменная {name}.")


def _reject_placeholder_if_set(environ: Mapping[str, str], names: Sequence[str], errors: list[str]) -> None:
    """Отклоняет шаблонные значения необязательных, но заданных переменных материалов."""
    for name in names:
        value = _env_value(environ, name)
        if value and _is_placeholder(value):
            errors.append(f"Переменная {name} содержит шаблонное значение.")


def _first_present(environ: Mapping[str, str], names: Sequence[str]) -> str:
    """Возвращает первое непустое и нешаблонное значение из списка переменных окружения."""
    for name in names:
        value = _env_value(environ, name)
        if value and not _is_placeholder(value):
            return value
    return ""


def _path_if_set(environ: Mapping[str, str], name: str) -> Path | None:
    """Возвращает путь из переменной окружения, если он задан."""
    value = _env_value(environ, name)
    if not value:
        return None
    return Path(value)


def _reject_debug_android(environ: Mapping[str, str], errors: list[str]) -> None:
    """Отклоняет отладочный alias и debug.keystore в доверенном режиме Android."""
    alias = _env_value(environ, "ANDROID_KEY_ALIAS").lower()
    if alias in DEBUG_ANDROID_ALIASES or "debug" in alias:
        errors.append("Отладочный alias ключа Android запрещён в доверенном режиме.")
    keystore = _first_present(environ, ("ANDROID_KEYSTORE_PATH", "ANDROID_RELEASE_KEYSTORE_PATH"))
    if keystore:
        keystore_name = Path(keystore).name.lower()
        if keystore_name in DEBUG_ANDROID_KEYSTORE_NAMES or "debug" in keystore_name:
            errors.append("Отладочное хранилище ключей Android запрещено в доверенном режиме.")
    if _env_value(environ, "ANDROID_SIGNING_USE_DEBUG_KEYSTORE").lower() in {"1", "true", "yes"}:
        errors.append("Флаг отладочного хранилища Android запрещён в доверенном режиме.")


def _reject_self_signed_windows(environ: Mapping[str, str], errors: list[str]) -> None:
    """Отклоняет самоподписанный или тестовый сертификат Windows в доверенном режиме."""
    if _env_value(environ, "WINDOWS_SIGNING_ALLOW_SELF_SIGNED").lower() in {"1", "true", "yes"}:
        errors.append("Самоподписанный сертификат Windows запрещён в доверенном режиме.")
    subject = _env_value(environ, "WINDOWS_SIGNING_CERT_SUBJECT").lower()
    issuer = _env_value(environ, "WINDOWS_SIGNING_CERT_ISSUER").lower()
    for marker in SELF_SIGNED_MARKERS:
        if marker in subject or marker in issuer:
            errors.append("Тестовый или самоподписанный сертификат Windows запрещён в доверенном режиме.")
            break
    if subject and issuer and subject == issuer:
        errors.append("Самоподписанный сертификат Windows запрещён в доверенном режиме.")
    cert_path = _first_present(environ, ("WINDOWS_SIGNING_PFX_PATH", "WINDOWS_SIGNING_CERT_PATH"))
    if cert_path:
        cert_name = Path(cert_path).name.lower()
        if any(marker.replace(" ", "") in cert_name.replace(" ", "") for marker in ("selfsigned", "testcert", "debug")):
            errors.append("Тестовый файл сертификата Windows запрещён в доверенном режиме.")


def _reject_adhoc_apple(environ: Mapping[str, str], errors: list[str]) -> None:
    """Отклоняет ad-hoc идентичность Apple в доверенном режиме."""
    identity = _env_value(environ, "APPLE_CODESIGN_IDENTITY").lower()
    if identity in APPLE_ADHOC_IDENTITIES or identity.startswith("mac developer"):
        errors.append("Ad-hoc или отладочная идентичность Apple запрещена в доверенном режиме.")
    trusted_markers = ("developer id", "apple distribution", "iphone distribution", "3rd party mac")
    if identity and "apple development" in identity:
        errors.append("Сертификат Apple Development запрещён для доверенного выпуска.")
    elif identity and not any(marker in identity for marker in trusted_markers):
        errors.append("Идентичность Apple не является Developer ID или Distribution.")


def _android_material_present(environ: Mapping[str, str]) -> bool:
    """Проверяет наличие пути или base64-хранилища ключей Android."""
    return bool(
        _first_present(
            environ,
            ("ANDROID_KEYSTORE_PATH", "ANDROID_RELEASE_KEYSTORE_PATH", "ANDROID_KEYSTORE_BASE64"),
        )
    )


def _apple_certificate_present(environ: Mapping[str, str]) -> bool:
    """Проверяет наличие сертификата Apple в виде пути или base64."""
    return bool(_first_present(environ, ("APPLE_CERTIFICATE_PATH", "APPLE_CERTIFICATE_BASE64")))


def _apple_profile_present(environ: Mapping[str, str]) -> bool:
    """Проверяет наличие provisioning profile Apple."""
    return bool(
        _first_present(
            environ,
            ("APPLE_PROVISIONING_PROFILE_PATH", "APPLE_PROVISIONING_PROFILE_BASE64"),
        )
    )


def _usable_env(environ: Mapping[str, str], name: str) -> bool:
    """Проверяет, что переменная задана и не содержит шаблонное значение."""
    return not _is_placeholder(_env_value(environ, name))


def _apple_notary_present(environ: Mapping[str, str]) -> bool:
    """Проверяет учётные данные нотаризации notarytool без шаблонных значений."""
    api_key = _first_present(environ, ("APPLE_NOTARY_KEY_PATH", "APPLE_NOTARY_API_KEY_BASE64"))
    api_ready = bool(
        api_key and _usable_env(environ, "APPLE_NOTARY_KEY_ID") and _usable_env(environ, "APPLE_NOTARY_ISSUER_ID")
    )
    apple_id_ready = bool(
        _usable_env(environ, "APPLE_ID")
        and _usable_env(environ, "APPLE_APP_SPECIFIC_PASSWORD")
        and _usable_env(environ, "APPLE_TEAM_ID")
    )
    return api_ready or apple_id_ready


def _windows_certificate_present(environ: Mapping[str, str]) -> bool:
    """Проверяет наличие PFX или пути сертификата Authenticode."""
    return bool(
        _first_present(
            environ,
            ("WINDOWS_SIGNING_PFX_PATH", "WINDOWS_SIGNING_CERT_PATH", "WINDOWS_SIGNING_PFX_BASE64"),
        )
    )


def collect_preflight_errors(
    target: str,
    environ: Mapping[str, str] | None = None,
    *,
    trusted: bool | None = None,
) -> list[str]:
    """Собирает ошибки готовности среды подписи для одной цели выпуска.

    Аргументы:
        target: Цель из `SIGNING_TARGETS` либо `all`.
        environ: Карта переменных окружения.
        trusted: Принудительный режим. По умолчанию читается `FINANCE_AI_REQUIRE_TRUSTED_SIGNING`.

    Возвращает:
        Список текстовых ошибок. Пустой список означает успешную проверку.

    Вызывает:
        SigningError: Если цель неизвестна.
    """
    values = os.environ if environ is None else environ
    require_trusted = trusted_signing_required(values) if trusted is None else trusted
    targets = SIGNING_TARGETS if target == "all" else (target,)
    if target != "all" and target not in SIGNING_TARGETS:
        raise SigningError(f"Неизвестная цель подписи: {target}.")
    if not require_trusted:
        return []

    errors: list[str] = []
    for item in targets:
        if item in ANDROID_TARGETS:
            _reject_placeholder_if_set(
                values,
                ("ANDROID_KEYSTORE_PATH", "ANDROID_RELEASE_KEYSTORE_PATH", "ANDROID_KEYSTORE_BASE64"),
                errors,
            )
            if not _android_material_present(values):
                errors.append("Не задано хранилище ключей Android ANDROID_KEYSTORE_PATH или ANDROID_KEYSTORE_BASE64.")
            _require_present(
                values,
                ("ANDROID_KEY_ALIAS", "ANDROID_KEYSTORE_PASSWORD", "ANDROID_KEY_PASSWORD"),
                errors,
            )
            pin = _env_value(values, "ANDROID_EXPECTED_CERT_SHA256")
            if _is_placeholder(pin):
                errors.append("Не задан ожидаемый отпечаток ANDROID_EXPECTED_CERT_SHA256.")
            else:
                try:
                    normalize_sha256(pin)
                except SigningError:
                    errors.append("Переменная ANDROID_EXPECTED_CERT_SHA256 имеет недопустимый формат.")
            _reject_debug_android(values, errors)
        elif item in APPLE_TARGETS:
            _reject_placeholder_if_set(
                values,
                (
                    "APPLE_CERTIFICATE_PATH",
                    "APPLE_CERTIFICATE_BASE64",
                    "APPLE_PROVISIONING_PROFILE_PATH",
                    "APPLE_PROVISIONING_PROFILE_BASE64",
                    "APPLE_NOTARY_KEY_PATH",
                    "APPLE_NOTARY_API_KEY_BASE64",
                    "APPLE_NOTARY_KEY_ID",
                    "APPLE_NOTARY_ISSUER_ID",
                    "APPLE_ID",
                    "APPLE_APP_SPECIFIC_PASSWORD",
                    "APPLE_TEAM_ID",
                ),
                errors,
            )
            if not _apple_certificate_present(values):
                errors.append("Не задан сертификат Apple APPLE_CERTIFICATE_PATH или APPLE_CERTIFICATE_BASE64.")
            if not _apple_profile_present(values):
                errors.append(
                    "Не задан профиль APPLE_PROVISIONING_PROFILE_PATH или APPLE_PROVISIONING_PROFILE_BASE64."
                )
            _require_present(values, ("APPLE_CERTIFICATE_PASSWORD", "APPLE_CODESIGN_IDENTITY"), errors)
            if not _apple_notary_present(values):
                errors.append("Не заданы учётные данные нотаризации notarytool.")
            _reject_adhoc_apple(values, errors)
        elif item in WINDOWS_TARGETS:
            _reject_placeholder_if_set(
                values,
                ("WINDOWS_SIGNING_PFX_PATH", "WINDOWS_SIGNING_CERT_PATH", "WINDOWS_SIGNING_PFX_BASE64"),
                errors,
            )
            if not _windows_certificate_present(values):
                errors.append("Не задан сертификат WINDOWS_SIGNING_PFX_PATH или WINDOWS_SIGNING_PFX_BASE64.")
            _require_present(values, ("WINDOWS_SIGNING_PFX_PASSWORD", "WINDOWS_TIMESTAMP_URL"), errors)
            timestamp_url = _env_value(values, "WINDOWS_TIMESTAMP_URL")
            if timestamp_url and not timestamp_url.lower().startswith("http"):
                errors.append("Адрес WINDOWS_TIMESTAMP_URL должен быть HTTP(S) сервером RFC 3161.")
            _reject_self_signed_windows(values, errors)
    return errors


def preflight(
    target: str,
    environ: Mapping[str, str] | None = None,
    *,
    trusted: bool | None = None,
) -> None:
    """Выполняет fail-closed проверку среды подписи и поднимает ошибку при пробелах.

    Аргументы:
        target: Цель выпуска или `all`.
        environ: Карта переменных окружения.
        trusted: Принудительный режим доверенной подписи.

    Вызывает:
        SigningError: Если среда неполная либо использует отладочные материалы.
    """
    errors = collect_preflight_errors(target, environ, trusted=trusted)
    if errors:
        raise SigningError("Проверка среды подписи не пройдена:\n" + "\n".join(f"- {item}" for item in errors))


def default_runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Запускает внешнюю команду проверки подписи и возвращает завершённый процесс."""
    return subprocess.run(
        list(argv),
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _run_checked(argv: Sequence[str], runner: CommandRunner, action: str) -> subprocess.CompletedProcess[str]:
    """Выполняет команду и поднимает `SigningError` при ненулевом коде без печати секретов."""
    completed = runner(argv)
    if completed.returncode != 0:
        raise SigningError(f"{action} завершилась с кодом {completed.returncode}.")
    return completed


def _combined_output(completed: subprocess.CompletedProcess[str]) -> str:
    """Объединяет stdout и stderr команды проверки."""
    return f"{completed.stdout or ''}\n{completed.stderr or ''}"


def extract_android_cert_sha256(output: str) -> str:
    """Извлекает SHA-256 сертификата из вывода `apksigner verify --print-certs`.

    Аргументы:
        output: Текст stdout/stderr команды проверки APK.

    Возвращает:
        Нормализованный отпечаток SHA-256.

    Вызывает:
        SigningError: Если отпечаток в выводе не найден.
    """
    patterns = (
        r"SHA-256 digest:\s*([0-9A-Fa-f:]+)",
        r"SHA256:\s*([0-9A-Fa-f:]+)",
        r"Signer #1 certificate SHA-256 digest:\s*([0-9A-Fa-f:]+)",
    )
    for pattern in patterns:
        match = re.search(pattern, output)
        if match:
            return normalize_sha256(match.group(1))
    raise SigningError("В выводе проверки Android не найден отпечаток SHA-256 сертификата.")


def verify_android_artifact(
    artifact: Path,
    expected_sha256: str,
    runner: CommandRunner | None = None,
) -> str:
    """Проверяет подпись APK/AAB и непрерывность отпечатка сертификата.

    Аргументы:
        artifact: Путь к APK или AAB.
        expected_sha256: Ожидаемый SHA-256 сертификата издателя.
        runner: Подменяемый исполнитель команд для тестов.

    Возвращает:
        Фактический нормализованный отпечаток сертификата.

    Вызывает:
        SigningError: Если файл отсутствует, подпись неверна или отпечаток не совпал.
    """
    if not artifact.is_file():
        raise SigningError(f"Артефакт Android не найден: {artifact.name}.")
    execute = default_runner if runner is None else runner
    suffix = artifact.suffix.lower()
    if suffix == ".aab":
        jarsigner = shutil.which("jarsigner") or "jarsigner"
        completed = _run_checked(
            [jarsigner, "-verify", "-verbose", "-certs", str(artifact)],
            execute,
            "Проверка jarsigner",
        )
        output = _combined_output(completed)
        if "jar is unsigned" in output.lower():
            raise SigningError("Пакет Android AAB не подписан.")
    else:
        apksigner = shutil.which("apksigner") or "apksigner"
        completed = _run_checked(
            [apksigner, "verify", "--print-certs", str(artifact)],
            execute,
            "Проверка apksigner",
        )
        output = _combined_output(completed)
    actual = extract_android_cert_sha256(output)
    expected = normalize_sha256(expected_sha256)
    if actual != expected:
        raise SigningError("Отпечаток сертификата Android не совпадает с закреплённым значением.")
    return actual


def verify_apple_artifact(
    artifact: Path,
    runner: CommandRunner | None = None,
    *,
    apple_kind: str = "macos",
    require_stapled: bool = False,
) -> None:
    """Проверяет подпись Apple с учётом типа артефакта и платформы.

    Аргументы:
        artifact: Путь к `.app`, `.ipa`, `.pkg` или иному подписанному артефакту.
        runner: Подменяемый исполнитель команд для тестов.
        apple_kind: `macos`, `ios` или `maccatalyst`.
        require_stapled: Требовать квитанцию stapler для нотаризованных комплектов.

    Вызывает:
        SigningError: Если любая из обязательных проверок завершилась отказом.
    """
    if not artifact.exists():
        raise SigningError(f"Артефакт Apple не найден: {artifact.name}.")
    if apple_kind not in {"macos", "ios", "maccatalyst"}:
        raise SigningError(f"Неизвестный тип Apple-артефакта: {apple_kind}.")
    execute = default_runner if runner is None else runner
    suffix = artifact.suffix.lower()
    if suffix == ".pkg":
        _run_checked(["pkgutil", "--check-signature", str(artifact)], execute, "Проверка pkgutil")
        _run_checked(["spctl", "--assess", "--type", "install", str(artifact)], execute, "Проверка spctl")
        _run_checked(["xcrun", "stapler", "validate", str(artifact)], execute, "Проверка stapler")
        return
    _run_checked(
        ["codesign", "--verify", "--deep", "--strict", str(artifact)],
        execute,
        "Проверка codesign",
    )
    if apple_kind == "ios" or suffix == ".ipa":
        return
    assess_type = "execute"
    _run_checked(
        ["spctl", "--assess", "--type", assess_type, str(artifact)],
        execute,
        "Проверка spctl",
    )
    staple_required = require_stapled or apple_kind == "macos" or suffix in {".dmg", ".pkg"}
    if staple_required:
        _run_checked(["xcrun", "stapler", "validate", str(artifact)], execute, "Проверка stapler")


def _windows_output_has_timestamp(output: str) -> bool:
    """Определяет наличие метки времени RFC 3161 в подробном выводе signtool."""
    lowered = output.lower()
    return any(marker in lowered for marker in RFC3161_TIMESTAMP_MARKERS)


def verify_windows_artifact(artifact: Path, runner: CommandRunner | None = None) -> None:
    """Проверяет Authenticode через `signtool verify /pa /all` и наличие timestamp.

    Аргументы:
        artifact: Путь к EXE или установщику.
        runner: Подменяемый исполнитель команд для тестов.

    Вызывает:
        SigningError: Если файл отсутствует, подпись недействительна или нет timestamp.
    """
    if not artifact.is_file():
        raise SigningError(f"Артефакт Windows не найден: {artifact.name}.")
    execute = default_runner if runner is None else runner
    signtool = shutil.which("signtool") or "signtool"
    completed = _run_checked(
        [signtool, "verify", "/pa", "/all", "/v", str(artifact)],
        execute,
        "Проверка signtool",
    )
    if not _windows_output_has_timestamp(_combined_output(completed)):
        raise SigningError("В подписи Windows отсутствует метка времени RFC 3161.")


def sha256_file(path: Path) -> str:
    """Вычисляет SHA-256 файла и возвращает шестнадцатеричную строку."""
    digest = sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def collect_release_hashes(root: Path, manifest_path: Path | None = None) -> dict[str, str]:
    """Собирает SHA-256 файлов каталога выпуска, исключая сам манифест.

    Аргументы:
        root: Каталог с артефактами.
        manifest_path: Путь манифеста, который не входит в список файлов.

    Возвращает:
        Словарь относительных POSIX-путей и шестнадцатеричных хешей.

    Вызывает:
        SigningError: Если корень не является каталогом.
    """
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        raise SigningError(f"Каталог манифеста не найден: {root}.")
    skip = None if manifest_path is None else manifest_path.resolve()
    files: dict[str, str] = {}
    for candidate in sorted(resolved_root.rglob("*")):
        if not candidate.is_file():
            continue
        if skip is not None and candidate.resolve() == skip:
            continue
        files[candidate.relative_to(resolved_root).as_posix()] = sha256_file(candidate)
    return files


def write_release_manifest(root: Path, manifest_path: Path) -> dict[str, Any]:
    """Записывает SHA-256 манифест файлов каталога выпуска.

    Аргументы:
        root: Каталог с артефактами.
        manifest_path: Путь к создаваемому JSON-манифесту.

    Возвращает:
        Словарь записанного манифеста.

    Вызывает:
        SigningError: Если корень не является каталогом.

    Побочные эффекты:
        Создаёт JSON-файл манифеста.
    """
    files = collect_release_hashes(root, manifest_path)
    manifest = {"schema": 1, "algorithm": "sha256", "file_count": len(files), "files": files}
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def verify_release_manifest(root: Path, manifest_path: Path) -> dict[str, Any]:
    """Сверяет SHA-256 манифест с фактическим содержимым каталога выпуска.

    Аргументы:
        root: Каталог с артефактами.
        manifest_path: Путь к JSON-манифесту.

    Возвращает:
        Прочитанный манифест.

    Вызывает:
        SigningError: Если манифест отсутствует, повреждён или хеши не совпадают.
    """
    if not manifest_path.is_file():
        raise SigningError(f"Манифест не найден: {manifest_path.name}.")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SigningError("Манифест выпуска содержит недопустимый JSON.") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise SigningError("Манифест выпуска не содержит словарь files.")
    expected_files = manifest["files"]
    actual_files = collect_release_hashes(root, manifest_path)
    if set(expected_files) != set(actual_files):
        raise SigningError("Состав файлов манифеста не совпадает с каталогом выпуска.")
    for name, digest in expected_files.items():
        if actual_files.get(name) != digest:
            raise SigningError(f"SHA-256 файла {name} не совпадает с манифестом.")
    return manifest


def verify_artifact(
    platform: str,
    artifact: Path,
    *,
    expected_sha256: str | None = None,
    runner: CommandRunner | None = None,
    require_stapled: bool = False,
) -> None:
    """Проверяет подпись артефакта выбранной платформы.

    Аргументы:
        platform: `android`, `windows`, `apple`, `macos`, `ios` или `maccatalyst`.
        artifact: Путь к проверяемому файлу или комплекту.
        expected_sha256: Ожидаемый отпечаток сертификата Android.
        runner: Подменяемый исполнитель команд.
        require_stapled: Требовать stapler для Mac Catalyst и нотаризованных комплектов.

    Вызывает:
        SigningError: Если платформа неизвестна или проверка не пройдена.
    """
    if platform == "android":
        if not expected_sha256:
            raise SigningError("Для проверки Android требуется ожидаемый отпечаток сертификата.")
        verify_android_artifact(artifact, expected_sha256, runner=runner)
        return
    apple_kinds = {"apple": "macos", "macos": "macos", "ios": "ios", "maccatalyst": "maccatalyst"}
    if platform in apple_kinds:
        verify_apple_artifact(
            artifact,
            runner=runner,
            apple_kind=apple_kinds[platform],
            require_stapled=require_stapled,
        )
        return
    if platform == "windows":
        verify_windows_artifact(artifact, runner=runner)
        return
    raise SigningError(f"Неизвестная платформа проверки: {platform}.")


def _redact(text: str, environ: Mapping[str, str]) -> str:
    """Удаляет известные секретные значения из диагностического текста."""
    redacted = text
    for name in SECRET_ENV_NAMES:
        secret = environ.get(name, "")
        if secret:
            redacted = redacted.replace(secret, "***")
    return redacted


def build_parser() -> argparse.ArgumentParser:
    """Создаёт CLI с командами preflight, verify-manifest и verify-artifact."""
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    preflight_parser = subparsers.add_parser("preflight", help="Проверить среду доверенной подписи.")
    preflight_parser.add_argument("--target", required=True, choices=(*SIGNING_TARGETS, "all"))
    preflight_parser.add_argument("--trusted", action="store_true", help="Принудительно включить fail-closed режим.")

    manifest_parser = subparsers.add_parser("verify-manifest", help="Проверить или записать SHA-256 манифест.")
    manifest_parser.add_argument("--root", type=Path, required=True)
    manifest_parser.add_argument("--manifest", type=Path, required=True)
    manifest_parser.add_argument("--write", action="store_true", help="Записать манифест перед проверкой.")

    artifact_parser = subparsers.add_parser("verify-artifact", help="Проверить подпись артефакта.")
    artifact_parser.add_argument(
        "--platform",
        required=True,
        choices=("android", "apple", "macos", "ios", "maccatalyst", "windows"),
    )
    artifact_parser.add_argument("--path", type=Path, required=True)
    artifact_parser.add_argument("--expected-sha256", help="Ожидаемый SHA-256 сертификата Android.")
    artifact_parser.add_argument(
        "--require-stapled",
        action="store_true",
        help="Требовать квитанцию stapler для Mac Catalyst и нотаризованных комплектов.",
    )
    return parser


def main(argv: list[str] | None = None, environ: Mapping[str, str] | None = None) -> int:
    """Точка входа CLI проверки подписей клиентов.

    Аргументы:
        argv: Аргументы командной строки без имени программы.
        environ: Карта окружения для preflight.

    Возвращает:
        0 при успехе и 1 при отказе проверки.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    values = os.environ if environ is None else environ
    try:
        if args.command == "preflight":
            trusted = True if args.trusted else None
            preflight(args.target, values, trusted=trusted)
            print(f"Среда подписи для цели {args.target} готова.")
            return 0
        if args.command == "verify-manifest":
            if args.write:
                write_release_manifest(args.root, args.manifest)
            verify_release_manifest(args.root, args.manifest)
            print("Манифест выпуска совпадает с артефактами.")
            return 0
        if args.command == "verify-artifact":
            expected = args.expected_sha256 or _env_value(values, "ANDROID_EXPECTED_CERT_SHA256")
            verify_artifact(
                args.platform,
                args.path,
                expected_sha256=expected or None,
                require_stapled=args.require_stapled,
            )
            print(f"Подпись артефакта {args.path.name} подтверждена.")
            return 0
    except SigningError as exc:
        print(_redact(str(exc), values), file=sys.stderr)
        return 1
    parser.error("Неизвестная команда.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
