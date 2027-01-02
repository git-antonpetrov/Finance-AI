"""Подписывает утверждённый каталог вне процессов рантайма и коннектора."""

import argparse
import base64
from contextlib import contextmanager
from collections.abc import Iterator
from getpass import getpass
import json
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from src.common.wire.connector import (
    KINDS, MAX_WIRE_BYTES, CatalogV2, VerifiedCatalog, canonical_json, decode_json, published_revision,
    verify_catalog,
)


def load_signer(key_file: Path, password: bytes | None = None) -> Ed25519PrivateKey:
    """Загружает отдельный ключ Ed25519 и не печатает материал подписи."""
    pem = key_file.read_bytes()
    secret = password
    if secret is None and b"BEGIN ENCRYPTED PRIVATE KEY" in pem:
        secret = getpass("Пароль ключа подписи: ").encode()
    signer = load_pem_private_key(pem, secret)
    if not isinstance(signer, Ed25519PrivateKey):
        raise ValueError("Требуется отдельный ключ Ed25519.")
    return signer


def public_half(signer: Ed25519PrivateKey) -> str:
    """Возвращает открытую половину ключа в стандартном Base64."""
    return base64.b64encode(signer.public_key().public_bytes_raw()).decode("ascii")


@contextmanager
def publication_lock(directory: Path) -> Iterator[None]:
    """Удерживает аварийно снимаемую блокировку публикации каталога."""
    path = directory / ".publish.lock"
    try:
        import fcntl
    except ImportError:
        path.mkdir(mode=0o700)
        try:
            yield
        finally:
            path.rmdir()
        return
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Небезопасный файл блокировки.")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise FileExistsError("Каталог уже публикуется.") from error
        yield
    finally:
        os.close(descriptor)


def _replace(target: Path, raw: bytes) -> None:
    """Заменяет снимок одним переименованием в пределах файловой системы."""
    temporary = None
    try:
        with NamedTemporaryFile(dir=target.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        temporary = None
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        descriptor = os.open(target.parent, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _high_water_path(state: Path, kind: str) -> Path:
    """Указывает файл монотонной ревизии одного канала."""
    return state / f"{kind}.revision"


def read_high_water(state: Path, kind: str, public_key: str) -> int:
    """Читает сохранённую ревизию и отвергает повреждение или смену ключа."""
    path = _high_water_path(state, kind)
    if not path.exists():
        return 0
    raw = path.read_bytes()
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Повреждена история ревизий.") from error
    if (
        not isinstance(body, dict) or body.keys() != {"kind", "revision", "key"}
        or body["kind"] != kind or body["key"] != public_key
        or type(body["revision"]) is not int or body["revision"] < 1
    ):
        raise ValueError("Повреждена история ревизий.")
    return body["revision"]


def write_high_water(state: Path, kind: str, public_key: str, revision: int) -> None:
    """Сохраняет верхнюю ревизию до замены опубликованного файла."""
    state.mkdir(mode=0o700, exist_ok=True)
    payload = canonical_json({"kind": kind, "revision": revision, "key": public_key})
    _replace(_high_water_path(state, kind), payload)


def next_revision(state: Path, kind: str, public_key: str, published: int | None) -> int:
    """Выбирает следующую ревизию по верхней отметке и даже просроченному снимку."""
    return max(read_high_water(state, kind, public_key), published or 0) + 1


def sign_catalog(body: dict, signer: Ed25519PrivateKey) -> bytes:
    """Подписывает каноническое тело каталога и собирает конверт публикации."""
    signature = base64.b64encode(signer.sign(canonical_json(body))).decode("ascii")
    return canonical_json({"catalog": body, "signature": signature})


def publish_bytes(
    raw: bytes, key_file: Path, directory: Path, kind: str, public_key: str, *,
    state: Path | None = None, password: bytes | None = None, signer: Ed25519PrivateKey | None = None,
) -> VerifiedCatalog:
    """Проверяет, подписывает и атомарно публикует каталог с повторным чтением."""
    target = directory / "catalog.json"
    if directory.resolve() in key_file.resolve().parents:
        raise ValueError("Исходник и ключ должны храниться отдельно от опубликованного файла.")
    body = decode_json(raw)
    key = signer or load_signer(key_file, password)
    if public_half(key) != public_key:
        raise ValueError("Открытый ключ не соответствует ключу подписи.")
    envelope = sign_catalog(body, key)
    history = state if state is not None else directory
    with publication_lock(directory):
        checked = verify_catalog(envelope, kind, public_key)
        published = None
        if target.exists():
            with target.open("rb") as stream:
                published = published_revision(stream.read(MAX_WIRE_BYTES + 1), kind, public_key, successor=checked)
            if checked.catalog.revision <= published:
                raise ValueError("Требуется новая ревизия каталога.")
        water = read_high_water(history, kind, public_key)
        if checked.catalog.revision <= water:
            raise ValueError("Требуется новая ревизия каталога.")
        write_high_water(history, kind, public_key, checked.catalog.revision)
        _replace(target, envelope)
        verified = verify_catalog(target.read_bytes(), kind, public_key)
        if verified.digest != checked.digest or verified.catalog.revision != checked.catalog.revision:
            raise ValueError("Опубликованный каталог не совпал с подписанным.")
        return verified


def publish_catalog(source: Path, key_file: Path, directory: Path, kind: str, public_key: str) -> str:
    """Проверяет подписанный конверт и заменяет catalog.json в каталоге конкретного канала.

    Возвращает SHA-256 подписанных данных. При ошибке до замены сохраняет прежний файл.
    """
    target = directory / "catalog.json"
    if directory.resolve() in key_file.resolve().parents or source.resolve() == target.resolve():
        raise ValueError("Исходник и ключ должны храниться отдельно от опубликованного файла.")
    with source.open("rb") as stream:
        raw = stream.read(MAX_WIRE_BYTES + 1)
    return publish_bytes(raw, key_file, directory, kind, public_key).digest


def catalog_body(kind: str, revision: int, expires_at: int, tools: list) -> dict:
    """Собирает тело CatalogV2 и проверяет предел числа инструментов."""
    catalog = CatalogV2(protocol=2, kind=kind, revision=revision, expires_at=expires_at, tools=tools)
    body = catalog.model_dump(exclude_defaults=True)
    encoded = canonical_json(body)
    if len(encoded) > MAX_WIRE_BYTES or len(catalog.tools) > 256:
        raise ValueError("Превышен размер каталога.")
    return body


def main() -> None:
    """Принимает только пути и открытые параметры. Содержимое файлов в диагностику не попадает."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=KINDS)
    parser.add_argument("source", type=Path)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--public-key", default=os.environ.get("AGENT_RUNTIME_CONNECTOR_KEY"))
    args = parser.parse_args()
    if not args.public_key:
        parser.error("Задай открытый ключ через --public-key или AGENT_RUNTIME_CONNECTOR_KEY.")
    try:
        digest = publish_catalog(args.source, args.key_file, args.directory, args.kind, args.public_key)
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm, EOFError):
        parser.error("Проверь схему, ревизию, срок, канал, ключи, доступ и блокировку публикации.")
    print(f"Опубликован каталог {args.kind}, SHA-256 {digest}")


if __name__ == "__main__":
    main()
