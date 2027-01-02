"""Хранит зашифрованное состояние банка и управляет входом на доверенном Linux-хосте."""

import argparse
import asyncio
from contextlib import contextmanager
from collections.abc import Iterator
import hashlib
import json
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import TypeAdapter

from src.common.wire.connector import BANK_PROVIDERS, Identifier, canonical_json

_MAX_STATE = 16 * 1024 * 1024
_LIFETIME = 30 * 24 * 3600


class ProfileUnavailable(ValueError):
    """Сигнализирует об отсутствии доступной локальной сессии."""


def _private(info: os.stat_result) -> None:
    """Исключает доступ группы, чужое владение и специальные файлы."""
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
        raise ProfileUnavailable("Небезопасный файл профиля.")


def _read(path: Path, limit: int) -> bytes:
    """Не следует по ссылкам и ограничивает чтение до расшифровки."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        _private(os.fstat(fd))
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ProfileUnavailable("Превышен размер профиля.")
    return raw


class Profile:
    """Удерживает блокировку одной привязки от открытия браузера до сохранения или отзыва."""

    def __init__(self, owner: str, provider: str, connection: str) -> None:
        if provider not in BANK_PROVIDERS:
            raise ValueError("Неизвестный банк.")
        identifier = TypeAdapter(Identifier)
        self.provider = provider
        self.binding = canonical_json({
            "owner": identifier.validate_python(owner), "provider": provider,
            "connection": identifier.validate_python(connection),
        })
        directory = Path(os.getenv("BROWSER_PROFILE_DIR", "/app/profiles"))
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ProfileUnavailable("Нужен приватный каталог профилей.")
        self.path = directory / (hashlib.sha256(self.binding).hexdigest() + ".state")
        self.expires_at = 0
        self.generation: int | None = None

    @contextmanager
    def lock(self) -> Iterator[None]:
        """Отказывает при конкурирующем использовании, сохраняя один inode блокировки."""
        import fcntl

        fd = os.open(self.path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "r+b"):
            _private(os.fstat(fd))
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield

    def version(self) -> tuple[int, int]:
        """Отличает текущий файл от заменённого при повторном входе."""
        info = self.path.lstat()
        _private(info)
        return info.st_ino, info.st_ctime_ns

    def _cipher(self) -> AESGCM:
        """Принимает отдельный 256-битный ключ, смонтированный только в драйвер и операторскую сессию."""
        key = _read(Path(os.getenv("BROWSER_KEY_FILE", "/app/keys/profile.key")), 32)
        if len(key) != 32:
            raise ProfileUnavailable("Нужен ключ профиля длиной 32 байта.")
        return AESGCM(key)

    def load(self) -> dict:
        """Проверяет целостность, владельца и предельный срок без автоматического продления."""
        raw = _read(self.path, _MAX_STATE)
        try:
            data = json.loads(self._cipher().decrypt(raw[:12], raw[12:], self.binding))
        except (InvalidTag, ValueError):
            raise ProfileUnavailable("Профиль не прошёл проверку.") from None
        self.generation = data.get("generation")
        self.expires_at = data["expires_at"]
        if self.expires_at <= time.time():
            self.revoke()
            raise ProfileUnavailable("Срок локальной сессии истёк.")
        return data["state"]

    def save(self, state: dict) -> None:
        """Атомарно заменяет только зашифрованный файл и привязывает его к владельцу и банку."""
        if not self.expires_at:
            self.expires_at = int(time.time()) + _LIFETIME
        if self.expires_at <= time.time():
            raise ProfileUnavailable("Срок локальной сессии истёк.")
        plaintext = canonical_json({"expires_at": self.expires_at, "state": state, "generation": self.generation})
        if len(plaintext) > _MAX_STATE - 28:
            raise ProfileUnavailable("Превышен размер профиля.")
        nonce = os.urandom(12)
        encrypted = nonce + self._cipher().encrypt(nonce, plaintext, self.binding)
        with NamedTemporaryFile(dir=self.path.parent, delete=False) as temporary:
            pending = Path(temporary.name)
            try:
                temporary.write(encrypted)
                temporary.flush()
                os.fsync(temporary.fileno())
                os.replace(pending, self.path)
            finally:
                pending.unlink(missing_ok=True)

    def _operation(self, operation_id: str) -> tuple[Path, bytes]:
        """Отделяет журнал отправок от сессии, чтобы повторный вход не разрешал повтор платежа."""
        binding = self.binding + b"/commit/" + operation_id.encode()
        return self.path.with_name(hashlib.sha256(binding).hexdigest() + ".operation"), binding

    def lookup(self, operation_id: str) -> dict | None:
        """Проверяет привязку попытки к профилю и операции под блокировкой профиля."""
        path, binding = self._operation(operation_id)
        try:
            raw = _read(path, 32768)
        except FileNotFoundError:
            return None
        try:
            return json.loads(self._cipher().decrypt(raw[:12], raw[12:], binding))
        except (InvalidTag, ValueError):
            raise ProfileUnavailable("Запись об отправке повреждена.") from None

    def reserve(self, operation_id: str, record: dict) -> None:
        """Закрепляет единственную попытку до сетевого вызова даже при аварии процесса."""
        path, binding = self._operation(operation_id)
        nonce = os.urandom(12)
        raw = nonce + self._cipher().encrypt(nonce, canonical_json(record), binding)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as target:
            target.write(raw)
            target.flush()
            os.fsync(fd)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def revoke(self) -> None:
        """Удаляет локальное состояние. Банковская сессия отзывается отдельно у банка."""
        self.path.unlink(missing_ok=True)


def main() -> None:
    """Открывает официальный интерфейс или управляет локальным состоянием без приёма паролей."""
    from .banks import BankUnavailable, visit

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["login", "status", "revoke"])
    parser.add_argument("owner")
    parser.add_argument("provider", choices=BANK_PROVIDERS)
    parser.add_argument("connection")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        profile = Profile(args.owner, args.provider, args.connection)
        with profile.lock():
            if args.action == "revoke":
                profile.revoke()
                print("Локальный профиль удалён.")
            elif args.action == "status":
                profile.load()
                print("Локальный профиль доступен. Срок сессии в банке не проверен.")
            else:
                _, state = asyncio.run(visit(args.provider, None))
                profile.save(state)
                print("Вход подтверждён, локальный профиль сохранён.")
    except (OSError, ValueError, BankUnavailable, EOFError):
        parser.exit(1, "Профиль недоступен или вход не подтверждён. Проверь состояние на стороне банка.\n")


if __name__ == "__main__":
    main()
