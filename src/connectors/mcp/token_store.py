"""Записывает и удаляет токены T-Invest через закрытый сокет без сетевого доступа."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import os
from pathlib import Path
import re
import stat
import threading
from uuid import uuid4

from src.common.wire.provider_control import (
    ControlRequest, ControlResponse, recv_frame, send_frame,
)

from .tinvest_driver import (
    _PROVIDER, _TOKEN_PATTERN, _private_directory, _token_bytes, admit, bind_socket, exchange, token_name,
)

_LOCK = threading.Lock()
_TEMP = re.compile(r"^\.[0-9a-f]{64}\.token\.[0-9a-f]{16}\.tmp$")


def _response(request: ControlRequest, *, data: dict | None = None, error: str | None = None) -> ControlResponse:
    """Собирает ответ без учётных данных и без поля противоположной ветви."""
    if error is None:
        return ControlResponse(v=1, id=request.id, ok=True, data=data if data is not None else {})
    return ControlResponse(v=1, id=request.id, ok=False, error=error)


def _fsync_directory(directory: Path) -> None:
    """Сбрасывает метаданные каталога после установки или удаления файла."""
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _check_file(info: os.stat_result) -> None:
    """Требует обычный файл владельца процесса с режимом 0600 и единственной ссылкой."""
    if (
        not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
        or info.st_mode & 0o077 or info.st_nlink != 1
    ):
        raise ValueError("Небезопасный файл токена.")


def _read_token(path: Path) -> bytes | None:
    """Читает существующий токен без следования по ссылке либо отмечает отсутствие файла."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb") as stream:
        _check_file(os.fstat(descriptor))
        raw = stream.read(4097)
    if len(raw) > 4096 or not _TOKEN_PATTERN.fullmatch(raw):
        raise ValueError("Неверный формат токена.")
    return raw.rstrip(b"\r\n")


def _temps(directory: Path, name: str) -> list[Path]:
    """Находит только временные файлы текущей привязки."""
    prefix = f".{name}."
    found = []
    for entry in directory.iterdir():
        if entry.name.startswith(prefix) and _TEMP.fullmatch(entry.name):
            found.append(entry)
    return found


def cleanup(directory: Path, owner: str | None = None, connection: str | None = None) -> None:
    """Удаляет брошенные временные файлы и восстанавливает единственную ссылку после сбоя."""
    _private_directory(directory)
    if owner is not None and connection is not None:
        names = [token_name(owner, connection)]
    else:
        names = []
        for entry in directory.iterdir():
            if entry.name.endswith(".token") and len(entry.name) == 70:
                names.append(entry.name)
            elif _TEMP.fullmatch(entry.name):
                names.append(entry.name[1:71])
        names = list(dict.fromkeys(names))
    for name in names:
        target = directory / name
        try:
            info = target.lstat()
        except FileNotFoundError:
            info = None
        if info is not None:
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise ValueError("Небезопасный файл токена.")
            if info.st_nlink != 1:
                target.unlink()
        for temporary in _temps(directory, name):
            temporary.unlink(missing_ok=True)
    _fsync_directory(directory)


def _write_exclusive(path: Path, payload: bytes) -> None:
    """Создаёт новый файл без следования по ссылке и сбрасывает содержимое на диск."""
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        _check_file(os.fstat(descriptor))
        written = os.write(descriptor, payload)
        if written != len(payload):
            raise OSError("Токен записан не полностью.")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def install_token(directory: Path, owner: str, connection: str, token: str) -> None:
    """Атомарно устанавливает токен и не заменяет уже лежащий другой секрет."""
    payload = _token_bytes(token)
    _private_directory(directory)
    name = token_name(owner, connection)
    cleanup(directory, owner, connection)
    target = directory / name
    current = _read_token(target)
    if current is not None:
        if current != payload:
            raise FileExistsError("Другой токен уже установлен.")
        return
    temporary = directory / f".{name}.{os.urandom(8).hex()}.tmp"
    try:
        _write_exclusive(temporary, payload)
        try:
            os.link(temporary, target, follow_symlinks=False)
        except FileExistsError:
            current = _read_token(target)
            if current != payload:
                raise FileExistsError("Другой токен уже установлен.") from None
        _fsync_directory(directory)
    finally:
        temporary.unlink(missing_ok=True)
        _fsync_directory(directory)
    installed = _read_token(target)
    if installed != payload:
        target.unlink(missing_ok=True)
        _fsync_directory(directory)
        raise ValueError("Установка токена не подтверждена.")


def purge_token(directory: Path, owner: str, connection: str) -> None:
    """Удаляет токен и временные файлы и подтверждает отсутствие секрета."""
    _private_directory(directory)
    name = token_name(owner, connection)
    cleanup(directory, owner, connection)
    target = directory / name
    try:
        info = target.lstat()
    except FileNotFoundError:
        info = None
    if info is not None:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError("Небезопасный файл токена.")
        target.unlink()
    _fsync_directory(directory)
    if target.exists() or _temps(directory, name):
        raise ValueError("Токен не удалён.")


@contextmanager
def _exclusive(directory: Path) -> Iterator[None]:
    """Сериализует установку, проверку и удаление на одной блокировке каталога."""
    import fcntl

    _private_directory(directory)
    path = directory / ".store.lock"
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        _check_file(os.fstat(descriptor))
        with _LOCK:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
    finally:
        os.close(descriptor)


def _admit(check: Path, request: ControlRequest) -> bool:
    """Запрашивает допуск на этапе подготовки учётных данных."""
    return admit(check, request.owner, request.connection, request.generation, "provision")


def handle(
    request: ControlRequest, tokens: Path, check: Path, probe: Path,
) -> ControlResponse:
    """Выполняет установку, проверку или удаление без возврата токена."""
    if request.provider != _PROVIDER or request.op not in {"install", "probe", "purge"}:
        return _response(request, error="invalid")
    try:
        if request.op == "purge":
            with _exclusive(tokens):
                purge_token(tokens, request.owner, request.connection)
            return _response(request, data={})
        if not _admit(check, request):
            return _response(request, error="denied")
        if request.op == "install":
            with _exclusive(tokens):
                if not _admit(check, request):
                    return _response(request, error="denied")
                try:
                    install_token(tokens, request.owner, request.connection, request.data["token"])
                except FileExistsError:
                    return _response(request, error="denied")
                if not _admit(check, request):
                    purge_token(tokens, request.owner, request.connection)
                    return _response(request, error="denied")
            return _response(request, data={})
        with _exclusive(tokens):
            forwarded = ControlRequest(
                v=1, id=str(uuid4()), op="probe", owner=request.owner, provider=_PROVIDER,
                connection=request.connection, generation=request.generation, data={},
            )
            reply = exchange(probe, forwarded, provider=_PROVIDER)
            if not reply.ok:
                return _response(request, error=reply.error or "unavailable")
            if reply.data and reply.data.get("state") == "token_required":
                purge_token(tokens, request.owner, request.connection)
            return _response(request, data=reply.data or {"state": "unavailable", "expires_at": None})
    except PermissionError:
        return _response(request, error="denied")
    except TimeoutError:
        return _response(request, error="unavailable")
    except (ValueError, OSError):
        return _response(request, error="invalid")


def serve(path: Path, tokens: Path, check: Path, probe: Path) -> None:
    """Принимает команды writer на отдельном сокете управления."""
    cleanup(tokens)
    server = bind_socket(path)
    try:
        while True:
            connection, _ = server.accept()
            with connection:
                try:
                    request = recv_frame(connection, ControlRequest, provider=_PROVIDER)
                    if not isinstance(request, ControlRequest):
                        continue
                    send_frame(connection, handle(request, tokens, check, probe), request=request)
                except (PermissionError, TimeoutError, ValueError, OSError):
                    continue
    finally:
        server.close()
        path.unlink(missing_ok=True)


def main() -> None:
    """Запускает сетенезависимый writer с единственным правом записи токенов."""
    tokens = Path(os.environ.get("TINVEST_TOKEN_DIR", "/app/tokens"))
    check = Path(os.environ["PROVIDER_CHECK_SOCKET"])
    probe = Path(os.environ["TINVEST_PROBE_SOCKET"])
    control = Path(os.environ.get("TINVEST_CONTROL_SOCKET", "/app/live/tinvest_mcp/writer/control.sock"))
    serve(control, tokens, check, probe)


if __name__ == "__main__":
    main()
