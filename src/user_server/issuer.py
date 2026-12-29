"""Обслуживает раздельные приватные сокеты выдачи и проверки."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from functools import partial
import os
from pathlib import Path
import socket
import stat
import struct

import asyncpg
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.common.wire.connector import MAX_WIRE_BYTES, decode_json
from src.common.wire.user_issuer import Check, Issue, Lookup, frame

from . import delegation
from .storage import UserStore


def private_socket(path: Path) -> socket.socket:
    """Привязывает сокет в отдельном закрытом томе до начала приёма запросов."""
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise PermissionError("unsafe socket directory")
    with suppress(FileNotFoundError):
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
            raise PermissionError("unsafe socket")
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(1)
            try:
                probe.connect(str(path))
            except ConnectionRefusedError:
                path.unlink()
            else:
                raise RuntimeError("socket busy")
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.bind(str(path))
        path.chmod(0o600)
        return sock
    except BaseException:
        sock.close()
        raise


async def _serve(
    store: UserStore, key: Ed25519PrivateKey | None, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
) -> None:
    """Читает один кадр с 32-битной длиной в сетевом порядке и закрывает соединение."""
    try:
        async with asyncio.timeout(10):
            peer = writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            if struct.unpack("iII", peer)[1] != os.geteuid():
                return
            size = int.from_bytes(await reader.readexactly(4), "big")
            if not 0 < size <= MAX_WIRE_BYTES:
                return
            try:
                data = decode_json(await reader.readexactly(size))
                if key is None:
                    result = await delegation.check(store, Check.model_validate(data))
                else:
                    model = Lookup if data.get("command") == "evidence" else Issue
                    result = await delegation.issue(store, key, model.model_validate(data))
            except (ValueError, InvalidSignature, InvalidTag, asyncpg.PostgresError, asyncpg.InterfaceError, OSError):
                result = {"active": False} if key is None else {"error": "denied"}
            writer.write(frame(result))
            await writer.drain()
    except (asyncio.IncompleteReadError, OSError):
        pass
    finally:
        writer.close()


@asynccontextmanager
async def listeners(store: UserStore) -> AsyncIterator[None]:
    """Запускает оба канала в жизненном цикле закрытого сервера."""
    config = store.settings
    async with AsyncExitStack() as stack:
        if config.proof_key_file is not None:
            key = config.verified_proof_key()
            for path, signer in ((config.issue_socket, key), (config.check_socket, None)):
                sock = private_socket(path)
                stack.callback(path.unlink, missing_ok=True)
                stack.callback(sock.close)
                server = await asyncio.start_unix_server(partial(_serve, store, signer), sock=sock)
                await stack.enter_async_context(server)
        yield
