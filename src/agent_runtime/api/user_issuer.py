"""Получает подтверждения и доказательства по закрытым каналам пользовательского сервера."""

import base64
import os
import socket
import stat
import struct
import time
from typing import TYPE_CHECKING

from src.common.wire.connector import (
    MAX_WIRE_BYTES, DelegationClaims, DelegationProof, DelegationVerifier, DriverRequestV2, canonical_json, decode_json,
)
from src.common.wire.user_issuer import Check, Issue, Lookup, Plan, frame

from ..agents.supervisor.policy import Capability, Operation
from ..shared import transport
from ..storage.authority import AuthorityError, Grant

if TYPE_CHECKING:
    from ..jobs.proactive import DelegatedDispatch


def _connect(channel: socket.socket, check: bool) -> None:
    """Подключает фиксированный маршрут через мост либо проверяет владельца UDS самостоятельно."""
    if transport.uses_loopback():
        port = transport.USER_CHECK_PORT if check else transport.USER_ISSUE_PORT
        channel.connect((transport.HOST, port))
        return
    path = transport.USER_CHECK_SOCKET if check else transport.USER_ISSUE_SOCKET
    for entry, mode in ((path.parent, stat.S_IFDIR | 0o700), (path, stat.S_IFSOCK | 0o600)):
        info = entry.lstat()
        if (info.st_mode, info.st_uid, info.st_gid) != (mode, os.geteuid(), os.getegid()):
            raise PermissionError("Небезопасный канал издателя.")
    channel.connect(str(path))
    peer = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    if struct.unpack("iII", peer)[1] != os.geteuid():
        raise PermissionError("Неверный владелец соединения.")


def _exchange(command: Lookup | Issue | Check) -> dict:
    """Передаёт одну команду и принимает один канонический кадр с общим сроком ожидания."""
    family = socket.AF_INET if transport.uses_loopback() else socket.AF_UNIX
    deadline = time.monotonic() + 3
    with socket.socket(family) as channel:
        channel.settimeout(3)
        _connect(channel, isinstance(command, Check))
        channel.sendall(frame(command.model_dump()))
        raw = bytearray()
        while len(raw) <= MAX_WIRE_BYTES + 4:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Истёк срок получения ответа издателя.")
            channel.settimeout(remaining)
            chunk = channel.recv(min(65536, MAX_WIRE_BYTES + 5 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
            if len(raw) >= 4 and not 0 < int.from_bytes(raw[:4], "big") <= MAX_WIRE_BYTES:
                raise AuthorityError()
    result = decode_json(bytes(raw[4:]))
    if frame(result) != raw:
        raise AuthorityError()
    return result


def _active(claims: DelegationClaims) -> bool:
    """Разрешает запись только после явного подтверждения точных утверждений."""
    result = _exchange(Check(command="active", claims=claims))
    return result.keys() == {"active"} and result["active"] is True


def verifier_from_env() -> DelegationVerifier | None:
    """Проверяет разделение открытых ключей до запуска исполнителя."""
    proof = os.getenv("AGENT_RUNTIME_PROOF_KEY", "").strip()
    if not proof:
        return None
    keys = [
        base64.b64decode(value, validate=True)
        for value in (proof, os.getenv("AGENT_RUNTIME_ISSUER_KEY", "").strip(),
                      os.getenv("AGENT_RUNTIME_CONNECTOR_KEY", "").strip())
    ]
    if len(set(keys)) != 3 or any(len(key) != 32 for key in keys):
        raise ValueError("Для API, каталога и делегирования требуются три разных открытых ключа Ed25519.")
    return DelegationVerifier(proof, _active)


class UserIssuer:
    """Связывает обе команды выдачи с одной версией плана и поколением исходного задания."""

    def __init__(self, dispatch: "DelegatedDispatch") -> None:
        """Фиксирует только поля плана из доверенного задания."""
        self.plan = Plan.model_validate(dispatch.model_dump(include=set(Plan.model_fields)))

    def lookup(self, owner: str, operation: Operation, index: int) -> Capability | None:
        """Получает подтверждение всей операции до начала транзакции резервирования."""
        command = Lookup(
            **self.plan.model_dump(), command="evidence", subject=owner,
            operation=operation.model_dump(mode="json"), index=index,
        )
        result = _exchange(command)
        if result.keys() != {"capability"} or not isinstance(result["capability"], dict):
            return None
        capability = Capability.model_validate_json(canonical_json(result["capability"]))
        if not capability.approved_plan:
            return None
        return capability

    def issue(self, request: DriverRequestV2, grant: Grant) -> DelegationProof:
        """Запрашивает подписанное доказательство для точного вызова и версии полномочия."""
        command = Issue(
            **self.plan.model_dump(), command="issue", request=request,
            grant_id=grant.grant_id, grant_version=grant.grant_version,
        )
        result = _exchange(command)
        if result.keys() != {"proof"}:
            raise AuthorityError()
        return DelegationProof.model_validate(result["proof"])
