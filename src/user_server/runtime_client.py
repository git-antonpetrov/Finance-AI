"""Подписывает и отправляет запросы user-server в agent-runtime через UDS."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
import socket
import time
from uuid import UUID, uuid4
import jwt

class RuntimeProtocolError(ValueError):
    """Описывает нарушение протокола подписанного запроса."""

@dataclass(frozen=True)
class RuntimeRequest:
    """Хранит сериализованный запрос и его контекст подписи."""
    method: str
    path: str
    body: bytes
    subject: UUID
    jti: str
    issued_at: int
    scope: str
    signature: bytes
    request_id: str
    token: str = ""

class RuntimeClient:
    """Выполняет подписанные HTTP-запросы к runtime по Unix-сокету."""
    def __init__(self, socket_path: str, key: object, *, ttl_seconds: int = 60) -> None:
        """Сохраняет путь сокета и Ed25519 private key."""
        self.socket_path, self.key, self.ttl_seconds = socket_path, key, ttl_seconds

    def build(self, method: str, path: str, body: bytes, subject: UUID, scope: str, request_id: str | None = None) -> RuntimeRequest:
        """Создаёт JWT с новым jti и стабильным request_id для логической попытки."""
        if method not in {"GET", "POST", "PUT", "DELETE"} or not path.startswith("/v1/") or "?" in path or len(body) > 64 * 1024:
            raise RuntimeProtocolError("method or path is not allowed")
        if not hasattr(self.key, "sign"):
            raise RuntimeProtocolError("Ed25519 signing key is unavailable")
        issued = int(time.time())
        jti, rid = str(uuid4()), request_id or str(uuid4())
        claims = {"iss": "user-server", "aud": "agent-runtime", "sub": str(subject), "iat": issued,
                  "exp": issued + min(self.ttl_seconds, 60), "jti": jti, "request_id": rid,
                  "scope": scope, "method": method, "path": path, "body_sha256": hashlib.sha256(body).hexdigest()}
        token = jwt.encode(claims, self.key, algorithm="EdDSA")
        return RuntimeRequest(method, path, body, subject, jti, issued, scope, b"", rid, token)

    def send(self, request: RuntimeRequest) -> bytes:
        """Отправляет HTTP/1.1 запрос через UDS и возвращает тело ответа."""
        packet = request.method.encode() + b" " + request.path.encode() + b" HTTP/1.1\r\nHost: agent-runtime\r\nAuthorization: Bearer " + request.token.encode() + b"\r\nContent-Length: " + str(len(request.body)).encode() + b"\r\n"
        if request.body:
            packet += b"Content-Type: application/json\r\n"
        packet += b"\r\n" + request.body
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect(self.socket_path)
            sock.sendall(packet)
            chunks: list[bytes] = []
            expected = None
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                packet = b"".join(chunks)
                if expected is None and b"\r\n\r\n" in packet:
                    head, _, _ = packet.partition(b"\r\n\r\n")
                    for line in head.split(b"\r\n")[1:]:
                        if line.lower().startswith(b"content-length:"):
                            expected = int(line.split(b":", 1)[1].strip())
                            break
                    if expected is None:
                        expected = 0
                if expected is not None and b"\r\n\r\n" in packet:
                    _, _, payload = packet.partition(b"\r\n\r\n")
                    if len(payload) >= expected:
                        break
            return b"".join(chunks)
