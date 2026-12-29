"""Пересылает HTTP-запросы user-edge на закрытый user-server через UDS."""
from __future__ import annotations
import asyncio
from fastapi import Request
from fastapi.responses import Response

async def forward_request(socket_path: str, request: Request, body: bytes, der: bytes) -> Response:
    """Выполняет реальный HTTP/1.1 запрос через Unix-сокет."""
    headers = [(b"host", b"user-server"), (b"content-length", str(len(body)).encode()),
               (b"x-client-cert-der", __import__("base64").b64encode(der))]
    content_type = request.headers.get("content-type")
    if content_type:
        headers.append((b"content-type", content_type.encode("ascii")))
    raw = request.method.encode() + b" " + request.url.path.encode() + b" HTTP/1.1\r\n"
    raw += b"".join(name + b": " + value + b"\r\n" for name, value in headers) + b"\r\n" + body
    reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(socket_path), 5)
    try:
        writer.write(raw)
        await writer.drain()
        response = await asyncio.wait_for(reader.read(128 * 1024), 5)
    finally:
        writer.close()
        await writer.wait_closed()
    head, _, payload = response.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else 502
    out_headers = {}
    for line in lines[1:]:
        if b":" in line:
            key, value = line.split(b":", 1)
            out_headers[key.decode("latin1")] = value.strip().decode("latin1")
    return Response(payload, status_code=status, headers=out_headers)
