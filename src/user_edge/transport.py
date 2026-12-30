"""Передаёт разрешённые заголовки и тело мобильного запроса через Unix-сокет."""

import asyncio
from base64 import b64encode

from fastapi import Request, Response
import httpx

_MAX_RESPONSE = 4 * 1024 * 1024


async def forward_request(socket_path: str, request: Request, body: bytes, der: bytes) -> Response:
    """Ограничивает длительность и размер ответа и исключает передачу служебных заголовков."""
    headers = {"x-client-cert-der": b64encode(der).decode("ascii"), "accept-encoding": "identity"}
    for name in ("content-type", "authorization", "x-request-id"):
        if name in request.headers:
            headers[name] = request.headers[name]
    transport = httpx.AsyncHTTPTransport(uds=socket_path, trust_env=False)
    try:
        async with asyncio.timeout(20), httpx.AsyncClient(transport=transport, timeout=18, trust_env=False) as client:
            async with client.stream(
                request.method, "http://user-server" + request.scope["path"], headers=headers, content=body
            ) as response:
                if "content-encoding" in response.headers or not (
                    200 <= response.status_code < 300 or 400 <= response.status_code < 600
                ):
                    return Response(status_code=502)
                data = bytearray()
                async for chunk in response.aiter_raw():
                    if len(data) + len(chunk) > _MAX_RESPONSE:
                        return Response(status_code=502)
                    data.extend(chunk)
                if data and response.headers.get("content-type", "").split(";")[0] != "application/json":
                    return Response(status_code=502)
                return Response(
                    bytes(data), status_code=response.status_code,
                    media_type="application/json" if data else None,
                    headers={"Cache-Control": "no-store"},
                )
    except (TimeoutError, httpx.TimeoutException):
        return Response(status_code=504)
    except (httpx.HTTPError, OSError):
        return Response(status_code=502)
