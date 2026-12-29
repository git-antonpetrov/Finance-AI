"""????????? edge ? user-server."""
from __future__ import annotations
from fastapi import Request
from fastapi.responses import Response
from .device import verify_edge_request

async def forward_request(target, request: Request, body: bytes, der: bytes) -> Response:
    """???????? ?????? ?????? in-process target ??? ???????? ??."""
    child = Request(request.scope, receive=lambda: _receive(body))
    response = await target(child, der)
    return response

async def _receive(body: bytes):
    """?????????? ???? ASGI body chunk."""
    return {"type": "http.request", "body": body, "more_body": False}
