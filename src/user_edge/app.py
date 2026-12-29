"""?????????? user-edge HTTP-????."""
from __future__ import annotations
from dataclasses import dataclass
import os
from fastapi import FastAPI, Request, Response
from .device import extract_device_der, verify_edge_request
from .transport import forward_request

@dataclass(frozen=True)
class EdgeSettings:
    """?????? ?????? ??????????? ??????."""
    caddy_secret: str
    max_body_bytes: int = 64 * 1024

    @classmethod
    def from_env(cls) -> "EdgeSettings":
        """?????? ?????? edge-?????????? ?????????."""
        return cls(os.getenv("PROXY_USER_SECRET", ""), int(os.getenv("USER_MAX_BODY", "65536")))

_ALLOWED = {"/user/v1/register", "/user/v1/login", "/user/v1/refresh", "/user/v1/profile", "/user/v1/logout"}

def create_edge_app(target, *, settings: EdgeSettings | None = None) -> FastAPI:
    """??????? edge ??? ??????? ? ??, issuer keys ??? runtime sockets."""
    settings = settings or EdgeSettings.from_env()
    app = FastAPI(title="Finance AI User Edge", docs_url=None, redoc_url=None)

    @app.api_route("/user/v1/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
    async def proxy(request: Request, path: str):
        """????????? ??????-??????, DER ? allowlist ?? ???????? ???????."""
        if request.url.path not in _ALLOWED:
            return Response(status_code=404)
        body = await request.body()
        if len(body) > settings.max_body_bytes:
            return Response(status_code=413)
        if not verify_edge_request(request.headers.get("x-proxy-secret"), settings.caddy_secret):
            return Response(status_code=403)
        try:
            der = extract_device_der(request.headers)
        except ValueError:
            return Response(status_code=401)
        return await forward_request(target, request, body, der)
    return app
