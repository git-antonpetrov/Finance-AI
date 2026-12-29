"""FastAPI-?????????? ?????????? user-server."""
from __future__ import annotations
from fastapi import FastAPI, HTTPException, Request
from .identity import DeviceIdentity, verify_device_certificate, IdentityError
from .mobile import build_mobile_router
from .settings import Settings
from .storage import UserStore


def create_app(*, store: UserStore | None = None, settings: Settings | None = None, device_der: bytes | None = None) -> FastAPI:
    """??????? ?????? ??? ?????? edge ??? runtime issuer."""
    store = store or UserStore()
    settings = settings or Settings.from_env()
    identity: DeviceIdentity | None = None
    if device_der is not None:
        try:
            identity = verify_device_certificate(device_der)
        except IdentityError as exc:
            raise ValueError(str(exc)) from exc
    app = FastAPI(title="Finance AI User Server", docs_url=None, redoc_url=None)
    app.state.user_store = store
    app.state.settings = settings
    app.include_router(build_mobile_router(store, settings, identity))

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        """????????? oversize ???? ?? ??????? JSON."""
        length = request.headers.get("content-length")
        if length and (not length.isdigit() or int(length) > settings.max_body_bytes):
            raise HTTPException(413, "request body too large")
        return await call_next(request)

    return app

app = create_app()
