"""????????? ???????? user-server ? ????? fail-closed ?????? T3."""
from __future__ import annotations
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from .identity import DeviceIdentity, IdentityError, login_identifier, validate_consent
from .sessions import SessionError, authenticate_access, create_session, rotate_refresh, password_hash, verify_password
from .storage import Profile, UserStore
from .settings import Settings
from datetime import UTC, datetime
from uuid import UUID, uuid4

class RegisterRequest(BaseModel):
    """??????? ?????? ???????????."""
    model_config = ConfigDict(extra="forbid", strict=True)
    login: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=12, max_length=512)
    consent: bool
    profile: dict[str, object] = Field(default_factory=dict)

class LoginRequest(BaseModel):
    """??????? ?????? ?????."""
    model_config = ConfigDict(extra="forbid", strict=True)
    login: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=12, max_length=512)

class RefreshRequest(BaseModel):
    """?????? ??????? refresh-??????."""
    model_config = ConfigDict(extra="forbid", strict=True)
    refresh_token: str = Field(min_length=20, max_length=256)

class T3AuthorityPending(RuntimeError):
    """????????? ?????????? ??????? ?? T3."""

def build_mobile_router(store: UserStore, settings: Settings, identity: DeviceIdentity | None = None) -> APIRouter:
    """??????? ????????, ??????????? ? ?????? ???????????? ???????????."""
    router = APIRouter(prefix="/user/v1")

    def current(authorization: str | None = Header(default=None)):
        """????????? access bearer ? ??? device binding."""
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "missing bearer token")
        try:
            return authenticate_access(store, authorization[7:].strip())
        except SessionError as exc:
            raise HTTPException(401, str(exc)) from exc

    @router.post("/register")
    def register(request: RegisterRequest):
        """???????????? ?????? ??????? ??????????? ??????????."""
        if identity is None:
            raise HTTPException(503, "device identity is unavailable")
        try:
            validate_consent(request.consent)
            login_hash = login_identifier(request.login)
            salt, hashed = password_hash(request.password)
        except (IdentityError, SessionError) as exc:
            raise HTTPException(400, str(exc)) from exc
        with store.lock:
            device = store.device_for(identity.fingerprint)
            if device is None or device.revoked_at is not None:
                raise HTTPException(403, "device is not enrolled")
            if device.subject is not None:
                raise HTTPException(409, "device is already registered")
            if any(p.login_hash == login_hash for p in store.profiles.values()):
                raise HTTPException(409, "login already exists")
            subject = identity.subject
            store.profiles[subject] = Profile(subject, login_hash, salt, hashed, request.profile, datetime.now(UTC))
            device.subject = subject
        return create_session(store, identity.subject, identity.fingerprint, settings)

    @router.post("/login")
    def login(request: LoginRequest):
        """????????? ???? ????????? ?? ??? ??????????? ??????????."""
        login_hash = login_identifier(request.login)
        with store.lock:
            profile = next((p for p in store.profiles.values() if p.login_hash == login_hash), None)
            device = store.device_for(identity.fingerprint) if identity else None
            if profile is None or device is None or device.subject != profile.subject or device.revoked_at:
                raise HTTPException(401, "invalid credentials")
            if not verify_password(request.password, profile.password_salt, profile.password_hash):
                raise HTTPException(401, "invalid credentials")
            return create_session(store, profile.subject, device.fingerprint, settings)

    @router.post("/refresh")
    def refresh(request: RefreshRequest):
        """???????? refresh ?????? ??? ????????? ????."""
        try:
            return rotate_refresh(store, request.refresh_token, settings)
        except SessionError as exc:
            raise HTTPException(401, str(exc)) from exc

    @router.get("/profile")
    def profile(session=Depends(current)):
        """?????????? ??????? ?????? ????????? ????????? ??????."""
        row = store.profiles.get(session.subject)
        if row is None:
            raise HTTPException(404, "profile not found")
        return {"subject": str(row.subject), "profile": row.profile}

    @router.post("/logout")
    def logout(session=Depends(current)):
        """???????? ??????? ??????."""
        with store.lock:
            session.revoked_at = datetime.now(UTC)
        return {"logged_out": True}

    @router.post("/authority/{operation}")
    def authority(operation: str, session=Depends(current)):
        """????????? ??????? ?????????? ????????? ?? T3."""
        raise HTTPException(503, "authority is unavailable until T3")

    return router
