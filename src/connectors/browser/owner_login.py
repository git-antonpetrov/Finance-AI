"""Принимает команды владельца по приватному сокету и изолирует вход от инструментов агента."""

import asyncio
import base64
import os
import stat
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, AsyncIterator
from urllib.parse import urlsplit
from uuid import uuid4

from src.common.wire.provider_control import (
    MAX_FRAME_BYTES, MAX_WIRE_BYTES, TIMEOUT_SECONDS, ControlRequest, ControlResponse,
    decode_frame, encode_frame, verify_peer,
)

from . import banks
from .interaction import BrowserLease, BrowserLeaseRegistry
from .profiles import Profile, ProfileUnavailable

_IDLE = 300
_ABSOLUTE = 600
_LOGIN = (
    'input:is([type=password],[autocomplete=username],[autocomplete=current-password],'
    '[autocomplete=one-time-code],[name=login],[name=username],[name=phone],[name=otp],[name=pin])'
    ':focus:visible:enabled:not([readonly])'
)
_AUTH_PATHS = {"/login", "/auth", "/auth/login", "/auth/verify", "/auth/status"}
_LANDMARK = (
    '[data-testid="accounts"],[data-testid="history"],[data-qa-type="accounts"],'
    '[data-test-id="accounts"],[aria-label="Мои счета"],[aria-label="История операций"]'
)


def _private(path: Path, mode: int) -> None:
    """Проверяет владельца и тип объекта до подключения к локальному каналу."""
    info = path.lstat()
    if info.st_uid != 10001 or info.st_mode != mode:
        raise PermissionError


async def _read(reader: asyncio.StreamReader, expected: Any) -> ControlRequest | ControlResponse:
    """Ограничивает размер кадра с учётом завершающего перевода строки."""
    return decode_frame(await reader.readuntil(b"\n"), expected)


class Admission:
    """Проверяет поколение на стороне сервера непосредственно перед переходом."""

    def __init__(self, path: Path, provider: str) -> None:
        """Закрепляет единственный канал проверки данного банка."""
        self.path = path
        self.provider = provider

    async def check(self, owner: str, connection: str, generation: int, phase: str = "") -> int:
        """Разрешает поиск поколения либо проверяет конкретную фазу по тому же подключению."""
        request = ControlRequest(
            v=1, id=str(uuid4()), owner=owner, provider=self.provider, connection=connection,
            generation=generation, op="admit" if phase else "lookup", data={"phase": phase} if phase else {},
        )
        _private(self.path.parent, stat.S_IFDIR | 0o700)
        _private(self.path, stat.S_IFSOCK | 0o600)
        async with asyncio.timeout(TIMEOUT_SECONDS):
            reader, writer = await asyncio.open_unix_connection(self.path, limit=MAX_WIRE_BYTES)
            try:
                verify_peer(writer.get_extra_info("socket"))
                writer.write(encode_frame(request))
                await writer.drain()
                reply = await _read(reader, request)
                if not reply.ok or phase and not reply.data["allowed"]:
                    raise PermissionError
                return generation if phase else reply.data["generation"]
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                raise PermissionError from None
            finally:
                writer.close()


def _timestamp(seconds: float) -> str:
    """Возвращает абсолютный срок в UTC."""
    return datetime.fromtimestamp(seconds, UTC).isoformat()


def _login_request(request: Any, origin: str) -> bool:
    """Ограничивает вход известными документами, ресурсами и точными путями авторизации."""
    if not banks.same_origin(request.url, origin):
        return False
    url = urlsplit(request.url)
    if url.query or url.fragment:
        return False
    if request.method == "POST":
        return url.path in _AUTH_PATHS
    if request.method != "GET":
        return False
    if url.path in _AUTH_PATHS | {"/", "/mybank/", "/accounts", "/history"}:
        return True
    return (
        request.resource_type in {"image", "stylesheet", "font", "script"}
        and url.path.startswith(("/static/", "/assets/")) and "%" not in url.path and ".." not in url.path
    )


async def _authenticated(page: Any, provider: str) -> bool:
    """Требует видимый раздел счетов или истории и отсутствие запроса подтверждения."""
    if not await page.locator(_LANDMARK).filter(visible=True).count():
        return False
    if not banks.same_origin(page.url, banks.ORIGINS[provider]):
        return False
    await banks.check_challenge(page)
    return True


async def _verify(owner: str, provider: str, connection: str, state: dict) -> None:
    """Доказывает пригодность минимального состояния на новой странице с фильтром чтения."""
    lease = BrowserLease(owner, provider, connection, busy=True)
    async with lease.resources:
        await banks.open_page(lease, state)
        await banks.check_page(lease.page, provider)
        if (
            not await _authenticated(lease.page, provider) or lease.refused
            or lease.context.pages != [lease.page]
        ):
            raise banks.BankUnavailable


@dataclass
class Login:
    """Удерживает только живой контекст и одно право ввода на последний кадр."""

    lease: BrowserLease
    generation: int
    admission: Admission
    login_id: str = field(default_factory=lambda: str(uuid4()))
    seq: int = 0
    pending: bool = False

    def remaining(self) -> float:
        """Возвращает секунды до ближайшего ограничения времени входа."""
        return min(self.lease.created_at + _ABSOLUTE, self.lease.touched_at + _IDLE) - time.monotonic()

    def validate(self) -> None:
        """Прекращает обмен при смене источника, открытии окна или вложенного документа."""
        lease = self.lease
        if (
            self.remaining() <= 0 or lease.refused or lease.context.pages != [lease.page]
            or len(lease.page.frames) != 1 or not banks.same_origin(lease.page.url, banks.ORIGINS[lease.provider])
            or urlsplit(lease.page.url).path not in _AUTH_PATHS | {"/", "/mybank/", "/accounts", "/history"}
        ):
            raise banks.BankUnavailable

    async def start(self) -> None:
        """Создаёт временный браузер без записи кадров, загрузок и постоянного профиля."""
        from playwright.async_api import Error, async_playwright

        lease = self.lease
        origin = banks.ORIGINS[lease.provider]

        async def guard(route: Any) -> None:
            """Блокирует постороннюю навигацию и транзакции до выхода запроса из браузера."""
            request = route.request
            if (
                not lease.refused and self.remaining() > 0 and _login_request(request, origin)
                and request.frame == lease.page.main_frame
            ):
                try:
                    if request.method == "POST":
                        await self.admission.check(lease.owner, lease.connection, self.generation, "provision")
                        self.validate()
                    await banks._fetch(route)
                    return
                except (banks.BankUnavailable, Error, OSError, ValueError):
                    pass
            lease.refused = True
            await route.abort()

        async def deny_socket(ws: Any) -> None:
            """Закрывает обходной сетевой канал."""
            lease.refused = True
            await ws.close()

        playwright = await lease.resources.enter_async_context(async_playwright())
        cache = lease.resources.enter_context(TemporaryDirectory(dir="/dev/shm"))
        browser = await playwright.chromium.launch(
            chromium_sandbox=True, headless=True, timeout=4000,
            args=[f"--disk-cache-dir={cache}", "--disable-application-cache"],
        )
        lease.resources.push_async_callback(browser.close)
        context = lease.context = await browser.new_context(
            viewport={"width": 720, "height": 1280}, device_scale_factor=1,
            accept_downloads=False, service_workers="block", locale="ru-RU",
        )
        await context.route("**/*", guard)
        await context.route_web_socket("**/*", deny_socket)
        lease.page = await context.new_page()
        context.on("page", lambda _: setattr(lease, "refused", True))
        target = origin + ("/mybank/" if lease.provider == "tbank_web" else "/")
        await lease.page.goto(target, wait_until="domcontentloaded", timeout=5000)
        self.validate()

    async def event(self, data: dict) -> None:
        """Расходует номер до ввода и запрещает передачу текста произвольному полю."""
        self.validate()
        if not self.pending or data["seq"] != self.seq:
            raise ValueError
        self.pending = False
        event = data["event"]
        page = self.lease.page
        if event["type"] == "tap":
            await page.mouse.click(event["x"], event["y"])
        elif event["type"] == "enter":
            await page.keyboard.press("Enter")
        elif event["type"] == "text":
            control = page.locator(_LOGIN)
            if await control.count() != 1:
                raise PermissionError
            await control.fill(event["text"], timeout=1000)
        self.validate()

    async def frame(self) -> dict:
        """Возвращает ограниченный JPEG в памяти с новым номером ввода."""
        self.validate()
        for quality in (75, 45, 20):
            raw = await self.lease.page.screenshot(type="jpeg", quality=quality, scale="css", timeout=2000)
            self.validate()
            if len(raw) <= MAX_FRAME_BYTES:
                self.seq += 1
                self.pending = True
                return dict(seq=self.seq, state="login_required", origin=banks.ORIGINS[self.lease.provider],
                            frame=base64.b64encode(raw).decode("ascii"))
        raise banks.BankUnavailable


class OwnerLogin:
    """Сериализует вход, проверку и отзыв с исполнением под блокировкой профиля."""

    def __init__(self, provider: str, check: Path, leases: BrowserLeaseRegistry) -> None:
        """Отделяет временные браузеры от аренд агента."""
        self.provider = provider
        self.admission = Admission(check, provider)
        self.leases = leases
        self.sessions: dict[tuple[str, str], Login] = {}
        self.clients: set[asyncio.Task] = set()

    async def close(self, key: tuple[str, str]) -> None:
        """Удаляет идентификатор до закрытия браузера."""
        session = self.sessions.pop(key, None)
        if session:
            session.lease.refused = True
            await session.lease.resources.aclose()

    async def monitor(self) -> None:
        """Освобождает просроченные контексты без запроса владельца."""
        while True:
            await asyncio.sleep(1)
            for key, session in list(self.sessions.items()):
                if self.sessions.get(key) is session and (session.remaining() <= 0 or session.lease.refused):
                    await self.close(key)

    async def handle(self, request: ControlRequest) -> dict:
        """Проверяет привязку до обращения к браузеру и непосредственно перед возвратом."""
        if request.provider != self.provider or request.op not in {"start", "frame", "input", "probe", "purge"}:
            raise PermissionError
        key = request.owner, request.connection
        binding = request.owner, self.provider, request.connection
        profile = Profile(*binding)
        generation = request.generation

        async def admit(phase: str) -> None:
            """Сверяет исходное поколение без переключения на новое."""
            await self.admission.check(*key, generation, phase)

        with profile.lock():
            if request.op == "purge":
                await self.close(key)
                await self.leases.withdraw(*binding)
                profile.revoke()
                return {}
            try:
                await admit("provision")
            except (OSError, ValueError):
                active = self.sessions.get(key)
                if active and active.generation == generation:
                    await self.close(key)
                raise
            if request.op == "probe":
                if key in self.sessions:
                    result = dict(state="login_required", expires_at=None)
                else:
                    try:
                        state = profile.load()
                        if profile.generation != generation:
                            raise ProfileUnavailable
                        await _verify(*binding, state)
                        if profile.expires_at <= time.time():
                            raise ProfileUnavailable
                        result = dict(state="ready", expires_at=_timestamp(profile.expires_at))
                    except banks.LoginRequired:
                        profile.revoke()
                        await self.leases.withdraw(*binding)
                        result = dict(state="login_required", expires_at=None)
                    except (FileNotFoundError, ProfileUnavailable, banks.BankUnavailable):
                        result = dict(state="login_required", expires_at=None)
                await admit("return")
                return result

            session = self.sessions.get(key)
            if request.op == "start":
                if session and session.remaining() > 0 and session.generation == generation:
                    raise BlockingIOError
                await self.close(key)
                if len(self.sessions) >= 2:
                    raise BlockingIOError
                await self.leases.withdraw(*binding)
                session = self.sessions[key] = Login(BrowserLease(*binding), generation, self.admission)
            elif (
                not session or request.data["login_id"] != session.login_id or session.generation != generation
            ):
                raise LookupError

            saved = False
            try:
                if session.remaining() <= 0:
                    raise LookupError
                async with asyncio.timeout(session.remaining()):
                    if request.op == "start":
                        await session.start()
                        result = dict(login_id=session.login_id, expires_at=_timestamp(
                            time.time() + session.lease.created_at + _ABSOLUTE - time.monotonic()
                        ))
                    elif request.op == "input":
                        await session.event(request.data)
                        if request.data["event"]["type"] == "cancel":
                            await self.close(key)
                        result = dict(seq=session.seq, state="login_required")
                    else:
                        session.validate()
                        if await _authenticated(session.lease.page, self.provider):
                            state = banks.session_state(await session.lease.context.storage_state(), self.provider)
                            await self.close(key)
                            await _verify(*binding, state)
                            await admit("provision")
                            profile.generation = generation
                            profile.save(state)
                            saved = True
                            result = dict(seq=session.seq, state="verifying", origin=banks.ORIGINS[self.provider],
                                          frame=None)
                        else:
                            result = await session.frame()
                    await admit("return")
                    session.lease.touched_at = time.monotonic()
                    return result
            except BaseException:
                if saved:
                    profile.revoke()
                await self.close(key)
                raise

    async def exchange(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Завершает один обмен без журналирования тела запроса или ошибок браузера."""
        task = asyncio.current_task()
        self.clients.add(task)
        try:
            async with asyncio.timeout(TIMEOUT_SECONDS):
                verify_peer(writer.get_extra_info("socket"))
                request = await _read(reader, ControlRequest)
                try:
                    data = await self.handle(request)
                    response = ControlResponse(v=1, id=request.id, ok=True, data=data)
                except Exception as exc:
                    error = "unavailable"
                    if isinstance(exc, PermissionError):
                        error = "denied"
                    elif isinstance(exc, BlockingIOError):
                        error = "busy"
                    elif isinstance(exc, LookupError):
                        error = "expired"
                    elif isinstance(exc, ValueError):
                        error = "invalid"
                    response = ControlResponse(v=1, id=request.id, ok=False, error=error)
                writer.write(encode_frame(response, request=request))
                await writer.drain()
        except (ValueError, OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            return
        finally:
            writer.close()
            self.clients.discard(task)

    @asynccontextmanager
    async def listen(self, path: Path) -> AsyncIterator[None]:
        """Открывает только приватный файловый сокет текущего поставщика."""
        _private(path.parent, stat.S_IFDIR | 0o700)
        if path.exists():
            _private(path, stat.S_IFSOCK | 0o600)
        server = await asyncio.start_unix_server(self.exchange, path, limit=MAX_WIRE_BYTES, start_serving=False)
        try:
            async with server:
                os.chmod(path, 0o600)
                _private(path, stat.S_IFSOCK | 0o600)
                await server.start_serving()
                yield
        finally:
            path.unlink(missing_ok=True)
            for task in self.clients:
                task.cancel()
            await asyncio.gather(*self.clients, return_exceptions=True)
            for key in list(self.sessions):
                await self.close(key)
