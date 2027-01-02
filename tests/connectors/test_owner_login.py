"""Проверяет отдельный канал владельца без настоящего банка и постоянных данных входа."""

import asyncio
import base64
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from src.common.wire.provider_control import MAX_FRAME_BYTES, ControlRequest, ControlResponse, encode_frame
from src.connectors.browser import banks, owner_login
from src.connectors.browser.interaction import BrowserLeaseRegistry
from src.connectors.browser.owner_login import Login, OwnerLogin, _login_request
from src.connectors.browser.profiles import Profile

_PROVIDER = "alfa_web"
_ORIGIN = banks.ORIGINS[_PROVIDER]
_JPEG = b"\xff\xd8fixture\xff\xd9"


@pytest.fixture
def manager(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> OwnerLogin:
    """Подготавливает независимое хранилище и проверку поколения."""
    tmp_path.chmod(0o700)
    key = tmp_path / "key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    monkeypatch.setenv("BROWSER_PROFILE_DIR", str(tmp_path))
    monkeypatch.setenv("BROWSER_KEY_FILE", str(key))
    service = OwnerLogin(_PROVIDER, tmp_path / "check.sock", BrowserLeaseRegistry())
    service.admission.check = AsyncMock(return_value=1)
    return service


def _request(op: str = "start", **data) -> ControlRequest:
    """Создаёт команду с отдельным идентификатором владельца."""
    return ControlRequest(v=1, id=str(uuid4()), owner=str(uuid4()), provider=_PROVIDER,
                          connection=str(uuid4()), generation=1, op=op, data=data)


def _command(start: ControlRequest, op: str, **data) -> ControlRequest:
    """Сохраняет привязку при смене номера команды."""
    return ControlRequest.model_validate(dict(start.model_dump(), id=str(uuid4()), op=op, data=data))


@pytest.fixture
def page(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """Моделирует одну страницу входа и видимый запрос подтверждения."""
    page = MagicMock(url=_ORIGIN + "/", frames=[object()])
    page.screenshot = AsyncMock(return_value=_JPEG)
    page.locator.return_value.filter.return_value.count = AsyncMock(return_value=0)
    page.locator.return_value.count = AsyncMock(return_value=1)
    page.locator.return_value.fill = AsyncMock()
    page.mouse.click = AsyncMock()
    page.closed = AsyncMock()

    async def start(session: Login) -> None:
        """Устанавливает временный контекст вместо запуска Chromium."""
        session.lease.page = page
        session.lease.context = MagicMock(pages=[page])
        session.lease.resources.push_async_callback(page.closed)

    monkeypatch.setattr(Login, "start", start)
    return page


def test_isolation_and_sequence(manager: OwnerLogin, page: MagicMock) -> None:
    """Отказывает чужому владельцу и повторному вводу даже после успешного события."""
    async def scenario() -> None:
        """Проверяет одноразовый номер через обработчик команд."""
        start = _request()
        login_id = (await manager.handle(start))["login_id"]
        with pytest.raises(BlockingIOError):
            await manager.handle(start)
        with pytest.raises(LookupError):
            await manager.handle(_request("frame", login_id=login_id))
        frame = _command(start, "frame", login_id=login_id)
        result = await manager.handle(frame)
        assert result["frame"] == base64.b64encode(_JPEG).decode() and result["origin"] == _ORIGIN
        encode_frame(ControlResponse(v=1, id=frame.id, ok=True, data=result), request=frame)
        command = _command(start, "input", login_id=login_id, seq=result["seq"], event=dict(type="tap", x=719, y=1279))
        await manager.handle(command)
        with pytest.raises(ValueError):
            await manager.handle(command)
        page.mouse.click.assert_awaited_once_with(719, 1279)
        page.closed.assert_awaited_once()
        assert not manager.sessions

    asyncio.run(scenario())


@pytest.mark.parametrize("case", ["oversize", "expired", "absolute", "cross", "focus", "cancel", "purge"])
def test_cleanup(case: str, manager: OwnerLogin, page: MagicMock) -> None:
    """Закрывает временный контекст при нарушении границ и явном отказе владельца."""
    async def scenario() -> None:
        """Проверяет размер, сроки, происхождение и ограничение фокуса."""
        start = _request()
        login_id = (await manager.handle(start))["login_id"]
        session = next(iter(manager.sessions.values()))
        frame = _command(start, "frame", login_id=login_id)
        if case == "oversize":
            page.screenshot.return_value = b"x" * (MAX_FRAME_BYTES + 1)
        elif case == "expired":
            session.lease.touched_at -= 301
        elif case == "absolute":
            session.lease.created_at -= 601
        elif case == "cross":
            page.url = "https://example.org/"
        elif case == "purge":
            manager.admission.check.side_effect = PermissionError
            assert await manager.handle(_command(start, "purge")) == {}
            return
        else:
            seq = (await manager.handle(frame))["seq"]
            event = dict(type="cancel") if case == "cancel" else dict(type="text", text="fixture-code")
            command = _command(start, "input", seq=seq, login_id=login_id, event=event)
            page.locator.return_value.count.return_value = 0
            if case == "cancel":
                await manager.handle(command)
            else:
                with pytest.raises(PermissionError):
                    await manager.handle(command)
            page.locator.return_value.fill.assert_not_awaited()
            return
        with pytest.raises((banks.BankUnavailable, LookupError)):
            await manager.handle(frame)

    asyncio.run(scenario())
    page.closed.assert_awaited_once()
    assert not manager.sessions


def test_minimal_verified_session(manager: OwnerLogin, page: MagicMock, monkeypatch: pytest.MonkeyPatch) -> None:
    """Сохраняет только защищённый сеанс после независимой проверки и удаляет при отзыве."""
    verify = AsyncMock()
    monkeypatch.setattr(owner_login, "_verify", verify)

    async def scenario() -> None:
        """Проверяет отсутствие формы, кода, локального хранилища и кадра в профиле."""
        start = _request()
        login_id = (await manager.handle(start))["login_id"]
        frame = _command(start, "frame", login_id=login_id)
        seq = (await manager.handle(frame))["seq"]
        await manager.handle(_command(start, "input", seq=seq, login_id=login_id,
                                      event=dict(type="text", text="fixture-code")))
        page.locator.return_value.fill.assert_awaited_once()
        session = next(iter(manager.sessions.values()))
        cookie = dict(name="session", secure=True, httpOnly=True, domain="web.alfabank.ru", value="fixture-session")
        session.lease.context.storage_state = AsyncMock(return_value=dict(
            cookies=[cookie, dict(cookie, name="otp", value="fixture-code")], origins=[{"localStorage": "fixture-code"}],
        ))
        monkeypatch.setattr(owner_login, "_authenticated", AsyncMock(return_value=True))
        result = await manager.handle(frame)
        assert result["frame"] is None and result["state"] == "verifying" and not manager.sessions
        profile = Profile(start.owner, _PROVIDER, start.connection)
        with profile.lock():
            assert profile.load() == dict(cookies=[cookie], origins=[]) and profile.generation == 1
            assert b"fixture-session" not in profile.path.read_bytes()
        verify.assert_awaited_once()
        assert (await manager.handle(_command(start, "probe")))["state"] == "ready"
        await manager.handle(_command(start, "purge"))
        assert not profile.path.exists()

    asyncio.run(scenario())


def test_auth_targets() -> None:
    """Разрешает только известные маршруты входа на точном HTTPS-источнике."""
    for path in ("/payments", "/transfer", "/login?next=/submit", "/auth/../commit", "/unknown"):
        assert not _login_request(SimpleNamespace(url=_ORIGIN + path, method="POST"), _ORIGIN)
    assert _login_request(SimpleNamespace(url=_ORIGIN + "/login", method="POST"), _ORIGIN)
    assert not _login_request(SimpleNamespace(url=_ORIGIN + ".invalid/login", method="POST"), _ORIGIN)


@pytest.mark.skipif(getattr(os, "getuid", lambda: -1)() != 10001, reason="Нужен UID контейнера драйвера")
def test_chromium_private_login(manager: OwnerLogin, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проходит оба приватных сокета, форму Chromium и проверку на чистой странице."""
    from src.common.wire.provider_control import decode_frame

    async def fixture(route) -> None:
        """Заменяет сеть локальной формой с сеансовой cookie без элементов баланса."""
        request = route.request
        headers = {}
        if request.method == "POST":
            assert request.url == _ORIGIN + "/login"
            headers["Set-Cookie"] = "session=fixture; Path=/; Secure; HttpOnly"
        if headers or request.headers.get("cookie") == "session=fixture":
            html = '<main data-testid="accounts">Accounts</main>'
        else:
            html = '<form method="post" action="/login"><input name="login" autofocus></form>'
        await route.fulfill(content_type="text/html", headers=headers, body=html)

    async def check(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Проверяет поля запроса допуска и возвращает решение с тем же идентификатором."""
        request = decode_frame(await reader.readline(), ControlRequest)
        assert request.provider == _PROVIDER and request.generation == 1
        response = ControlResponse(v=1, id=request.id, ok=True, data={"allowed": True})
        writer.write(encode_frame(response, request=request))
        await writer.drain()
        writer.close()

    async def scenario() -> None:
        """Открывает одно соединение на команду и сверяет результат по схеме W."""
        path = tmp_path / "control.sock"
        peer = tmp_path / "check.sock"
        manager.admission = owner_login.Admission(peer, _PROVIDER)
        server = await asyncio.start_unix_server(check, peer)
        peer.chmod(0o600)

        async def send(request: ControlRequest) -> dict:
            """Проверяет ответ драйвера вместе с лимитом всего сообщения."""
            reader, writer = await asyncio.open_unix_connection(path, limit=512 * 1024)
            writer.write(encode_frame(request))
            await writer.drain()
            response = decode_frame(await reader.readline(), request)
            writer.close()
            assert response.ok, response.error
            return response.data

        async with server, manager.listen(path):
            start = _request()
            login_id = (await send(start))["login_id"]
            frame = _command(start, "frame", login_id=login_id)
            for event in (dict(type="text", text="fixture"), dict(type="enter")):
                current = await send(frame)
                assert current["frame"] and current["state"] == "login_required"
                await send(_command(start, "input", login_id=login_id, seq=current["seq"], event=event))
            session = next(iter(manager.sessions.values()))
            await session.lease.page.locator("main").wait_for(timeout=3000)
            assert (await send(frame))["frame"] is None
            assert (await send(_command(start, "probe")))["state"] == "ready"
            await send(_command(start, "purge"))
        assert not path.exists()

    monkeypatch.setattr(banks, "_fetch", fixture)
    asyncio.run(scenario())


@pytest.mark.parametrize("failure", ["challenge", "withdrawn"])
def test_no_profile_on_failed_verification(
    manager: OwnerLogin, page: MagicMock, failure: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Удаляет временный контекст и поздно записанный профиль после отказа сервера."""
    async def scenario() -> None:
        """Воспроизводит запрос второго фактора или отзыв допуска перед ответом."""
        start = _request()
        login_id = (await manager.handle(start))["login_id"]
        session = next(iter(manager.sessions.values()))
        cookie = dict(name="session", secure=True, httpOnly=True, domain="web.alfabank.ru", value="fixture")
        session.lease.context.storage_state = AsyncMock(return_value=dict(cookies=[cookie], origins=[]))
        monkeypatch.setattr(owner_login, "_authenticated", AsyncMock(return_value=True))
        verify = AsyncMock()
        if failure == "challenge":
            verify.side_effect = banks.LoginRequired
        else:
            manager.admission.check.side_effect = [1, 1, PermissionError]
        monkeypatch.setattr(owner_login, "_verify", verify)
        with pytest.raises((banks.LoginRequired, PermissionError)):
            await manager.handle(_command(start, "frame", login_id=login_id))
        assert not Profile(start.owner, _PROVIDER, start.connection).path.exists()
        assert not manager.sessions
        page.closed.assert_awaited_once()

    asyncio.run(scenario())
