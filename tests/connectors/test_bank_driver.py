"""Проверяет профиль, ограничения банковского сценария и подписанный маршрут в изолированном браузере."""

import asyncio
import base64
import hashlib
import os
import sys
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from scripts.security.build_provider_catalog import declarations
from src.common.wire.connector import BANK_PROVIDERS, CatalogV2, DriverRequestV2, canonical_json, preview_digest
from src.common.wire.connector import DeclaredToolV2, provider_schemas, provider_tool_id
from src.connectors.browser import bank_driver, banks
from src.connectors.browser.banks import ORIGINS, BankUnavailable, parse_balance, same_origin
from src.connectors.browser.interaction import BrowserLeaseRegistry, interact
from src.connectors.browser.profiles import Profile, ProfileUnavailable
from src.connectors.drivers import driver_envelope
from src.connectors.service import read_catalog


@pytest.fixture
def private_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Создаёт каталог и независимый эфемерный ключ для одного теста."""
    if os.name != "posix":
        pytest.skip("Файловые права и блокировки проверяются в Linux")
    key = tmp_path / "key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o400)
    directory = tmp_path / "profiles"
    directory.mkdir(mode=0o700)
    monkeypatch.setenv("BROWSER_KEY_FILE", str(key))
    monkeypatch.setenv("BROWSER_PROFILE_DIR", str(directory))
    return directory


def test_encrypted_binding(private_store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет перенос шифротекста между профилями, конкуренцию и истечение срока."""
    profile = Profile("owner", "alfa_web", "one")
    state = {"cookies": [{"value": "fixture"}], "origins": []}
    with profile.lock():
        profile.save(state)
        with pytest.raises(BlockingIOError), Profile("owner", "alfa_web", "one").lock():
            pytest.fail("Конкурирующее открытие профиля")
    raw = profile.path.read_bytes()
    assert b"fixture" not in raw and profile.path.parent == private_store
    for other in (
        Profile("other", "alfa_web", "one"), Profile("owner", "vtb_web", "one"), Profile("owner", "alfa_web", "two"),
    ):
        other.path.write_bytes(raw)
        other.path.chmod(0o600)
        with pytest.raises(ProfileUnavailable):
            other.load()
    restarted = Profile("owner", "alfa_web", "one")
    assert restarted.load() == state
    deadline = profile.expires_at
    monkeypatch.setattr(time, "time", lambda: deadline - 1)
    restarted.save(state)
    monkeypatch.setattr(time, "time", lambda: deadline)
    with pytest.raises(ProfileUnavailable):
        restarted.load()
    assert not restarted.path.exists()


@pytest.mark.parametrize("provider", BANK_PROVIDERS)
def test_signed_browser_call(
    provider: str, private_store: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет отзыв, привязку источника и отсутствие браузерных данных в результате."""
    signer = Ed25519PrivateKey.generate()
    public = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    tools = declarations("owner", provider, "link")
    catalog = CatalogV2(kind="browser", protocol=2, revision=1, expires_at=int(time.time()) + 300, tools=tools)
    raw = canonical_json(catalog.model_dump())
    path = private_store.parent / "catalog.json"
    path.write_bytes(canonical_json({
        "catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode(),
    }))
    command = DriverRequestV2(
        tool_id=tools[0].tool_id, client_id="owner", connection_id="link", provider_id=provider,
        operation_id="op", protocol=2, arguments={}, mode="read", digest=hashlib.sha256(raw).hexdigest(),
    )
    route, body = driver_envelope("browser", "execute", command, ORIGINS)
    profile = Profile("owner", provider, "link")
    state = {"cookies": [], "origins": []}
    profile.save(state)
    balances = {"accounts": [{"balance": "5.00", "currency": "RUB"}]}
    visit = AsyncMock(return_value=(balances, {"secret": "fixture"}))
    monkeypatch.setattr(bank_driver, "visit", visit)
    with TestClient(bank_driver.create_app(provider, public, path)) as client:
        for change in ({"origin": "https://example.org"}, {"method": "cancel"}, {"scenario": "foreign"}):
            assert client.post(route, json=body | change).status_code == 403
        with profile.lock():
            assert client.post(route, json=body).json()["status"] == "rejected"
        visit.assert_not_awaited()
        response = client.post(route, json=body)
        assert response.json()["data"] == balances and b"fixture" not in response.content
        visit.assert_awaited_once_with(provider, state)
        assert profile.load() == {"secret": "fixture"}
        visit.side_effect = BankUnavailable("challenge")
        assert client.post(route, json=body).json()["status"] == "rejected"
        profile.revoke()
        assert client.post(route, json=body).json()["status"] == "rejected"
        assert visit.await_count == 2


def test_bank_origin_and_amount() -> None:
    """Разрешает только точный источник и одну однозначную сумму."""
    assert parse_balance("1\u00a0234,56 ₽") == {"balance": "1234.56", "currency": "RUB"}
    assert parse_balance("−0,5 USD") == {"balance": "-0.50", "currency": "USD"}
    for malformed in ("1 USD 2 USD", "100", "Баланс скрыт", "1.999 ₽", "12 34 ₽"):
        with pytest.raises(BankUnavailable):
            parse_balance(malformed)
    for origin in ORIGINS.values():
        assert same_origin(origin + "/accounts", origin)
        for url in (origin + ".example.com", origin + "@example.com", origin.replace("https:", "http:")):
            assert not same_origin(url, origin)


def test_browser_lease_registry_allows_two_contexts_and_expires() -> None:
    """Проверяет раздельные контексты владельцев и оба предельных срока."""
    registry = BrowserLeaseRegistry()
    first = registry.acquire("owner-a", "alfa_web", "one")
    second = registry.acquire("owner-b", "alfa_web", "two")
    assert first is not second
    with pytest.raises(BankUnavailable):
        registry.acquire("owner-c", "alfa_web", "three")
    asyncio.run(registry.reap(first.created_at + 5 * 60 + 1))
    assert first.closed and second.closed
    third = registry.acquire("owner-c", "alfa_web", "three")
    third.touched_at = third.created_at + 899
    asyncio.run(registry.reap(third.created_at + 900))
    assert third.closed


class _ControlledBrowser:
    """Имитирует границу Playwright и сохраняет страницы до явного закрытия."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Подменяет только библиотеку браузера, оставляя драйвер и проверку подписи."""
        self.contexts: list[MagicMock] = []
        self.storage = {"cookies": [], "origins": []}
        self.entered = Event()
        self.resume = Event()
        self.resume.set()
        manager = MagicMock()
        manager.__aenter__.return_value.chromium.launch = AsyncMock(side_effect=self.launch)
        module = MagicMock()
        module.async_playwright = MagicMock(return_value=manager)
        module.Error = OSError
        monkeypatch.setitem(sys.modules, "playwright.async_api", module)

    async def launch(self, **options: object) -> MagicMock:
        """Создаёт отдельную страницу со ссылкой и управляемой задержкой загрузки."""
        browser = MagicMock(close=AsyncMock())
        context = MagicMock(route=AsyncMock(), route_web_socket=AsyncMock(), close=AsyncMock())
        context.browser = browser
        self.contexts.append(context)
        browser.new_context = AsyncMock(return_value=context)
        context.storage_state = AsyncMock(return_value=self.storage)
        page = MagicMock()
        context.new_page = AsyncMock(return_value=page)
        context.pages = [page]
        page.challenge = False

        async def goto(url: str, **kwargs: object) -> None:
            """Меняет адрес только на странице вызвавшего контекста."""
            page.url = url
            self.entered.set()
            if context is self.contexts[0] and not self.resume.is_set():
                assert await asyncio.to_thread(self.resume.wait, 5)

        def locator(selector: object) -> MagicMock:
            """Различает ссылку на счета и запрос проверки входа."""
            items = MagicMock()
            items.filter.return_value = items
            items.count = AsyncMock(return_value=int(selector == "a[href]" or page.challenge))
            items.evaluate_all = AsyncMock(return_value=[{
                "index": 0, "tag": "a", "role": "link", "label": "Счета", "meta": "Счета", "disabled": False,
                "href": ORIGINS["alfa_web"] + "/accounts", "target": "", "options": [], "submit": False,
            }])
            link = MagicMock(dispose=AsyncMock(), evaluate=AsyncMock(return_value=items.evaluate_all.return_value[0]))
            items.nth.return_value.element_handle = AsyncMock(return_value=link)

            async def click(**kwargs: object) -> None:
                """Имитирует переход по ссылке на счета."""
                await page.goto(ORIGINS["alfa_web"] + "/accounts")

            link.click = AsyncMock(side_effect=click)
            return items

        page.locator = locator
        page.get_by_text = locator
        page.goto = AsyncMock(side_effect=goto)
        page.evaluate = AsyncMock(side_effect=lambda _: ["Счета" if page.url.endswith("/accounts") else "Обзор", 0, 0])
        return browser


@pytest.fixture
def signed_browser(private_store: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple]:
    """Проверяет закрытие каждого подменённого браузера."""
    browser = _ControlledBrowser(monkeypatch)
    for call in _signed_calls(private_store):
        yield browser, call
    for context in browser.contexts:
        context.browser.close.assert_awaited_once()


def _signed_calls(private_store: Path) -> Iterator:
    """Публикует подписанный каталог двух владельцев внутри изолированного теста."""
    signer = Ed25519PrivateKey.generate()
    public = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    provider = "alfa_web"
    tools = {}
    for owner in ("alice", "bob"):
        Profile(owner, provider, "link").save({"cookies": [
            {"name": "fixture", "value": owner, "domain": "web.alfabank.ru", "path": "/"},
        ], "origins": []})
        for action in ("observe", "navigate", "commit"):
            tools[owner, action] = declarations(owner, provider, "link", action=action)[0]
        _, inputs, outputs = provider_schemas(provider, "prepare")
        tools[owner, "prepare"] = DeclaredToolV2(
            tool_id=provider_tool_id(provider, "prepare", owner, "link"), domain="bank", version=1,
            description="Проверить условия", effect="read", input_schema=inputs, output_schema=outputs,
            connection_id="link", provider_id=provider, owners=[owner],
        )
        assert tools[owner, "commit"].supports_status
    catalog = CatalogV2(
        kind="browser", protocol=2, revision=1, expires_at=int(time.time()) + 300, tools=list(tools.values()),
    )
    raw = canonical_json(catalog.model_dump())
    path = private_store.parent / "catalog.json"
    path.write_bytes(canonical_json({
        "catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode(),
    }))

    def call(owner: str, *, operation: str = "", status: bool = False, **arguments: str) -> dict:
        """Отправляет новый вызов через штатный маршрут и подписанный каталог."""
        action = "commit" if operation else "navigate" if arguments else "observe"
        tool = tools[owner, "prepare" if not operation and arguments.keys() == {"snapshot", "ref"} else action]
        method = "get_status" if status else "execute"
        command = DriverRequestV2(
            tool_id=tool.tool_id, client_id=owner, connection_id="link", provider_id=provider,
            operation_id=operation or uuid4().hex, protocol=2, arguments=arguments,
            mode="status" if status else "user_confirmed" if operation else "read",
            digest=hashlib.sha256(raw).hexdigest(),
        )
        _, snapshot = read_catalog(path, "browser", public)
        route, body = driver_envelope("browser", method, command, ORIGINS, snapshot=snapshot)
        response = client.post(route, json=body)
        assert response.status_code == 200 and b"private-field" not in response.content
        return response.json()

    with TestClient(bank_driver.create_app(provider, public, path)) as client:
        yield call


def test_signed_live_navigation(signed_browser: tuple) -> None:
    """Проверяет продолжение отдельными запросами, изоляцию и отзыв профиля."""
    browser, call = signed_browser
    first = call("alice")["data"]
    opened = call("alice", action="open", snapshot=first["snapshot"], ref=first["controls"][0]["ref"])
    assert opened["data"]["summary"] == "Счета"
    other = call("bob")["data"]
    assert other["summary"] == "Обзор" and other["snapshot"] != first["snapshot"]
    assert call("alice")["data"] == opened["data"]
    alice, bob = browser.contexts
    assert alice.pages[0].goto.await_count == 2 and bob.pages[0].goto.await_count == 1
    Profile("alice", "alfa_web", "link").revoke()
    assert call("alice")["status"] == "rejected"
    alice.browser.close.assert_awaited_once()
    bob.browser.close.assert_not_awaited()


def test_signed_parallel_owners(signed_browser: tuple) -> None:
    """Проверяет взаимное исключение для одного профиля при параллельной работе двух владельцев."""
    browser, call = signed_browser
    browser.resume.clear()
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(call, "alice")
        try:
            assert browser.entered.wait(3)
            assert call("alice")["status"] == "rejected"
            assert call("bob")["status"] == "succeeded"
            assert not first.done()
        finally:
            browser.resume.set()
        assert first.result(timeout=5)["status"] == "succeeded"
    assert len(browser.contexts) == 2


def test_signed_read_only_page(signed_browser: tuple) -> None:
    """Отклоняет изменение поля, запрос записи и страницу повторного входа."""
    browser, call = signed_browser
    first = call("alice")["data"]
    context = browser.contexts[0]
    page = context.pages[0]
    denied = call("alice", action="fill", snapshot=first["snapshot"], ref=first["controls"][0]["ref"], value="x")
    assert denied["status"] == "rejected"
    assert page.goto.await_count == 1
    assert call("bob")["status"] == "succeeded"
    context = browser.contexts[-1]
    guard = context.route.await_args.args[1]
    route = MagicMock(abort=AsyncMock(), fetch=AsyncMock())
    route.request.url = ORIGINS["alfa_web"] + "/accounts"
    route.request.method = "POST"
    route.request.resource_type = "document"
    asyncio.run(guard(route))
    route.fetch.assert_not_awaited()
    route.abort.assert_awaited_once()
    assert context.pages[0].goto.await_count == 1


def test_signed_challenge(signed_browser: tuple) -> None:
    """Закрывает страницу при появлении формы повторной аутентификации."""
    browser, call = signed_browser
    assert call("alice")["status"] == "succeeded"
    context = browser.contexts[0]
    context.pages[0].challenge = True
    assert call("alice")["status"] == "rejected"
    context.browser.close.assert_awaited_once()


def test_signed_profile_deadline(signed_browser: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    """Закрывает живой браузер при истечении более короткого срока профиля."""
    browser, call = signed_browser
    profile = Profile("alice", "alfa_web", "link")
    profile.expires_at = int(time.time()) + 60
    profile.save({"cookies": [], "origins": []})
    assert call("alice")["status"] == "succeeded"
    monkeypatch.setattr(time, "time", lambda: profile.expires_at)
    assert call("alice")["status"] == "rejected"
    browser.contexts[0].browser.close.assert_awaited_once()


@pytest.mark.parametrize("provider", BANK_PROVIDERS)
def test_chromium_discovery(provider: str, private_store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет два независимых браузера и навигацию на незнакомой странице банка."""
    pytest.importorskip("playwright.async_api")
    layouts = {
        "tbank_web": "<nav><button>Журнал</button></nav>",
        "sber_web": '<span role="tab">Журнал</span>',
        "alfa_web": '<section><div role="menuitem">Журнал</div></section>',
        "vtb_web": '<a role="button">Журнал</a>',
    }
    origin = ORIGINS[provider]
    requests = []

    async def fixture(route) -> None:
        """Отдаёт локальную разметку и записывает только разрешённые запросы."""
        requests.append(route.request.url)
        if "/api/" in route.request.url:
            await route.fulfill(body="OK")
            return
        html = f"""
        <title>Банк</title><h1>Остаток 900 ₽</h1>{layouts[provider]}
        <script>document.querySelector('button,[role]').onclick = () => location.href='/v3/list?date=1'</script>
        <label>Поиск<input type="search" oninput="document.querySelector('output').innerText=this.value"></label>
        <select aria-label="Период" onchange="fetch('/api/rows?range='+this.value)">
        <option>Год</option><option value="week">Неделя</option></select>
        <input type="checkbox" aria-label="Доходы"><textarea placeholder="Описание"></textarea>
        <output>Покупка 50 ₽</output><a href="/payments/new?from=42">Платежи</a>
        <button onclick="document.title='Ошибка'">Оплатить</button><div style="height:2000px"></div>
        """
        await route.fulfill(content_type="text/html; charset=utf-8", body=html)

    async def scenario() -> None:
        """Проверяет все действия, повторное чтение и отказ при устаревании."""
        registry = BrowserLeaseRegistry()
        alice, bob = [registry.acquire(owner, provider, "link") for owner in ("alice", "bob")]

        async def start(lease) -> dict:
            """Открывает страницу с отдельным зашифрованным профилем."""
            profile = Profile(lease.owner, provider, "link")
            lease.busy = True
            with profile.lock():
                profile.save({"cookies": [], "origins": []})
                lease.bind(profile)
                await banks.open_page(lease, profile.load())
                return (await interact(lease, None))[0]

        async def act(view: dict, action: str, label: str, value: str | None = None) -> dict:
            """Находит элемент по подписи из последнего снимка."""
            ref = next(c["ref"] for c in view["controls"] if c["label"] == label)
            args = dict(action=action, ref=ref, snapshot=view["snapshot"], value=value)
            return (await interact(alice, args))[0]

        try:
            first, other = await asyncio.gather(start(alice), start(bob))
            assert first["snapshot"] != other["snapshot"]
            assert "Остаток 900 ₽" in first["summary"] and "Покупка 50 ₽" in first["summary"]
            with pytest.raises(BankUnavailable):
                await act(first, "open", "Оплатить")
            with pytest.raises(BankUnavailable):
                await interact(alice, dict(action="open", ref="unknown", snapshot=first["snapshot"]))
            view = await act(first, "open", "Журнал")
            assert alice.page.url == origin + "/v3/list?date=1"
            view = await act(view, "fill", "Поиск", "Магазин")
            assert "Магазин" in view["summary"]
            view = await act(view, "select", "Период", "Неделя")
            assert origin + "/api/rows?range=week" in requests
            view = await act(view, "select", "Доходы", "true")
            assert await alice.page.get_by_role("checkbox").is_checked()
            view = await act(view, "scroll", "Журнал", "down")
            await alice.page.wait_for_function("scrollY > 0")
            view = await act(view, "back", "Журнал")
            assert alice.page.url == bob.page.url
            assert (await interact(bob, None))[0] == other
            await alice.page.evaluate("document.title = 'Смена страницы'")
            with pytest.raises(BankUnavailable):
                await act(view, "open", "Журнал")
            await alice.page.set_content(
                '<input name="username" value="private-field"><input type="hidden" value="private-field">'
                "<div hidden>private-field</div><span>token=private-field</span>"
                + "<button>"
                + "x" * 600
                + "</button>"
                + "<button>Next</button>" * 120
                + "y" * 5000
            )
            bounded, _ = await interact(alice, None)
            assert len(bounded["controls"]) == 100 and len(bounded["summary"]) == 4096
            assert len(bounded["controls"][0]["label"]) == 512 and "private-field" not in str(bounded)
            for challenge in (
                '<input type="password">',
                '<input name="otp">',
                '<iframe title="captcha" id="captcha"></iframe>',
                '<input placeholder="ПИН-код">',
                "<p>Войдите снова</p>",
            ):
                await alice.page.set_content(challenge)
                with pytest.raises(BankUnavailable):
                    await interact(alice, None)
            alice.busy = bob.busy = False
            bob.profile.revoke()
            await registry.reap()
            assert bob.closed and not alice.closed
            await registry.reap(alice.touched_at + 300)
            assert alice.closed
        finally:
            await registry.reap(shutdown=True)

    monkeypatch.setattr(banks, "_fetch", fixture)
    asyncio.run(scenario())


def test_chromium_network_guard(private_store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет запрет записи и перенаправления до передачи данных за пределы браузера."""
    pytest.importorskip("playwright.async_api")
    origin = ORIGINS["alfa_web"]
    for url in (origin + "/%6cogout", origin + "/?action=login", "https://u:p@web.alfabank.ru/", "file:///tmp"):
        assert not banks.read_destination(url, origin)
    dispatched = []

    async def fixture(route) -> None:
        """Регистрирует разрешённые обращения и имитирует ответ с перенаправлением."""
        dispatched.append(route.request.url)
        if route.request.url.endswith("/redirect"):
            response = MagicMock(status=302, dispose=AsyncMock())
            with patch.object(route, "fetch", AsyncMock(return_value=response)):
                await original(route)
            return
        await route.fulfill(content_type="text/html", body="<button>History</button>")

    async def scenario() -> None:
        """Выполняет запросы из обработчика кнопки и проверяет отказ до отправки."""
        registry = BrowserLeaseRegistry()
        lease = registry.acquire("alice", "alfa_web", "one")
        lease.busy = True
        try:
            await banks.open_page(lease, {"cookies": [], "origins": []})
            dispatched.clear()
            scripts = [
                f"fetch('/write', {{method:'{method}'}})" for method in ("POST", "PUT", "PATCH", "DELETE", "HEAD")
            ]
            scripts += [
                "fetch('https://outside.invalid/')",
                "new WebSocket('wss://web.alfabank.ru/ws')",
                "fetch('/redirect')",
                "window.open('about:blank')",
            ]
            for script in scripts:
                lease.refused = False
                await lease.page.evaluate("() => {document.querySelector('button').onclick = () => {" + script + "}}")
                view, _ = await interact(lease, None)
                with pytest.raises(BankUnavailable):
                    await interact(
                        lease, dict(action="open", snapshot=view["snapshot"], ref=view["controls"][0]["ref"])
                    )
                assert dispatched == ([origin + "/redirect"] if "redirect" in script else [])
                dispatched.clear()
        finally:
            await registry.reap(shutdown=True)

    original = banks._fetch
    monkeypatch.setattr(banks, "_fetch", fixture)
    asyncio.run(scenario())


@pytest.mark.parametrize("case", [
    "ok", "lost", "unknown", "failed", "challenge", "redirect", "offsite", "stale", "drift", "changed", "wrong_body",
    "early_otp",
])
def test_chromium_commit(case: str, private_store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет подписанный платёж и сверку после потери ответа без повторной отправки."""
    pytest.importorskip("playwright.async_api")
    origin = ORIGINS["alfa_web"]
    posts = []
    reads = []
    fields = {"amount": "21.05", "currency": "RUB", "recipient": "Alice", "source_account": "A42"}
    original = banks._fetch

    async def fixture(route, *, reference=None) -> None:
        """Имитирует ответы банка за сетевым фильтром и отдельную историю владельца."""
        request = route.request
        assert request.headers.get("cookie") == "fixture=alice"
        if request.method == "POST":
            assert request.url == origin + "/payments" and reference
            posts.append(reference)
            if case == "lost":
                raise BankUnavailable("Ответ потерян после отправки.")
            if case == "redirect":
                response = MagicMock(status=307, dispose=AsyncMock())
                with patch.object(route, "fetch", AsyncMock(return_value=response)) as fetch:
                    try:
                        await original(route, reference=reference)
                    finally:
                        assert fetch.await_args.kwargs["max_redirects"] == 0
                        assert fetch.await_args.kwargs["headers"]["idempotency-key"] == reference
            html = '<input name="otp">' if case == "challenge" else "OK"
        elif request.url == origin + "/history":
            assert request.method == "GET"
            reads.append(request.url)
            state = "failed" if case == "failed" else "succeeded"
            row = dict(fields, receipt="R42", status=state)
            if case == "unknown":
                row["amount"] = "21.06"
            html = f'<section data-reference="{posts[0]}">' + "".join(
                f'<span data-field="{name}">{value}</span>' for name, value in row.items()
            ) + "</section>"
        else:
            assert request.method == "GET" and request.url == origin + "/"
            target = "https://outside.invalid/payments" if case == "offsite" else "/payments"
            hook = "this.recipient.value='Other'" if case == "changed" else ""
            if case == "early_otp":
                hook = "this.append(Object.assign(document.createElement('input'),{name:'otp'}))"
            extra = """<script>document.forms[0].onformdata=e=>e.formData.set('amount','88')</script>""" \
                if case == "wrong_body" else ""
            button = '<input type="submit" value="Pay">' if case == "lost" else "<button>Pay</button>"
            html = f"""
            <button onclick="this.hidden=true;document.forms[0].hidden=false">New</button>
            <form hidden method="post" action="{target}" onsubmit="{hook}">
            <label>Amount<input name="amount"></label>
            <select name="currency" aria-label="Currency"><option>USD</option><option>RUB</option></select>
            <input readonly name="source_account" value="A42">
            <output name="fee">0.00</output>
            <input name="recipient" value="Alice">{button}</form>{extra}
            """
        await route.fulfill(content_type="text/html; charset=utf-8", body=html)

    monkeypatch.setattr(banks, "_fetch", fixture)
    for call in _signed_calls(private_store):
        view = call("alice")["data"]
        for action, label, value in [("open", "New", None), ("fill", "Amount", "21.05"), ("select", "Currency", "RUB")]:
            ref = next(c["ref"] for c in view["controls"] if c["label"] == label)
            args = {"ref": ref, "snapshot": view["snapshot"], "action": action}
            if value:
                args["value"] = value
            view = call("alice", **args)["data"]
        ref = next(c["ref"] for c in view["controls"] if c["label"] == "Pay")
        prepared = call("alice", snapshot=view["snapshot"], ref=ref)
        if case == "offsite":
            assert prepared["status"] == "rejected" and not posts
            continue
        expected = dict(fields, fee="0.00")
        assert prepared["data"]["preview"] == canonical_json({"action": "payment", "fields": expected}).decode()
        assert not posts
        if case == "drift":
            expected["fee"] = "1.00"
        args = dict(snapshot="a" * 64 if case == "stale" else view["snapshot"], ref=ref,
                    preview=canonical_json({"action": "payment", "fields": expected}).decode())
        with pytest.raises(ValueError):
            call("alice", operation="op", **args, intent_digest_value="0" * 64)
        args["intent_digest_value"] = preview_digest(**args)
        if case not in {"stale", "drift"}:
            assert prepared["data"] == args
        result = call("alice", operation="op", **args)
        if case in {"offsite", "stale", "drift", "changed", "wrong_body", "early_otp"}:
            assert result["status"] == "rejected" and not posts and not reads
            continue
        assert len(posts) == 1
        if case in {"lost", "redirect", "challenge", "unknown"}:
            assert result["status"] == "uncertain" and result["data"] == {}
        elif case == "failed":
            assert result["status"] == "rejected"
        else:
            assert result["data"]["receipt"] == "R42"
        assert call("bob", operation="op", status=True)["status"] == "uncertain"
        count = len(reads)
        outcome = call("alice", operation="op", status=True)
        assert len(reads) == count + 1
        assert outcome["status"] == {"unknown": "uncertain", "failed": "rejected"}.get(case, "succeeded")
        assert call("alice", operation="op", **args) == outcome
        assert len(posts) == 1


@pytest.mark.parametrize("case", [
    "third_party", "legacy_transfer", "legacy_payment", "self", "unknown", "digest", "tamper", "stale", "guard",
])
def test_chromium_commit_action_matrix(case: str, private_store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет канонический перевод третьему лицу и отказ без вывода типа из полей."""
    pytest.importorskip("playwright.async_api")
    origin = ORIGINS["alfa_web"]
    posts = []
    payment = case == "legacy_payment"
    fields = {"amount": "21.05", "currency": "RUB", "recipient": "Alice", "source_account": "A42"}
    action = {
        "third_party": "transfer_third_party",
        "legacy_transfer": "transfer",
        "legacy_payment": "payment",
        "self": "transfer_self",
        "unknown": "wire",
    }.get(case, "transfer_third_party")
    form_path = "/payments" if payment else "/transfers"
    button = "Pay" if payment else "Transfer now"

    async def fixture(route, *, reference=None) -> None:
        """Имитирует форму перевода или платежа и не принимает чужой адрес отправки."""
        request = route.request
        if request.method == "POST":
            assert request.url == origin + form_path and reference
            posts.append(reference)
            html = "OK"
        elif request.url == origin + "/history":
            row = dict(fields, receipt="R42", status="succeeded")
            html = f'<section data-reference="{posts[0]}">' + "".join(
                f'<span data-field="{name}">{value}</span>' for name, value in row.items()
            ) + "</section>"
        else:
            hook = "this.recipient.value='Other'" if case == "guard" else ""
            html = f"""
            <form method="post" action="{form_path}" onsubmit="{hook}">
            <label>Amount<input name="amount" value="21.05"></label>
            <select name="currency" aria-label="Currency"><option selected>RUB</option></select>
            <input readonly name="source_account" value="A42">
            <output name="fee">0.00</output>
            <input name="recipient" value="Alice"><button>{button}</button></form>
            """
        await route.fulfill(content_type="text/html; charset=utf-8", body=html)

    monkeypatch.setattr(banks, "_fetch", fixture)
    for call in _signed_calls(private_store):
        view = call("alice")["data"]
        ref = next(c["ref"] for c in view["controls"] if c["label"] == button)
        preview = canonical_json({"action": action, "fields": dict(fields, fee="0.00")}).decode()
        args = dict(snapshot="a" * 64 if case == "stale" else view["snapshot"], ref=ref, preview=preview)
        if case == "digest":
            with pytest.raises(ValueError):
                call("alice", operation="op", **args, intent_digest_value="0" * 64)
            assert not posts
            continue
        args["intent_digest_value"] = preview_digest(**args)
        if case == "tamper":
            args["preview"] = canonical_json({"action": action, "fields": dict(fields, amount="99.00")}).decode()
            with pytest.raises(ValueError):
                call("alice", operation="op", **args)
            assert not posts
            continue
        result = call("alice", operation="op", **args)
        if case in {"legacy_transfer", "self", "unknown", "stale", "guard"}:
            assert result["status"] == "rejected" and not posts
            continue
        assert result["data"]["receipt"] == "R42" and len(posts) == 1


@pytest.mark.parametrize("fees", [
    [], [["", "", True]], [["0", "", False]], [["0", "USD", True]], [["-1", "", True]],
    [["0.001", "", True]], [["0", "", True], ["1", "", True]],
])
def test_unverified_fee(fees: list) -> None:
    """Запрещает подготовку без единственной видимой комиссии в валюте операции."""
    from src.connectors.browser.interaction import _payment

    origin = ORIGINS["alfa_web"]
    fields = {"recipient": "Merchant", "amount": "1.00", "currency": "RUB"}
    form = dict(
        url=origin + "/payment", visible=True, method="post", target="", name="", fees=fees,
        encoding="application/x-www-form-urlencoded",
        fields=[[name, value, "text", True, value] for name, value in fields.items()],
    )
    with pytest.raises(BankUnavailable):
        _payment(dict(role="button", label="Pay", payment=form), origin)


def test_managed_generation(private_store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Сверяет поколение перед чтением и возвратом и исключает устаревшую аренду."""
    from src.connectors.browser.owner_login import Admission, OwnerLogin

    browser = _ControlledBrowser(monkeypatch)
    monkeypatch.setenv("BROWSER_CONTROL_SOCKET", "/fixture/control.sock")
    monkeypatch.setenv("BROWSER_CHECK_SOCKET", "/fixture/check.sock")
    admission = AsyncMock(return_value=1)
    monkeypatch.setattr(Admission, "check", admission)
    monkeypatch.setattr(OwnerLogin, "listen", MagicMock(return_value=MagicMock()))
    cookie = dict(name="session", secure=True, httpOnly=True, domain="web.alfabank.ru", value="fixture")
    state = dict(cookies=[cookie], origins=[])
    browser.storage = state
    for call in _signed_calls(private_store):
        profile = Profile("alice", "alfa_web", "link")
        with profile.lock():
            profile.generation = 1
            profile.save(state)
        assert call("alice")["status"] == "succeeded"
        assert [item.args[2:] for item in admission.await_args_list] == [(0,), (1, "use"), (1, "return")]
        admission.return_value = 2
        assert call("alice")["status"] == "rejected"
        browser.contexts[0].browser.close.assert_awaited_once()
