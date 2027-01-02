"""Читает остатки в изолированном Chromium только на заранее заданных страницах банков."""

import asyncio
import re
from decimal import Decimal
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit

if TYPE_CHECKING:
    from .interaction import BrowserLease

ORIGINS = {
    "tbank_web": "https://www.tbank.ru",
    "sber_web": "https://online.sberbank.ru",
    "alfa_web": "https://web.alfabank.ru",
    "vtb_web": "https://online.vtb.ru",
}
_BALANCES = {
    "tbank_web": '[data-qa-type="account-balance"], [data-qa-type="accountBalance"]',
    "sber_web": '[data-testid="account-balance"], [data-test-id="account-balance"]',
    "alfa_web": '[data-test-id="account-amount"], [data-test-id="account-balance"]',
    "vtb_web": '[data-testid="account-amount"], [data-testid="account-balance"]',
}
_CHALLENGE = (
    'input[autocomplete="username"], input[name="login" i], '
    'input[type="password"], input[autocomplete~="one-time-code" i], input[autocomplete~="current-password"], '
    'iframe[src*="captcha" i], [id*="captcha" i], [class*="captcha" i], iframe[title*="captcha" i], '
    'input[name*="captcha" i], input[name="otp" i], input[name="pin" i]'
)
_AUTH_TEXT = re.compile(
    r"подтвердите вход|введите (?:пароль|код|пин)|сессия завершена|время сессии истекло|"
    r"подтвердите,? что вы не робот|проверка безопасности|captcha|войдите снова|"
    r"session expired|sign in again|enter (?:your )?(?:password|pin\b|otp\b|verification code)|"
    r"two.factor authentication|подтвердите личность|введите одноразовый код|войдите в (?:банк|личный кабинет)",
    re.IGNORECASE,
)
_CURRENCIES = {"₽": "RUB", "руб.": "RUB", "$": "USD", "€": "EUR", "¥": "CNY"}


class BankUnavailable(RuntimeError):
    """Отказывает при неизвестном интерфейсе, смене источника или запросе подтверждения."""


def parse_balance(text: str) -> dict[str, str]:
    """Принимает одну денежную величину с известным обозначением валюты."""
    match = re.fullmatch(
        r"([−-]?(?:\d{1,3}(?:[ \u00a0\u202f]\d{3}){1,5}|\d{1,18})(?:[,.]\d{1,2})?)"
        r"[ \u00a0\u202f]*(RUB|USD|EUR|CNY|₽|руб\.|\$|€|¥)", text.strip(), re.ASCII,
    )
    if match is None:
        raise BankUnavailable("Некорректная сумма на странице банка.")
    amount, currency = match.groups()
    value = Decimal("".join(amount.split()).replace(",", ".").replace("−", "-"))
    return {"balance": format(value, ".2f"), "currency": _CURRENCIES.get(currency, currency)}


def same_origin(url: str, origin: str) -> bool:
    """Сравнивает полное имя HTTPS-источника без допуска других портов и пользовательских данных."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return (
        origin.startswith("https://")
        and parsed.scheme == "https" and parsed.netloc.lower() in {origin[8:], origin[8:] + ":443"}
        and not re.search(r"[\x00-\x20\\]", url)
    )


def session_state(state: dict, provider: str) -> dict:
    """Оставляет только защищённые сеансовые cookie точного источника без содержимого форм."""
    host = urlsplit(ORIGINS[provider]).hostname
    cookies = [
        cookie for cookie in state["cookies"]
        if cookie.get("domain") == host and cookie.get("httpOnly") and cookie.get("secure")
        and cookie.get("name") in {"session", "sessionid", "JSESSIONID", "__Host-session"}
    ]
    if not cookies:
        raise BankUnavailable("Нет подтверждённого сеанса.")
    return {"cookies": cookies, "origins": []}


async def _fetch(route, *, reference: str | None = None) -> None:
    """Проверяет ответ до передачи браузеру, чтобы он не продолжил цепочку перенаправлений."""
    options = {}
    if reference is not None:
        # Служебная метка браузера не входит в реквизиты, передаваемые банку.
        headers = {**route.request.headers, "idempotency-key": reference}
        headers.pop("content-length", None)
        options = {"headers": headers, "post_data": route.request.post_data_buffer.rsplit(b"&", 1)[0]}
    response = await route.fetch(max_redirects=0, max_retries=0, timeout=5000, **options)
    try:
        if 300 <= response.status < 400:
            raise BankUnavailable("Неожиданное перенаправление.")
        await route.fulfill(response=response)
    finally:
        await response.dispose()


async def _balances(page, provider: str) -> list[dict[str, str]]:
    """Проверяет видимые поля входа и возвращает только значения известных элементов."""
    selector = _BALANCES[provider] + ', [aria-label="Баланс счёта"], [aria-label="Остаток на счёте"]'
    fields = page.locator(selector).filter(visible=True)
    await fields.first.wait_for(state="visible", timeout=3000)
    if (
        await page.locator(_CHALLENGE).filter(visible=True).count()
        or await page.get_by_text(_AUTH_TEXT).filter(visible=True).count()
    ):
        raise BankUnavailable("Требуется участие владельца.")
    values = await fields.all_inner_texts()
    if not 1 <= len(values) <= 64:
        raise BankUnavailable("Неожиданное количество счетов.")
    return [parse_balance(text) for text in values]


async def visit(provider: str, state: dict | None) -> tuple[dict, dict]:
    """Открывает вход только по локальной команде оператора. Драйвер передаёт готовое состояние."""
    from playwright.async_api import Error, async_playwright

    origin = ORIGINS[provider]
    target = origin + ("/mybank/" if provider == "tbank_web" else "/")
    refused = False

    async def guard(route) -> None:
        nonlocal refused
        try:
            if same_origin(route.request.url, origin) and (state is None or _read_request(route.request, origin)):
                await _fetch(route)
                return
            if route.request.is_navigation_request():
                refused = True
        except (BankUnavailable, ValueError, Error):
            refused = True
        await route.abort()

    async def close_socket(ws) -> None:
        await ws.close()

    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=state is not None, chromium_sandbox=True, timeout=4000)
            try:
                context = await browser.new_context(
                    storage_state=state, service_workers="block", accept_downloads=False, locale="ru-RU",
                )
                await context.route("**/*", guard)
                await context.route_web_socket("**/*", close_socket)
                page = await context.new_page()
                await page.goto(target, wait_until="domcontentloaded", timeout=5000)
                if state is None:
                    await asyncio.to_thread(input, f"Войди на {origin} в окне банка и нажми Enter здесь. ")
                accounts = await _balances(page, provider)
                saved = await context.storage_state(indexed_db=True)
                if refused or len(context.pages) != 1 or not same_origin(page.url, origin):
                    raise BankUnavailable("Неподтверждённая страница банка.")
                return {"accounts": accounts}, saved
            finally:
                await browser.close()
    except Error:
        raise BankUnavailable("Не удалось подтвердить состояние браузера.") from None


_UNSAFE_TARGET = re.compile(
    r"(?:^|[/?#&=;._-])(?:auth|login|log[-_]?out|log[-_]?in|sign[-_]?(?:in|out)|oauth2?|relogin|"
    r"captcha|2fa|otp|logoutall|signoff|logoff|re-auth|authorization|authenticate|"
    r"end[-_]?session|delete|execute|commit|confirm|submit)(?=$|[/?#&=;._-])",
    re.IGNORECASE,
)


def read_destination(url: str, origin: str) -> bool:
    """Разрешает чтение внутри источника, исключая вход, выход и завершение операций."""
    if not same_origin(url, origin):
        return False
    parsed = urlsplit(url)
    target = "?".join((parsed.path, parsed.query, parsed.fragment))
    return not _UNSAFE_TARGET.search(unquote(unquote(target)))


def _read_request(request: Any, origin: str) -> bool:
    """Проверяет метод и адрес до отправки документа, ресурса или запроса данных."""
    return request.method == "GET" and read_destination(request.url, origin)


class LoginRequired(BankUnavailable):
    """Отмечает необходимость нового входа владельца."""


async def check_challenge(page: Any) -> None:
    """Исключает видимые поля входа и запросы второго фактора."""
    if (
        await page.locator(_CHALLENGE).filter(visible=True).count()
        or await page.get_by_text(_AUTH_TEXT).filter(visible=True).count()
    ):
        raise LoginRequired("Требуется участие владельца.")


async def check_page(page: Any, provider: str) -> None:
    """Отклоняет неизвестные страницы, формы авторизации и запросы подтверждения."""
    if not read_destination(page.url, ORIGINS[provider]):
        raise BankUnavailable("Недоступная страница.")
    await check_challenge(page)


async def open_page(lease: "BrowserLease", state: dict, *, history: bool = False) -> None:
    """Открывает Chromium один раз и передаёт его ресурсы аренде до её закрытия."""
    from playwright.async_api import Error, async_playwright

    origin = ORIGINS[lease.provider]
    target = origin + ("/mybank/" if lease.provider == "tbank_web" else "/")
    if history:
        target = origin + "/history"

    async def guard(route) -> None:
        """Разрешает чтение только во время подписанного запроса с действующим профилем."""
        try:
            if lease.busy and not lease.refused and not lease.expired():
                if _read_request(route.request, origin):
                    await _fetch(route)
                    return
                if not history and lease.submission and route.request.method == "POST":
                    submission, lease.submission = lease.submission, None
                    reference = await submission(route.request)
                    await _fetch(route, reference=reference)
                    return
        except (BankUnavailable, Error, ValueError, OSError):
            pass
        lease.refused = True
        await route.abort()

    async def close_socket(ws) -> None:
        """Блокирует отдельный сетевой канал страницы."""
        lease.refused = True
        await ws.close()

    try:
        playwright = await lease.resources.enter_async_context(async_playwright())
        browser = await playwright.chromium.launch(headless=True, chromium_sandbox=True, timeout=4000)
        lease.resources.push_async_callback(browser.close)
        context = await browser.new_context(
            storage_state=state, service_workers="block", accept_downloads=False, locale="ru-RU",
            java_script_enabled=not history,
        )
        lease.context = context
        await context.route("**/*", guard)
        await context.route_web_socket("**/*", close_socket)
        lease.page = await context.new_page()
        def reject_popup(popup: Any) -> None:
            """Запоминает открытие дополнительной вкладки даже после её закрытия."""
            lease.refused = True

        context.on("page", reject_popup)
        response = await lease.page.goto(target, wait_until="domcontentloaded", timeout=5000)
        if history and (response is None or response.status != 200 or lease.page.url != target):
            raise BankUnavailable("История банка недоступна.")
    except Error:
        raise BankUnavailable("Не удалось открыть страницу банка.") from None
