"""Читает остатки в изолированном Chromium только на заранее заданных страницах банков."""

import asyncio
from decimal import Decimal
import re
from urllib.parse import urlsplit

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
    'input[type="password"], input[autocomplete="one-time-code"], input[autocomplete="tel"], '
    'iframe[src*="captcha" i], [id*="captcha" i], [class*="captcha" i], [aria-label*="ПИН" i]'
)
_AUTH_TEXT = re.compile(
    r"подтвердите вход|введите (?:пароль|код|пин)|сессия завершена|время сессии истекло|"
    r"подтвердите,? что вы не робот|проверка безопасности|captcha", re.IGNORECASE,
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
    parsed = urlsplit(url)
    return parsed.scheme == "https" and "https://" + parsed.netloc == origin


async def _fetch(route) -> None:
    """Проверяет ответ до передачи браузеру, чтобы он не продолжил цепочку перенаправлений."""
    response = await route.fetch(max_redirects=0, max_retries=0, timeout=5000)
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
            if same_origin(route.request.url, origin):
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
