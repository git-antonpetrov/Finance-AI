"""Удерживает изолированные страницы банка и проверяет действия по снимку интерфейса."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl

from src.common.wire.connector import canonical_json, preview_digest

from .banks import ORIGINS, BankUnavailable, LoginRequired, _CHALLENGE, check_page, read_destination
from .profiles import Profile

_IDLE_TTL = 5 * 60
_ABSOLUTE_TTL = 15 * 60
_MAX_CONTEXTS = 2


def _digest(value: Any) -> str:
    """Возвращает стабильный отпечаток открытых данных страницы."""
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


_SELECTOR = (
    'a, button, input:not([type="hidden"]), select, textarea, [role="button"], [role="link"], '
    '[role="tab"], [role="combobox"], [role="checkbox"], [role="radio"], [role="menuitem"]'
)
_CHALLENGE_FIELD = re.compile(
    r"password|passcode|captcha|one.time.code|one.time.password|otp|(?:^|[^a-z])pin(?:$|[^a-z]|code)|"
    r"2fa|verification.code|security.code|sms.?code|пароль|пин(?:[- ]?код)?\b|код (?:из|подтверждения)|капча",
    re.I,
)
_CREDENTIAL = re.compile(r"username|login|credential|cvv|cvc|cc-|card.?number|логин|номер карты|secret|token", re.I)
_FINAL = re.compile(
    r"\b(?:pay|send|confirm|submit|delete|remove|execute|authorize|sign|log\s*out|exit|transfer now|make payment|"
    r"complete transfer|sign out|log off|"
    r"оплатить|заплатить|перевести|подтвердить|подписать|отправить|удалить|выйти|выход|совершить)\b",
    re.I,
)
# Состояние полей участвует в проверке свежести, но введённый текст не попадает в ответ.
_DESCRIBE = """
elements => elements.map((e, index) => {
    const tag = e.localName;
    const type = e.type || '';
    const attr = name => e.getAttribute(name) || '';
    const labels = Array.from(e.labels || [], x => x.innerText).join(' ');
    const labelled = attr('aria-labelledby').split(/\\s+/).map(id =>
        document.getElementById(id)?.innerText || '').join(' ').trim();
    const text = tag === 'textarea' || tag === 'select' ? '' : e.innerText;
    const button = ['button', 'submit', 'reset', 'image'].includes(type);
    const label = labelled || attr('aria-label') || labels || text || (button && e.value)
        || attr('placeholder') || attr('title') || attr('name') || e.id || tag;
    const role = attr('role') || (tag === 'a' ? 'link' : button ? 'button' : tag === 'select' ? 'combobox'
        : ['radio','checkbox'].includes(type) ? type : type === 'search' ? 'searchbox' : 'textbox');
    const meta = [label, text, e.id, attr('name'), attr('autocomplete'), attr('placeholder'),
        attr('aria-label'), attr('title'), button ? '' : type].join(' ');
    const form = e.form && type === 'submit' ? e.form : null;
    const payment = form && {
        url: e.hasAttribute('formaction') ? e.formAction : form.action,
        method: e.hasAttribute('formmethod') ? e.formMethod : form.method,
        target: e.getAttribute('formtarget') ?? form.target,
        encoding: e.hasAttribute('formenctype') ? e.formEnctype : form.enctype,
        name: e.name,
        visible: e.getClientRects().length > 0 && !e.closest('[aria-hidden=true]') &&
            e.checkVisibility({visibilityProperty:true, opacityProperty:true}),
        fees: Array.from(form.querySelectorAll('[data-field="fee"],output[name="fee"]'), x => [
            x.innerText, x.dataset.currency || '', x.getClientRects().length > 0 &&
            x.checkVisibility({visibilityProperty:true, opacityProperty:true}) && !x.closest('[aria-hidden=true]')
        ]),
        fields: Array.from(form.elements).filter(x => x !== e && x.localName !== 'output').map(x => [
            x.name, x.value, x.type, !x.closest('[aria-hidden=true]') && !x.matches(':disabled') && !x.multiple &&
            x.getClientRects().length > 0 && x.checkVisibility({visibilityProperty:true, opacityProperty:true}),
            x.selectedOptions?.[0]?.label ?? x.value
        ])
    };
    return {index, tag, role, label, type, meta, payment, href: e.href || '', target: e.target || '',
        protected: e.form?.method === 'post',
        submit: !!e.form && ['submit','image'].includes(type),
        disabled: e.matches(':disabled,[aria-disabled=true]') || !!e.readOnly,
        state: [type === 'password' ? '' : e.value, e.checked, attr('aria-checked'),
            attr('aria-selected'), attr('aria-expanded')],
        options: Array.from(e.options || [], o => [o.label, o.value, o.selected])};
})
"""
_VISIBLE_TEXT = """
() => {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let text = document.title, node;
    const ignored = 'script,style,textarea,form[method=post i],[hidden],[aria-hidden=true],[contenteditable]';
    while (text.length < 8192 && (node = walker.nextNode())) {
        const e = node.parentElement;
        if (!e || e.closest(ignored)) continue;
        if (e.checkVisibility({visibilityProperty:true, opacityProperty:true}) && node.textContent.trim())
            text += ' ' + node.textContent.trim();
    }
    return [text, scrollX, scrollY];
}
"""


def _clean(text: str, limit: int) -> str:
    """Удаляет управляющие символы и ограничивает длину видимого текста."""
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]", " ", text)
    text = re.sub(r"(?i)\b(token|password|secret|пароль)\s*[:=]\s*\S+", r"\1 [скрыто]", text)
    return " ".join(text.split())[:limit]


def _ensure_active(lease: BrowserLease) -> None:
    """Отказывает после нарушения сетевых правил, смены вкладки или отзыва сессии."""
    if lease.refused or lease.expired() or lease.context.pages != [lease.page]:
        raise BankUnavailable("Неподтверждённая страница банка.")


async def _snapshot(page: Any, provider: str, nonce: str) -> tuple[dict, dict[str, dict]]:
    """Связывает ссылки с текущим документом, состоянием формы и арендой."""
    await check_page(page, provider)
    url = page.url
    items = page.locator(_SELECTOR).filter(visible=True)
    descriptors = await items.evaluate_all(_DESCRIBE)
    text, x, y = await page.evaluate(_VISIBLE_TEXT)
    controls = []
    targets = {}
    for item in descriptors:
        if item["tag"] in {"input", "textarea"} and _CHALLENGE_FIELD.search(item["meta"]):
            raise LoginRequired("Требуется участие владельца.")
        if len(controls) >= 100 or item["disabled"] or _CREDENTIAL.search(item["meta"]):
            continue
        if item["href"] and not read_destination(item["href"], ORIGINS[provider]):
            continue
        role = _clean(item["role"], 64) or "control"
        ref = _digest([nonce, url, item])[:32]
        targets[ref] = item
        control = {"ref": ref, "role": role, "label": _clean(item["label"], 512) or role}
        if item["options"] and not item.get("protected"):
            control["value"] = _clean(" | ".join(o[0] for o in item["options"]), 512) or role
        elif role in {"checkbox", "radio"}:
            checked = item["state"][2] or str(item["state"][1]).lower()
            control["value"] = "true" if checked == "true" else "false"
        controls.append(control)
    result = {"controls": controls, "summary": _clean(text, 4096) or "Страница банка"}
    await check_page(page, provider)
    if url != page.url:
        raise BankUnavailable("Страница изменилась во время чтения.")
    result["snapshot"] = _digest([nonce, url, result, text, x, y, descriptors])
    return result, targets


@asynccontextmanager
async def _bound_element(page: Any, item: dict) -> AsyncIterator[Any]:
    """Закрепляет проверенный узел, чтобы при перерисовке действие не перешло на соседнее поле."""
    locator = page.locator(_SELECTOR).filter(visible=True).nth(item["index"])
    element = await locator.element_handle(timeout=1500)
    try:
        current = await element.evaluate("e => (" + _DESCRIBE + ")([e])[0]")
        if current | {"index": item["index"]} != item:
            raise BankUnavailable("Элемент страницы изменился.")
        yield element
    finally:
        await element.dispose()


async def _activate(page: Any, element: Any, item: dict, action: str, value: str | None) -> None:
    """Проверяет назначение элемента перед изменением формы или переходом."""
    role = item["role"]
    if action in {"open", "select"} and _FINAL.search(item["meta"]):
        raise BankUnavailable("Действие требует подтверждения.")
    if action == "open" and role in {"button", "link", "tab", "menuitem"}:
        if item["target"] not in {"", "_self"} or item["submit"]:
            raise BankUnavailable("Действие требует подтверждения.")
        await element.click(timeout=3000)
        return
    if value is None:
        raise BankUnavailable("Не задано значение поля.")
    if action == "fill" and (
        item["tag"] == "textarea"
        or (item["tag"] == "input" and item["type"] in {"text", "search", "number", "date", "tel", "email"})
    ):
        await element.fill(value, timeout=3000)
        return
    if action == "select":
        if item["tag"] == "select":
            matches = [o for o in item["options"] if value in o[:2]]
            if len(matches) == 1:
                await element.select_option(index=item["options"].index(matches[0]), timeout=3000)
                return
        elif role in {"checkbox", "radio"} and value in {"true", "false"}:
            checked = value == "true"
            if item["type"] in {"checkbox", "radio"}:
                await element.set_checked(checked, timeout=3000)
            elif item["state"][2] != value:
                await element.click(timeout=3000)
            return
        elif role == "combobox":
            await element.click(timeout=2000)
            await page.get_by_role("option", name=value, exact=True).click(timeout=2000)
            return
    raise BankUnavailable("Недопустимое действие страницы.")


async def interact(lease: BrowserLease, request: dict | None) -> tuple[dict, dict]:
    """Проверяет свежесть снимка до действия и повторно читает результат."""
    from playwright.async_api import Error

    page = lease.page
    try:
        _ensure_active(lease)
        before, targets = await _snapshot(page, lease.provider, lease.nonce)
        if request is not None:
            _ensure_active(lease)
            if request["snapshot"] != before["snapshot"]:
                raise BankUnavailable("Снимок страницы устарел.")
            if request["ref"] not in targets:
                raise BankUnavailable("Элемент страницы недоступен.")
            action = request["action"]
            if action == "back":
                await page.go_back(wait_until="domcontentloaded", timeout=5000)
            elif action == "scroll" and request.get("value") in (None, "up", "down"):
                await page.evaluate(
                    "top => window.scrollBy({top, behavior:'instant'})", -500 if request.get("value") == "up" else 500
                )
            else:
                item = targets[request["ref"]]
                async with _bound_element(page, item) as element:
                    _ensure_active(lease)
                    await _activate(page, element, item, action, request.get("value"))
            _ensure_active(lease)
            lease.nonce = secrets.token_hex(16)
            before, _ = await _snapshot(page, lease.provider, lease.nonce)
        saved = await lease.context.storage_state(indexed_db=True)
        _ensure_active(lease)
        return before, saved
    except Error:
        raise BankUnavailable("Не удалось подтвердить состояние браузера.") from None


def _payment(item: dict, origin: str) -> tuple[str, dict[str, str], str]:
    """Отделяет отправляемые поля от видимых условий проверенной формы."""
    form = item.get("payment")
    labels = {
        "transfer": {"transfer now", "send", "перевести", "отправить"},
        "payment": {"pay", "make payment", "оплатить", "заплатить"},
    }
    html_action = next((name for name in labels if form and form["url"] in {
        origin + "/" + name, origin + "/" + name + "s",
    }), None)
    if (
        not form or not form["visible"] or html_action not in labels or item["role"] != "button"
        or item["label"].strip().lower() not in labels[html_action] | {"confirm", "подтвердить"}
        or form["method"] != "post" or form["target"] not in {"", "_self"} or form["name"]
        or form["encoding"] != "application/x-www-form-urlencoded"
    ):
        raise BankUnavailable("Нет однозначного подтверждения платежа.")
    fields = {}
    for name, value, kind, visible, label in form["fields"]:
        if (
            not visible or not isinstance(value, str) or name in fields
            or kind not in {"text", "number", "tel", "select-one"}
            or value != label or not value or value != value.strip() or not value.isprintable()
        ):
            raise BankUnavailable("Неоднозначные реквизиты.")
        fields[name] = value
    if (
        not {"amount", "currency"} <= fields.keys()
        or len(fields.keys() & {"recipient", "destination"}) != 1
        or fields.keys() - {"fee", "amount", "currency", "recipient", "destination", "source", "source_account"}
        or {"source", "source_account"} <= fields.keys()
        or not re.fullmatch(r"[0-9]{1,18}(?:\.[0-9]{1,2})?", fields["amount"])
        or not fields["amount"].strip("0.") or not re.fullmatch("[A-Z]{3}", fields["currency"])
    ):
        raise BankUnavailable("Реквизиты платежа не совпадают.")
    terms = dict(fields)
    if form["fees"]:
        if "fee" in fields or len(form["fees"]) != 1:
            raise BankUnavailable("Неоднозначная комиссия.")
        fee, currency, visible = form["fees"][0]
        if not visible or currency and currency != fields["currency"]:
            raise BankUnavailable("Комиссия не подтверждена.")
        terms["fee"] = fee
    if not re.fullmatch(r"[0-9]{1,18}(?:\.[0-9]{1,2})?", terms.get("fee", "")):
        raise BankUnavailable("Нет явной комиссии.")
    target = terms.get("recipient") or terms.get("destination")
    if target == (terms.get("source") or terms.get("source_account")):
        raise BankUnavailable("Перевод себе не поддерживается.")
    action = "transfer_third_party" if html_action == "transfer" else "payment"
    return form["url"], fields, canonical_json({"action": action, "fields": terms}).decode()


async def prepare(lease: BrowserLease, arguments: dict) -> dict:
    """Связывает условия с видимым элементом без отправки формы и смены снимка."""
    from playwright.async_api import Error

    _ensure_active(lease)
    try:
        view, targets = await _snapshot(lease.page, lease.provider, lease.nonce)
        ref = arguments["ref"]
        if view["snapshot"] != arguments["snapshot"] or ref not in targets:
            raise BankUnavailable("Снимок устарел.")
        item = targets[ref]
        async with _bound_element(lease.page, item):
            _ensure_active(lease)
            _, _, preview = _payment(item, ORIGINS[lease.provider])
            digest = preview_digest(view["snapshot"], ref, preview)
            return dict(arguments, preview=preview, intent_digest_value=digest)
    except Error:
        raise BankUnavailable("Не удалось сверить условия.") from None


async def commit(
    lease: BrowserLease, arguments: dict, operation_id: str, authorize: Callable[[], Awaitable[None]],
) -> dict:
    """Разрешает одну отправку после сверки снимка, формы и фактического тела POST."""
    from playwright.async_api import Error

    ref, preview = arguments["ref"], arguments["preview"]
    snapshot = arguments["snapshot"]
    if preview_digest(snapshot, ref, preview) != arguments["intent_digest_value"]:
        raise BankUnavailable("Намерение изменилось.")
    _ensure_active(lease)
    page = lease.page
    try:
        view, targets = await _snapshot(page, lease.provider, lease.nonce)
        if view["snapshot"] != snapshot or ref not in targets:
            raise BankUnavailable("Подтверждение устарело.")
        item = targets[ref]
        url, fields, displayed = _payment(item, ORIGINS[lease.provider])
        if preview != displayed:
            raise BankUnavailable("Условия изменились.")
        record = {
            "reference": secrets.token_hex(32), "intent": arguments["intent_digest_value"],
            "fields": fields, "fee": json.loads(displayed)["fields"]["fee"],
        }
        marker = secrets.token_hex(32)

        async def submit(request: Any) -> str:
            """Не выпускает фоновый запрос, повторную отправку или изменённую форму."""
            if (
                request.url != url or not request.is_navigation_request() or request.frame != page.main_frame
                or request.headers.get("content-type") != "application/x-www-form-urlencoded"
                or not request.post_data_buffer or len(request.post_data_buffer) > 16384
            ):
                raise BankUnavailable("Неожиданный запрос.")
            pairs = parse_qsl(request.post_data_buffer.decode(), keep_blank_values=True, strict_parsing=True,
                              errors="strict")
            if len(pairs) != len(fields) + 1 or pairs[-1] != ("_guard", marker) or dict(pairs[:-1]) != fields:
                raise BankUnavailable("Изменилось тело платежа.")
            if lease.profile is None:
                raise BankUnavailable("Форма изменилась при отправке.")
            _ensure_active(lease)
            await authorize()
            _ensure_active(lease)
            lease.profile.reserve(operation_id, record)
            lease.dispatched = True
            return record["reference"]

        async with _bound_element(page, item) as element:
            _ensure_active(lease)
            # После начала навигации Chromium приостанавливает документ до ответа фильтра.
            # Метка связывает сетевое тело с проверенным событием отправки до этой паузы.
            await element.evaluate(
                """(e, [marker, challenge, expected]) => {
                    const describe = """ + _DESCRIBE + """;
                    if (JSON.stringify(describe([e])[0]) !== JSON.stringify(expected)) return;
                    const state = () => JSON.stringify([describe([e]), document.body.innerText]);
                    const before = state();
                    window.addEventListener('submit', event => {
                        if (!event.isTrusted || event.submitter !== e || event.target !== e.form) return;
                        window.addEventListener('formdata', data => {
                            if (data.target === e.form && e.isConnected && state() === before &&
                                !document.querySelector(challenge)) data.formData.append('_guard', marker);
                        }, {once:true});
                    }, {once:true});
                }""", [marker, _CHALLENGE, item | {"index": 0}],
            )
            lease.submission = submit
            try:
                await element.click(timeout=5000)
            finally:
                lease.submission = None
        _ensure_active(lease)
        if not lease.dispatched:
            raise BankUnavailable("Отправка не подтверждена.")
        await check_page(page, lease.provider)
        return await lease.context.storage_state(indexed_db=True)
    except Error:
        raise BankUnavailable("Не удалось подтвердить отправку.") from None


async def get_status(lease: BrowserLease, record: dict) -> tuple[str, dict]:
    """Сверяет уникальную запись в независимой истории по ключу отправки и всем реквизитам."""
    from playwright.async_api import Error

    try:
        _ensure_active(lease)
        await check_page(lease.page, lease.provider)
        rows = lease.page.locator('[data-reference="' + record["reference"] + '"]')
        if await rows.count() != 1 or not await rows.is_visible():
            return "uncertain", {}
        pairs = await rows.locator("[data-field]").filter(visible=True).evaluate_all(
            "nodes => nodes.map(e => [e.dataset.field, e.innerText])"
        )
        _ensure_active(lease)
        fields = dict(pairs)
        if len(fields) != len(pairs):
            return "uncertain", {}
        status = fields.pop("status", "")
        receipt = fields.pop("receipt", "")
        expected = record["fields"]
        if "fee" in fields and "fee" in record:
            expected = dict(expected, fee=record["fee"])
        if (
            len(pairs) != len(fields) + 2 or fields != expected
            or not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", receipt)
        ):
            return "uncertain", {}
        if status == "succeeded":
            return status, {"receipt": receipt, "summary": "Операция подтверждена в истории банка."}
        return ("rejected" if status == "failed" else "uncertain"), {}
    except Error:
        raise BankUnavailable("Не удалось сверить историю банка.") from None


@dataclass
class BrowserLease:
    """Удерживает один браузер и проверяет неизменность зашифрованного профиля."""

    owner: str
    provider: str
    connection: str
    created_at: float = field(default_factory=time.monotonic)
    touched_at: float = field(default_factory=time.monotonic)
    nonce: str = field(default_factory=lambda: secrets.token_hex(16))
    resources: AsyncExitStack = field(default_factory=AsyncExitStack)
    page: Any = None
    context: Any = None
    profile: Profile | None = None
    version: tuple[int, int] | None = None
    closed: bool = False
    refused: bool = False
    busy: bool = False
    submission: Callable[[Any], Awaitable[str]] | None = None
    dispatched: bool = False
    generation: int | None = None

    def bind(self, profile: Profile) -> None:
        """Запоминает версию файла после чтения или атомарной замены драйвером."""
        self.profile = profile
        self.version = profile.version()

    def remaining(self, now: float | None = None) -> float:
        """Возвращает время до ближайшего предела аренды в секундах."""
        current = time.monotonic() if now is None else now
        return min(self.touched_at + _IDLE_TTL, self.created_at + _ABSOLUTE_TTL) - current

    def expired(self, now: float | None = None) -> bool:
        """Проверяет оба срока аренды, отзыв и истечение срока профиля."""
        if self.closed or self.remaining(now) <= 0:
            return True
        try:
            return self.profile is not None and (
                self.profile.expires_at <= time.time() or self.profile.version() != self.version
            )
        except (OSError, ValueError):
            return True


class BrowserLeaseRegistry:
    """Разделяет контексты по владельцу, банку и подключению."""

    def __init__(self) -> None:
        """Создаёт реестр одного процесса драйвера."""
        self._leases: dict[tuple[str, str, str], BrowserLease] = {}

    async def withdraw(self, owner: str, provider: str, connection: str) -> None:
        """Завершает аренду перед заменой или удалением профиля."""
        lease = self._leases.get((owner, provider, connection))
        if lease is not None:
            if lease.busy:
                raise BlockingIOError
            await self.release(lease)

    def acquire(self, owner: str, provider: str, connection: str) -> BrowserLease:
        """Резервирует контекст без ожидания конкурирующего запроса."""
        key = (owner, provider, connection)
        lease = self._leases.get(key)
        if lease is None:
            active = sum(item.provider == provider for item in self._leases.values())
            if provider not in ORIGINS or active >= _MAX_CONTEXTS:
                raise BankUnavailable("Контекст банка недоступен.")
            lease = self._leases[key] = BrowserLease(*key)
        if lease.busy or lease.expired():
            raise BankUnavailable("Контекст занят или недоступен.")
        return lease

    async def release(self, lease: BrowserLease) -> None:
        """Закрывает браузер и освобождает место после завершения очистки."""
        if lease.closed:
            return
        lease.closed = True
        try:
            await lease.resources.aclose()
        finally:
            self._leases.pop((lease.owner, lease.provider, lease.connection), None)

    async def reap(self, now: float | None = None, *, shutdown: bool = False) -> None:
        """Закрывает отозванные и просроченные контексты, при остановке закрывает все."""
        for lease in list(self._leases.values()):
            if shutdown or (not lease.busy and (lease.expired(now) or lease.refused)):
                await self.release(lease)

    async def monitor(self) -> None:
        """Освобождает страницы даже при отсутствии запросов к драйверу."""
        while True:
            await asyncio.sleep(1)
            await self.reap()
