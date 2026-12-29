"""Эмулирует замкнутый язык депонирования без доступа программы к функциям хоста и внешним данным."""

import hashlib
import operator
import re
import time

from src.common.wire.connector import canonical_json, decode_json

_ARITHMETIC = {"+": operator.add, "-": operator.sub, "*": operator.mul, "//": operator.floordiv, "%": operator.mod}
_COMPARE = {
    "==": operator.eq,
    "!=": operator.ne,
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
}
_MAX_FIELD = 16_384
_MAX_WORK = 1 << 20


def _ensure(ok: bool) -> None:
    """Останавливает прогон без выдачи промежуточных проводок."""
    if not ok:
        raise ValueError("Недопустимая инструкция или входные данные эмулятора.")


def _number(value: object) -> int:
    """Исключает логические значения и переполнение знакового целого."""
    _ensure(type(value) is int and -(1 << 63) <= value < (1 << 63))
    return value


def _name(value: object) -> str:
    """Разрешает только короткие учебные псевдонимы."""
    _ensure(type(value) is str and re.fullmatch(r"[a-z][a-z0-9_]{0,31}", value) is not None)
    return value


def _field(raw: str) -> dict:
    """Проверяет байты вложенного сообщения независимо от проверки транспортного уровня."""
    _ensure(type(raw) is str and len(raw) <= _MAX_FIELD)
    encoded = raw.encode()
    _ensure(len(encoded) <= _MAX_FIELD)
    # Допустимые имена не содержат скобок. Проверка до разбора ограничивает число контейнеров
    # даже для некорректного JSON с тысячами пустых массивов или объектов.
    _ensure(raw.count("[") + raw.count("{") <= 256)
    data = decode_json(encoded)
    _ensure(canonical_json(data) == encoded)
    return data


def _events(context: dict) -> list[dict]:
    """Устраняет повторы по идентификатору и сохраняет порядок при совпадении секунд UTC."""
    _ensure(context.keys() == {"balance", "as_of", "events"})
    _ensure(_number(context["balance"]) >= 0 and _number(context["as_of"]) >= 0)
    events = context["events"]
    _ensure(type(events) is list and len(events) <= 64)
    unique = {}
    for event in events:
        _ensure(type(event) is dict and event.keys() == {"id", "name", "timestamp"})
        _name(event["name"])
        _ensure(0 <= _number(event["timestamp"]) <= context["as_of"])
        _ensure(unique.setdefault(_name(event["id"]), event) == event)
    return sorted(unique.values(), key=operator.itemgetter("timestamp"))


class _Machine:
    """Проверяет все ветви в первом проходе и исполняет выбранные во втором."""

    def __init__(self) -> None:
        """Создаёт отдельный бюджет и реестр для одного вызова."""
        self.wall = time.monotonic() + 2
        self.cpu = time.thread_time() + 1
        self.checking = True
        self.nodes = 0
        self.steps = 0
        self.work = 0
        self.trace = []
        self.paid = {}
        self.state = dict(balance=0, locked=0, released=0, refunded=0, timestamp=0, as_of=0)
        self.event = {}

    def check_time(self) -> None:
        """Ограничивает время текущего потока без глобального таймера."""
        if time.monotonic() >= self.wall or time.thread_time() >= self.cpu:
            raise ValueError("Превышено время эмуляции.")

    def charge(self, depth: int) -> None:
        """Учитывает посещённые узлы при проверке и шаги при исполнении."""
        self.check_time()
        if self.checking:
            self.nodes += 1
            if self.nodes > 256 or depth > 12:
                raise ValueError("Превышен размер дерева.")
        else:
            self.steps += 1
            if self.steps > 4096:
                raise ValueError("Превышено число шагов.")

    def allocate(self, size: int) -> None:
        """Ограничивает рабочие данные с запасом на контейнеры, индексы и сериализацию."""
        self.work += size
        if self.work > _MAX_WORK:
            raise ValueError("Превышен объём рабочих данных.")

    def expression(self, node: object, depth: int, expected: type = int) -> int | bool:
        """Вычисляет типизированное выражение без неявных преобразований."""
        self.charge(depth)
        if type(node) is int:
            _ensure(expected is int)
            return _number(node)
        _ensure(type(node) is list and node and type(node[0]) is str)
        op, *args = node
        if op in self.state:
            _ensure(not args and expected is int)
            return self.state[op]
        if op == "event":
            _ensure(len(args) == 1 and expected is bool)
            return _name(args[0]) == self.event.get("name")
        if op in ("not", "and", "or"):
            _ensure(expected is bool and len(args) == (1 if op == "not" else 2))
            left = self.expression(args[0], depth + 1, bool)
            if op == "not":
                return not left
            if not self.checking and left == (op == "or"):
                return left
            return self.expression(args[1], depth + 1, bool)
        _ensure(len(args) == 2 and (op in _ARITHMETIC if expected is int else op in _COMPARE))
        left = self.expression(args[0], depth + 1)
        right = self.expression(args[1], depth + 1)
        if expected is bool:
            return _COMPARE[op](left, right)
        if self.checking:
            return 0
        _ensure(op not in ("//", "%") or right != 0)
        return _number(_ARITHMETIC[op](left, right))

    def block(self, body: list, depth: int) -> None:
        """Исполняет последовательность инструкций в пределах одного события."""
        self.charge(depth)
        _ensure(type(body) is list)
        for stmt in body:
            self.charge(depth + 1)
            _ensure(type(stmt) is list and stmt and type(stmt[0]) is str)
            if stmt[0] == "if":
                self.branch(stmt[1:], depth + 2)
            else:
                self.transfer(stmt, depth + 2)

    def branch(self, args: list, depth: int) -> None:
        """Выбирает первую истинную ветвь, проверяя при типизации также остальные."""
        _ensure(len(args) >= 2)
        matched = self.expression(args[0], depth, bool)
        if matched or self.checking:
            self.block(args[1], depth)
        for index, item in enumerate(args[2:], 2):
            if matched and not self.checking:
                break
            self.charge(depth)
            _ensure(type(item) is list and len(item) >= 2)
            if item[0] == "else":
                _ensure(len(item) == 2 and index == len(args) - 1)
                matched = True
            else:
                _ensure(item[0] == "elif" and len(item) == 3)
                matched = self.expression(item[1], depth + 1, bool)
            if matched or self.checking:
                self.block(item[-1], depth + 1)

    def transfer(self, stmt: list, depth: int) -> None:
        """Проверяет обе доли до списания и сохраняет равенство суммы остатков начальному балансу."""
        op = stmt[0]
        _ensure(len(stmt) == {"reserve": 2, "refund": 2, "release": 3, "split": 5}.get(op))
        payouts = {}
        if op in ("reserve", "refund"):
            amount = self.expression(stmt[1], depth)
        else:
            for index in range(1, len(stmt), 2):
                name = _name(stmt[index])
                _ensure(name != "payer" and name not in payouts)
                payouts[name] = self.expression(stmt[index + 1], depth)
            amount = _number(sum(payouts.values())) if not self.checking else 0
        if self.checking:
            return
        _ensure(amount > 0 and all(value > 0 for value in payouts.values()))
        state = self.state
        debit = "balance" if op == "reserve" else "locked"
        _ensure(amount <= state[debit])
        state[debit] -= amount
        credit = {"reserve": "locked", "refund": "balance"}.get(op, "released")
        state[credit] = _number(state[credit] + amount)
        if op == "refund":
            state["refunded"] = _number(state["refunded"] + amount)
        for name, value in payouts.items():
            self.paid[name] = _number(self.paid.get(name, 0) + value)
        self.allocate(2048)
        self.trace.append({"op": op, "amount": amount, "paid": payouts, "event": self.event.get("id")})

    def run(self, program: dict, context: dict) -> tuple[dict, dict]:
        """Проводит резервирование, обработку событий и завершение на заданный момент UTC."""
        events = _events(context)
        self.charge(1)
        _ensure(program.keys() == {"version", "init", "each", "finish"} and _number(program["version"]) == 2)
        for phase in ("init", "each", "finish"):
            self.block(program[phase], 2)
        _ensure(self.nodes > 4)
        self.checking = False
        self.state.update(balance=context["balance"], as_of=context["as_of"])
        self.block(program["init"], 2)
        for event in events:
            self.event = event
            self.state["timestamp"] = event["timestamp"]
            self.block(program["each"], 2)
        self.event = {}
        self.state["timestamp"] = context["as_of"]
        self.block(program["finish"], 2)
        _ensure(self.state["balance"] + self.state["locked"] + sum(self.paid.values()) == context["balance"])
        return (
            {
                "emulated": True,
                "balance": self.state["balance"],
                "locked": self.state["locked"],
                "paid": self.paid,
                "refunded": self.state["refunded"],
            },
            {"entries": self.trace},
        )


def run_program(arguments: dict) -> dict[str, str]:
    """Сверяет исходник с SHA-256 и возвращает только полностью завершённую эмуляцию."""
    machine = _Machine()
    _ensure(type(arguments) is dict and arguments.keys() == {"program", "context", "artifact_hash"})
    source = arguments["program"]
    program = _field(source)
    digest = hashlib.sha256(source.encode()).hexdigest()
    _ensure(digest == arguments["artifact_hash"])
    context = _field(arguments["context"])
    # Ограничивает накладные расходы дерева из 256 узлов и таблицы из 64 событий.
    machine.allocate(256 * 1024 + 4 * (len(source) + len(arguments["context"])))
    outcome, trace = machine.run(program, context)
    result = {"artifact_hash": digest}
    for key, data in (("outcome", outcome), ("trace", trace)):
        raw = canonical_json(data)
        _ensure(len(raw) <= _MAX_FIELD)
        result[key] = raw.decode()
    machine.check_time()
    return result
