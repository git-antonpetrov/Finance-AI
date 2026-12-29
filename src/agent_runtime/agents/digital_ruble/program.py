"""Проверяет исходный текст учебного контракта без исполнения его инструкций."""

import hashlib
import re

from src.common.wire.connector import canonical_json, decode_json

MAX_BYTES = 16_384
STATES = {"balance", "locked", "released", "refunded", "timestamp", "as_of"}
ARITHMETIC = {"+", "-", "*", "//", "%"}
COMPARISONS = {"==", "!=", "<", "<=", ">", ">="}


def require(condition: bool) -> None:
    """Отклоняет некорректный артефакт без раскрытия содержимого."""
    if not condition:
        raise ValueError("Неверная программа или данные эмуляции.")


def identifier(value: object) -> None:
    """Проверяет учебное имя события или получателя."""
    require(isinstance(value, str) and re.fullmatch("[a-z][a-z0-9_]{0,31}", value) is not None)


def integer(value: object) -> None:
    """Проверяет целое число со знаком, исключая логический тип."""
    require(type(value) is int and -(2**63) <= value < 2**63)


def parse(raw: str) -> dict:
    """Проверяет каноническое представление вложенного объекта."""
    require(isinstance(raw, str) and len(raw.encode()) <= MAX_BYTES)
    data = decode_json(raw.encode())
    require(canonical_json(data).decode() == raw)
    return data


def validate_source(program: dict, context: dict) -> None:
    """Типизирует каждую ветвь, включая недостижимые инструкции, и проверяет входные события."""
    require(type(program) is dict and program.keys() == {"version", "init", "each", "finish"})
    require(type(program["version"]) is int and program["version"] == 2)
    require(type(context) is dict and context.keys() == {"balance", "as_of", "events"})
    for key in ("balance", "as_of"):
        integer(context[key])
        require(context[key] >= 0)
    events = context["events"]
    require(type(events) is list and len(events) <= 64)
    known = {}
    for event in events:
        require(type(event) is dict and event.keys() == {"id", "name", "timestamp"})
        identifier(event["id"])
        identifier(event["name"])
        integer(event["timestamp"])
        require(0 <= event["timestamp"] <= context["as_of"] and known.setdefault(event["id"], event) == event)

    nodes = 1

    def check(node: object, expected: str, depth: int) -> None:
        """Сверяет тип результата узла с позицией в дереве."""
        nonlocal nodes
        nodes += 1
        require(nodes <= 256 and depth <= 12)
        if expected == "block":
            require(type(node) is list)
            for statement in node:
                check(statement, "statement", depth + 1)
            return
        if type(node) is int:
            integer(node)
            require(expected == "int")
            return
        require(type(node) is list and len(node) > 0 and type(node[0]) is str)
        op, *args = node
        if op == "event":
            require(expected == "bool" and len(args) == 1)
            identifier(args[0])
        elif op in STATES:
            require(expected == "int" and not args)
        elif op in ARITHMETIC | COMPARISONS | {"and", "or", "not"}:
            require(expected == ("int" if op in ARITHMETIC else "bool"))
            require(len(args) == (1 if op == "not" else 2))
            for arg in args:
                check(arg, "int" if op in ARITHMETIC | COMPARISONS else "bool", depth + 1)
        elif op == "if":
            require(expected == "statement" and len(args) >= 2)
            check(args[0], "bool", depth + 1)
            check(args[1], "block", depth + 1)
            for index, branch in enumerate(args[2:], 2):
                require(type(branch) is list and len(branch) >= 2)
                nodes += 1
                if branch[0] == "else":
                    require(index == len(args) - 1 and len(branch) == 2)
                else:
                    require(branch[0] == "elif" and len(branch) == 3)
                    check(branch[1], "bool", depth + 2)
                check(branch[-1], "block", depth + 2)
        else:
            require(expected == "statement" and op in {"reserve", "refund", "release", "split"})
            count = {"release": 2, "split": 4}.get(op, 1)
            require(len(args) == count)
            for index, arg in enumerate(args):
                if count > 1 and index % 2 == 0:
                    identifier(arg)
                    require(arg != "payer")
                else:
                    check(arg, "int", depth + 1)
            require(op != "split" or args[0] != args[2])

    for phase in ("init", "each", "finish"):
        check(program[phase], "block", 2)
    require(nodes <= 256 and any(program[phase] for phase in ("init", "each", "finish")))


def compile_artifact(message: str, arguments: dict) -> dict[str, str]:
    """Канонизирует выбранный моделью исходник отдельно от данных конкретного прогона."""
    require(isinstance(message, str) and bool(message.strip()))
    require(type(arguments) is dict and arguments.keys() == {"program", "context"})
    program, context = arguments["program"], arguments["context"]
    validate_source(program, context)
    source, inputs = canonical_json(program), canonical_json(context)
    require(max(len(source), len(inputs)) <= MAX_BYTES)
    return {"program": source.decode(), "context": inputs.decode(), "artifact_hash": hashlib.sha256(source).hexdigest()}


def verify_artifact(inputs: dict) -> dict:
    """Сверяет сохранённый артефакт с отпечатком и текущей грамматикой."""
    require(type(inputs) is dict and inputs.keys() == {"program", "context", "artifact_hash"})
    program = parse(inputs["program"])
    validate_source(program, parse(inputs["context"]))
    require(hashlib.sha256(inputs["program"].encode()).hexdigest() == inputs["artifact_hash"])
    return program


def verified_result(inputs: dict, result: dict) -> dict:
    """Сверяет структуру отчёта и итоги проводок без повторного исполнения исходника."""
    program = verify_artifact(inputs)
    require(type(result) is dict and result.keys() == {"artifact_hash", "outcome", "trace"})
    require(result["artifact_hash"] == inputs["artifact_hash"])
    context = parse(inputs["context"])
    outcome, trace = parse(result["outcome"]), parse(result["trace"])
    require(outcome.keys() == {"emulated", "balance", "locked", "paid", "refunded"} and outcome["emulated"] is True)
    require(trace.keys() == {"entries"} and type(trace["entries"]) is list)
    for key in ("balance", "locked", "refunded"):
        integer(outcome[key])
        require(outcome[key] >= 0)
    require(type(outcome["paid"]) is dict)
    for amount in outcome["paid"].values():
        integer(amount)
    ids = [None, *(event["id"] for event in context["events"])]
    paid = {}
    locked = refunded = 0
    for entry in trace["entries"]:
        require(type(entry) is dict and entry.keys() == {"op", "amount", "paid", "event"})
        op, amount, payments = entry["op"], entry["amount"], entry["paid"]
        integer(amount)
        require(amount > 0 and entry["event"] in ids and type(payments) is dict)
        require(type(op) is str and len(payments) == {"reserve": 0, "release": 1, "refund": 0, "split": 2}.get(op))
        for name, value in payments.items():
            identifier(name)
            integer(value)
            require(name != "payer" and value > 0)
            paid[name] = paid.get(name, 0) + value
        require(not payments or sum(payments.values()) == amount)
        locked += amount if op == "reserve" else -amount
        refunded += amount if op == "refund" else 0
        require(0 <= locked <= context["balance"] - sum(paid.values()))
    require(outcome["paid"] == paid and outcome["locked"] == locked and outcome["refunded"] == refunded)
    require(outcome["balance"] + locked + sum(paid.values()) == context["balance"])
    return {"program": program, "artifact_hash": result["artifact_hash"], "outcome": outcome, "trace": trace}
