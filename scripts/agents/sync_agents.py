"""Сверяет и обновляет профили агентов по общим определениям ролей."""

import argparse
import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORMATS = {".codex": ".toml", ".cursor": ".md", ".gemini": ".md"}


def gemini_permissions(access: str) -> str:
    """Формирует список инструментов и политику запуска команд для Antigravity."""
    tools = ["read_file"]
    if access in {"developer", "dev-lead"}:
        tools.extend(["edit_file", "write_file"])
    policy = ""
    if access != "reviewer":
        tools.append("run_command")
        policy = "commandExecutionPolicy: sandbox\n"
    tools.extend(["manage_task", "search_web"])
    lead = access in {"dev-lead", "qa-lead", "coordinator"}
    if lead:
        tools.append("invoke_subagent")
    tools.append("send_message")
    if lead:
        tools.append("manage_subagents")
    return policy + "tools:\n" + "".join(f"  - {tool}\n" for tool in tools)


def render(source: Path) -> dict[str, str]:
    """Проверяет имя и заголовок роли и возвращает три представления инструкции."""
    name = source.stem
    text = source.read_text(encoding="utf-8")
    header, _, body = text.removeprefix("+++\n").partition("\n+++\n")
    if not text.startswith("+++\n") or not re.fullmatch(r"[a-z][a-z0-9-]*", name) or not body.strip():
        raise ValueError(f"{source}: invalid role name, header or instructions")
    meta = tomllib.loads(header)
    description = meta.get("description")
    access = meta.get("access")
    if set(meta) != {"description", "access"} or not isinstance(description, str) or not description.strip():
        raise ValueError(f"{source}: expected a description and access")
    if access not in ("developer", "reviewer", "dev-lead", "qa-lead", "coordinator"):
        raise ValueError(f"{source}: invalid access")
    body = body.strip() + "\n"
    description = json.dumps(description, ensure_ascii=False)
    codex = f'name = "{name}"\ndescription = {description}\ndeveloper_instructions = '
    escaped = "\n".join(json.dumps(line, ensure_ascii=False)[1:-1] for line in body.split("\n"))
    codex += f'"""\n{escaped}"""\n'
    common = f"---\nname: {name}\ndescription: {description}\nmodel: inherit\n"
    cursor = "readonly: true\n" if access in {"reviewer", "coordinator"} else ""
    gemini = "mainAgent: false\nsubagent: true\n" + gemini_permissions(access)
    return {
        ".codex": codex,
        ".cursor": common + cursor + "---\n\n" + body,
        ".gemini": common + gemini + "---\n\n" + body,
    }


def sync(root: Path, *, write: bool = False) -> int:
    """Проверяет все исходники до записи и сообщает о лишних профилях без удаления."""
    root = root.resolve()
    sources = sorted((root / ".agents/roles").glob("*.md"))
    if not sources:
        raise ValueError("No role sources in .agents/roles")
    expected = {
        root / provider / "agents" / (source.stem + FORMATS[provider]): content
        for source in sources
        for provider, content in render(source).items()
    }
    for path in expected:
        if path.resolve() != path or path.is_symlink():
            raise ValueError(f"Unexpected profile link: {path}")
    failed = False
    for provider, suffix in FORMATS.items():
        folder = root / provider / "agents"
        for extra in sorted(set(folder.glob(f"*{suffix}")) - expected.keys()):
            print(f"Unexpected profile: {extra.relative_to(root)}")
            failed = True
    for path, content in expected.items():
        if path.exists() and path.read_text(encoding="utf-8") == content:
            continue
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="\n")
            print(f"Updated: {path.relative_to(root)}")
        else:
            print(f"Missing or outdated: {path.relative_to(root)}")
            failed = True
    return int(failed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Update missing or outdated profiles")
    try:
        raise SystemExit(sync(ROOT, write=parser.parse_args().write))
    except (OSError, ValueError) as error:
        parser.error(str(error))
