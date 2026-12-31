# Shared agent settings

Project skills are stored in [`skills`](skills). Each skill contains `SKILL.md` and, if needed, related materials. [AGENTS.md](../AGENTS.md) sets the conditions of use and points to the exact files.

The [`agents.json`](agents.json) manifest connects the [`.gemini/agents`](../.gemini/agents) directory for automatic role discovery in Antigravity.

Scenarios for a specific environment are described in [docs/development/agents.md](../docs/development/agents.md). This directory holds permanent instructions that are suitable for different development environments.

## Maintaining roles

Edit one Markdown file per role in [roles](roles). The filename stem is the role name. The TOML header between `+++` lines contains a description and an access class (`developer`, `reviewer`, `dev-lead`, `qa-lead` or `coordinator`). The body supplies the identical instructions for all providers. Cursor and Antigravity restrict the reviewer class to read-only work. Cursor also sets `readonly: true` for coordinators. Antigravity allows delegation for manager, strategist, design-lead, dev-lead and qa-lead. The coordinator class has sandboxed commands and no file editing tools.

From the repository root, run the [generator](../scripts/agents/sync_agents.py) with Python 3.11 or newer.

```sh
python scripts/agents/sync_agents.py --write
python scripts/agents/sync_agents.py
```

The second command checks all outputs without writing. CI runs it on every pipeline run. Review unexpected files before removing an obsolete role. Include the source and generated profiles in the same change. When membership changes, follow the [Visual Studio instructions](skills/visual-studio/SKILL.md).
