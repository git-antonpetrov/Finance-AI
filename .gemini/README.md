# Antigravity in Finance AI

Edit the [shared roles](../.agents/roles) and follow the [synchronization procedure](../.agents/README.md) to update the generated profiles.

The configuration is designed for Antigravity App (`hub-2.36.0` / v2.36.0) and is compatible with the common Antigravity discovery structure (`.agents/` + `~/.gemini/config/`). The Codex ([`.codex/`](../.codex/config.toml)) and Cursor ([`.cursor/`](../.cursor/README.md)) settings are kept unchanged.

## Entry points in the project

| Component | Path | How it is loaded in Antigravity |
| --- | --- | --- |
| Project rules | [`AGENTS.md`](../AGENTS.md) | Automatically as a permanent workspace rule (`always_on`). |
| Project skills | [`.agents/skills/*/SKILL.md`](../.agents/skills) | Automatically (31 skills in one source without duplication). |
| Subagent manifest | [`.agents/agents.json`](../.agents/agents.json) | Adds the `.gemini/agents` directory to standard discovery. |
| Subagent profiles | [`.gemini/agents/*.md`](agents) | 20 roles in Markdown with YAML frontmatter, aligned with `.codex/agents` and `.cursor/agents`. |

## Global machine settings (outside the repository)

The repository holds only the common project rules and roles. Personal global settings are located in `~/.gemini/config/`:

- `~/.gemini/config/AGENTS.md` — permanent rules for communication (Russian language, addressing the user as «ты»), fact checking, and architecture (source: `AI-Workspace/instructions/codex-instructions.md`). The project `AGENTS.md` and project skills take precedence in this repository.
- `~/.gemini/config/skills/{code-style,tech-stack,test-writer}/SKILL.md` — personal development skills from `AI-Workspace/skills/code-skills`.
- `~/.gemini/config/plugins/github-mcp/` — a local plugin for the remote GitHub MCP (`https://api.githubcopilot.com/mcp/`, `X-MCP-Toolsets: repos,issues,pull_requests`) with the token entered through the standard `variables`, without storing the secret in an open config. For the `gh` CLI and `git`, the built-in `permissioned-github` skill is also available.
- The Cloudflare plugin (`antigravity-plugins-partners/plugin/cloudflare`) is installed from the Antigravity Marketplace with standard OAuth authorization in the browser (tokens in `~/.gemini/antigravity/mcp_oauth_tokens.json`).

## Teams and routing

The hierarchy from [AGENTS.md](../AGENTS.md) and [docs/development/agents.md](../docs/development/agents.md) is preserved:

- **Planning:** `manager → strategist → architect`, then `manager → plan-reviewer` in an independent session.
- **Design:** `main agent → design-lead → {ui-designer, ux-designer}`, then `design-lead → design-reviewer`.
- **Development:** `main agent → dev-lead → {backend-developer, desktop-developer, mobile-developer, platform-developer, enclave-developer}`.
- **QA:** `main agent → qa-lead → {code-reviewer, bank-auditor, security-auditor, deploy-auditor, test-author}`.

### Nested delegation and the fallback route

Antigravity App v2.36.0 supports nested delegation through `invoke_subagent` (nesting depth of up to 10 levels according to the documentation). The `invoke_subagent` tool is explicitly enabled in the `manager`, `strategist`, `design-lead`, `dev-lead` and `qa-lead` profiles and excluded for `architect`, `plan-reviewer`, designers, design-reviewer, implementers, `code-reviewer`, the auditors and `test-author`.

If a nested `invoke_subagent` call is unavailable in a particular session or mode, the lead returns a delegation plan to the main agent (roles, write boundaries or review scope, criteria, diff/paths), and the main agent calls the needed roles and returns the results to the lead for the summary.

## Permission boundaries and instruction-only restrictions

| Roles | Technical restrictions (`tools` / `commandExecutionPolicy`) | Restrictions set only by the role instructions |
| --- | --- | --- |
| `architect`, `plan-reviewer`, `ui-designer`, `ux-designer`, `design-reviewer` | Same read-only tools as the QA reviewers below. | Ask the calling coordinator for missing paths and evidence. |
| `manager`, `strategist`, `design-lead` | Same sandboxed command and delegation tools as `qa-lead`. | Keep product files unchanged. The strategist only plans. |
| `code-reviewer`, `bank-auditor`, `security-auditor`, `deploy-auditor` | `tools: [read_file, manage_task, search_web, send_message]`. `edit_file`, `write_file`, `run_command`, and `invoke_subagent` are absent (read-only mode is enforced technically; `manage_task` is added automatically by the platform). | They have no tool for searching or listing files, so for full coverage they request the exact list of paths, the `diff`, and check output from `qa-lead` or the main agent. |
| `qa-lead` | `tools: [read_file, run_command, manage_task, search_web, invoke_subagent, send_message, manage_subagents]`, `commandExecutionPolicy: sandbox`. `edit_file` and `write_file` are disabled. | The prohibition on changing the working tree through `run_command` and the requirement to run caching commands in an isolated environment during an audit without writes are set only by the role instructions. |
| `backend-developer`, `desktop-developer`, `mobile-developer`, `platform-developer`, `enclave-developer` | The full set of development tools (`read_file`, `edit_file`, `write_file`, `run_command`, `manage_task`, `search_web`, `send_message`), `commandExecutionPolicy: sandbox`, without `invoke_subagent`. | Directory boundaries and the ban on touching other people's or adjacent files are set by the role instructions and by `dev-lead`'s assignment of owners. |
| `test-author` | The same development tools and `commandExecutionPolicy: sandbox`, without `invoke_subagent`. | Limiting writes to the assigned files in `tests/` is set only by the role instructions and the `qa-lead` assignment. |
| `dev-lead` | Development tools + `invoke_subagent`, `manage_subagents`; `commandExecutionPolicy: sandbox`. | Do not substitute for independent QA; record integration edits as your own without overlapping with implementers. |

## How to verify the setup

1. Open the `Finance-AI` root as the active project in Antigravity App (**Settings > Projects > Finance AI > Customizations**).
2. Make sure the following are displayed:
   - **Rules:** `user_global` and the project `AGENTS.md`.
   - **Skills:** 31 project skills from `.agents/skills` and the global `code-style`, `tech-stack`, `test-writer`.
   - **Custom Agents:** all 20 roles (`manager`, `strategist`, `architect`, `plan-reviewer`, `design-lead`, `ui-designer`, `ux-designer`, `design-reviewer`, `dev-lead`, `backend-developer`, `desktop-developer`, `mobile-developer`, `platform-developer`, `enclave-developer`, `qa-lead`, `code-reviewer`, `bank-auditor`, `security-auditor`, `deploy-auditor`, `test-author`).
   - **Plugins / MCP:** `GitHub MCP` (and `Cloudflare` after installation from the Marketplace) in **Customizations > Installed**.
3. Make two trial calls without writing to code:
   - "Ask `dev-lead` to have `backend-developer` check, in read-only mode, the contract in `tests/infra/test_requirements_alignment.py` and `docs/architecture/src.md`."
   - "Ask `qa-lead` to have `code-reviewer` check, in read-only mode, `.agents/agents.json` and `.gemini/agents/code-reviewer.md`."
