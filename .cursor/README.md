# Cursor in this repository

The common instructions start in [AGENTS.md](../AGENTS.md). Cursor discovers the project skills in [`.agents/skills`](../.agents/skills) directly.

The [project rule](rules/project.mdc) connects the routing. The main agent calls `dev-lead` for implementation and `qa-lead` for verification. Each lead coordinates its team through Task.

The profiles in [`agents`](agents) correspond to the [Codex profiles](../.codex/agents) and the [Antigravity profiles](../.gemini/agents). `readonly` is enabled for the four reviewers. Leads and implementers work within the authority of the task. When changing a role, synchronize the instructions in all three directories.

Nested calls require Cursor 2.5 or later and access to Task in the current mode. The scenarios and the composition of both teams are described in [docs/development/agents.md](../docs/development/agents.md). [Cursor documentation](https://cursor.com/docs/subagents)
