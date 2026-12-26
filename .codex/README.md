# Codex in this repository

The common instructions start in [AGENTS.md](../AGENTS.md). Codex discovers the project skills in [`.agents/skills`](../.agents/skills) directly.

The [project configuration](config.toml) sets the depth of nested calls (`max_depth = 2`). The main agent hands development to `dev-lead` and verification to `qa-lead`, and the leads coordinate the specialized roles.

The profiles in [`agents`](agents) correspond to the [Cursor profiles](../.cursor/agents) and the [Antigravity profiles](../.gemini/agents). For the reviewer and the auditors, not editing is set by the role instructions; to block writing technically, choose read-only mode in the parent Codex session. When changing a role, synchronize the instructions in all three directories.

The scenarios and the composition of the teams are described in [docs/development/agents.md](../docs/development/agents.md).
