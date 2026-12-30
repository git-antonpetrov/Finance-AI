# Codex in this repository

Edit the [shared roles](../.agents/roles) and follow the [synchronization procedure](../.agents/README.md) to update the generated profiles.

The common instructions start in [AGENTS.md](../AGENTS.md). Codex discovers the project skills in [`.agents/skills`](../.agents/skills) directly.

The [project configuration](config.toml) sets the depth of nested calls (`max_depth = 2`). For broad goals, the root manager calls strategist, who calls architect. The manager routes plan-reviewer to a separate model family. After approval within the authorized scope, the main agent hands development to `dev-lead` and verification to `qa-lead`, and the leads coordinate the specialized roles.

The main agent routes design to `design-lead`, who coordinates `ui-designer` and `ux-designer` and obtains a separate `design-reviewer` verdict. Only authorized implementation goes through `dev-lead` to `desktop-developer` (Avalonia) or `mobile-developer` (.NET MAUI).

The profiles in [`agents`](agents) correspond to the [Cursor profiles](../.cursor/agents) and the [Antigravity profiles](../.gemini/agents). The design team, all four planning roles and the QA reviewers follow no-edit instructions. Their technical permissions depend on the parent session. Choose a read-only parent session when technical enforcement is needed.

The scenarios and the composition of the teams are described in [docs/development/agents.md](../docs/development/agents.md).
