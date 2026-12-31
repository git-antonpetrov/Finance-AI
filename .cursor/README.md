# Cursor in this repository

Edit the [shared roles](../.agents/roles) and follow the [synchronization procedure](../.agents/README.md) to update the generated profiles.

The common instructions start in [AGENTS.md](../AGENTS.md). Cursor discovers the project skills in [`.agents/skills`](../.agents/skills) directly.

The [project rule](rules/project.mdc) connects the routing. For broad goals, `manager` asks `strategist` to obtain a file map from `architect` and sends the plan to an independent `plan-reviewer`. After approval within the authorized scope, the main agent calls `dev-lead` for implementation and `qa-lead` for verification. Each lead coordinates its team through Task.

The main agent routes design to `design-lead`, who coordinates `ui-designer` and `ux-designer` and obtains a separate `design-reviewer` verdict. Only authorized implementation goes through `dev-lead` to `desktop-developer` (Avalonia) or `mobile-developer` (.NET MAUI).

The profiles in [`agents`](agents) correspond to the [Codex profiles](../.codex/agents) and the [Antigravity profiles](../.gemini/agents). `readonly` is enabled for the design team, the four QA reviewers and all four planning roles. If Task is unavailable in read-only mode, relay assignments to the main session. Leads and implementers work within the authority of the task.

Nested calls require Cursor 2.5 or later and access to Task in the current mode. The scenarios and the planning, development and QA teams are described in [docs/development/agents.md](../docs/development/agents.md). [Cursor documentation](https://cursor.com/docs/subagents)
