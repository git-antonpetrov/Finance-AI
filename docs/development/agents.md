# Agentic development

[AGENTS.md](../../AGENTS.md) sets the common rules and readiness criteria. [.agents/skills](../../.agents/skills) holds the subject instructions. Permanent roles are stored in [.codex/agents](../../.codex/agents) for Codex, [.cursor/agents](../../.cursor/agents) for Cursor, and [.gemini/agents](../../.gemini/agents) for Antigravity. When changing a role, synchronize its description and instructions in all three formats. Personal settings, run drafts, and secrets stay outside the common instructions.

## Working in different environments

| Environment | How the project is connected |
| --- | --- |
| Antigravity | Reads `AGENTS.md` and discovers skills in `.agents/skills`. The [`.agents/agents.json`](../../.agents/agents.json) manifest connects the roles from [`.gemini/agents`](../../.gemini/agents). Entry points, permissions, and verification are described in [`.gemini/README.md`](../../.gemini/README.md). |
| Codex | Reads `AGENTS.md` and discovers skills in `.agents/skills`. In a trusted project, applies [`.codex/config.toml`](../../.codex/config.toml) and loads roles from [`.codex/agents`](../../.codex/agents). Details are in [`.codex/README.md`](../../.codex/README.md). |
| Cursor | Reads `AGENTS.md` and discovers skills in `.agents/skills`. The [project rule](../../.cursor/rules/project.mdc) connects the teams from [`.cursor/agents`](../../.cursor/agents). Nested calls require Cursor 2.5 or later and access to Task in the current mode. Details are in [`.cursor/README.md`](../../.cursor/README.md). |
| Any other environment | Use `AGENTS.md` as the project instruction. If skills are not discovered automatically, open them at the paths it lists. |

The project style skill is called `finance-ai-code-style`. A personal `code-style` may be installed on the same machine and used in other projects.

## Development team

The main agent passes the task criteria to [`dev-lead`](../../.codex/agents/dev-lead.toml). For a task in one area, the lead assigns one implementer. For a cross-area task, it agrees on the contract and the owners of shared files, runs independent parts in parallel, and checks the integration points. Implementers return their changes and the results of targeted checks to the lead.

| Developer | Responsibility | Relevant skills |
| --- | --- | --- |
| [`backend-developer`](../../.codex/agents/backend-developer.toml) | Python agent runtime and its tools, `src/admin/servers`, `src/admin/document_processing`, and `src/connectors`. Server API, RAG, data, banking, investments, digital ruble, and workers. | `ledger` for monetary operations, `service-boundaries` for contracts, `security-baseline` and `pki-and-tls` for trust and TLS. |
| [`desktop-developer`](../../.codex/agents/desktop-developer.toml) | `src/admin/client`. Avalonia on .NET 10, IPC, and the local Python sidecar. | `desktop-client` for the desktop, `service-boundaries` for integration with the server, `security-baseline`, `pki-and-tls`, and `secrets` according to the area of change. |
| [`platform-developer`](../../.codex/agents/platform-developer.toml) | Compose, Caddy, PKI, gateways, CI, and operations and release scripts. | `security-baseline`, `pki-and-tls`, and `secrets` for trust boundaries, `deploy` and `local-run` for the different environments, `dependencies` for images and packages. |
| [`enclave-developer`](../../.codex/agents/enclave-developer.toml) | Gramine manifest and templates, building and launching the enclave, its file and network permissions, future attestation. `gramine-direct` on Linux with training data is currently used. | `local-run` for launch, `service-boundaries` for integration points, `security-baseline`, `pki-and-tls`, and `secrets` for the trust boundary. |

When the runtime and the enclave are developed together, the lead agrees on the launch contract between `backend-developer` and `enclave-developer`. Manifest and access settings belong to `enclave-developer`. Changes to the common perimeter and platform infrastructure go through `platform-developer`, with a single owner assigned to each shared file.

The common development skills are `finance-ai-code-style` for code and `testing` for applicable checks. `docs-sync` is used when a contract or operations change. Shared files, tests, and dependency lists are edited by the owner the lead assigns.

After writing is finished, the lead gives the main agent the outcome, the changed files, a way to obtain the exact diff, and the actual check results. The main agent calls `qa-lead`. If QA finds an implementation defect, the main agent returns it to `dev-lead` and submits the corrected result for re-verification.

## QA team

The main agent calls `qa-lead`. The lead determines the applicable checks, runs commands, and distributes independent work.

| QA member | Responsibility |
| --- | --- |
| `code-reviewer` | Checks contracts and regressions. In regular work, receives the diff and requirements. In a full audit, checks the current snapshot without the implementation history. |
| `bank-auditor` | Checks banking, investments, and the digital ruble, including confirmations, resubmission, status reconciliation, and contracts. |
| `security-auditor` | Checks the perimeter and request trust, PKI/TLS and cryptography, and secret handling. |
| `deploy-auditor` | Cross-checks documentation, VPS scripts, the release workflow, and readiness criteria. |
| `test-author` | Adds a targeted regression test for a confirmed gap, if the task permits writing. |

The lead assigns auditors by risk. In a full audit it covers all areas and, if necessary, runs members one after another. The test author is brought in for a specific finding. Within one working tree, the lead separates write permissions by file and runs the final check after writing has finished.

The [Codex configuration](../../.codex/config.toml) allows two levels of nesting on the V1 mechanism. The V2 mechanism ignores the depth parameter. Actual parallelism depends on the environment. If nested calls are unavailable, the lead performs the feasible part and reports which work it did not delegate.

In Cursor, `readonly` is enabled for the reviewer and the three auditors. In Codex, not editing is part of these roles' instructions, while technical permissions are inherited from the main session. To block writing technically, choose read-only mode in the parent Codex session. In Antigravity, `code-reviewer`, `bank-auditor`, `security-auditor`, and `deploy-auditor` have write and command line tools disabled (`read_file`, `manage_task`, `search_web`, `send_message`), `qa-lead` has `edit_file` and `write_file` disabled, and restrictions on paths and `run_command` are set by the role instructions; if `invoke_subagent` is unavailable, the main agent calls the roles according to the lead's plan and returns their results to it for the summary. Run checks that create caches or artifacts in a permitted isolated environment if the source tree must stay read-only. [Codex subagent permissions](https://learn.chatgpt.com/docs/agent-configuration/subagents#approvals-and-sandbox-controls) · [Cursor role fields](https://cursor.com/docs/subagents#configuration-fields) · [Antigravity subagents](https://antigravity.google/docs/subagents)

## Example requests

- Implementation across a boundary. "Give `dev-lead` a task that changes an API response and a screen. Have the lead agree on the response format and divide the work between the server and client developers. After integration, pass the result to `qa-lead`."
- Routine change. "Check the change using the routine scenario. Give QA the task criteria and the exact diff."
- Critical change. "Check the risk of the change to repeated execution of a transfer. Have QA bring in `bank-auditor` and run the checks of the monetary area."
- Full audit. "Call `qa-lead` for a full audit of the current tree. Check without the implementation history. Run commands that create caches and artifacts in an isolated environment to keep the source working tree read-only."

To verify the configuration, open a new Antigravity, Codex, or Cursor chat in the repository root (hand over between Antigravity and Codex through the shared working tree). For a trial development call, ask `dev-lead` to use the relevant implementer to find, in read-only mode, where the test for a given contract is located. For a trial QA call, ask `qa-lead` to check the project instructions through a nested `code-reviewer`.
