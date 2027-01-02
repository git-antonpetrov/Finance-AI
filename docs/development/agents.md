# Agentic development

[AGENTS.md](../../AGENTS.md) sets the common rules and readiness criteria. [.agents/skills](../../.agents/skills) holds the subject instructions. Permanent roles are stored in [.codex/agents](../../.codex/agents) for Codex, [.cursor/agents](../../.cursor/agents) for Cursor, and [.gemini/agents](../../.gemini/agents) for Antigravity. Edit the [shared definitions](../../.agents/roles) and follow the [synchronization procedure](../../.agents/README.md). Personal settings, run drafts, and secrets stay outside the common instructions.

## Working in different environments

| Environment | How the project is connected |
| --- | --- |
| Antigravity | Reads `AGENTS.md` and discovers skills in `.agents/skills`. The [`.agents/agents.json`](../../.agents/agents.json) manifest connects the roles from [`.gemini/agents`](../../.gemini/agents). Entry points, permissions, and verification are described in [`.gemini/README.md`](../../.gemini/README.md). |
| Codex | Reads `AGENTS.md` and discovers skills in `.agents/skills`. In a trusted project, applies [`.codex/config.toml`](../../.codex/config.toml) and loads roles from [`.codex/agents`](../../.codex/agents). Details are in [`.codex/README.md`](../../.codex/README.md). |
| Cursor | Reads `AGENTS.md` and discovers skills in `.agents/skills`. The [project rule](../../.cursor/rules/project.mdc) connects the teams from [`.cursor/agents`](../../.cursor/agents). Nested calls require Cursor 2.5 or later and access to Task in the current mode. Details are in [`.cursor/README.md`](../../.cursor/README.md). |
| Any other environment | Use `AGENTS.md` as the project instruction. If skills are not discovered automatically, open them at the paths it lists. |

The project style skill is called `finance-ai-code-style`. A personal `code-style` may be installed on the same machine and used in other projects.

## Coordination skills

All providers use the same [project skills](../../.agents/skills). Open the linked file directly when automatic discovery is unavailable.

| Owner | Skill | Required result |
| --- | --- | --- |
| Manager | [project-management](../../.agents/skills/project-management/SKILL.md) | Task register, decisions, acceptance evidence and remaining work |
| Manager | [resource-management](../../.agents/skills/resource-management/SKILL.md) | Feasible assignment per quota window, reserves and attributable usage |
| Strategist | [strategic-planning](../../.agents/skills/strategic-planning/SKILL.md) | Versioned dependency graph, critical path and acceptance criteria |
| Architect | [software-architect](../../.agents/skills/software-architect/SKILL.md) | File map with service boundaries, owners and tests |
| Plan reviewer | [plan-review](../../.agents/skills/plan-review/SKILL.md) | Independent verdict for the submitted revision |
| All roles | [task-handoff](../../.agents/skills/task-handoff/SKILL.md) | Verified checkpoint and single-owner transfer |
| All roles | [docker-hygiene](../../.agents/skills/docker-hygiene/SKILL.md) | Workers remove disposable test resources. The manager or dev-lead checks disk space and coordinates cleanup. |

Use the [project register](../../.agents/skills/project-management/SKILL.md) for task state. A handoff can carry pending updates between sessions. Scheduled resumes require a running scheduler.

## Local resource history

The [history utility](../../scripts/agents/resource_history.py) shares observations across worktrees for one Windows user. It runs on demand. The manager collects the readings and applies the local allocation policy. The utility neither polls T3 nor dispatches workers.

From the repository root, run `python scripts/agents/resource_history.py init --policy PATH` with an approved local JSON object on first use. The default directory is `%LOCALAPPDATA%\AgentManagement\Finance-AI`. Keep it outside Git. Use `--root DIR` before the subcommand for isolated checks. Initialization preserves existing files.

- `resource-policy.json` maps anonymous profiles to providers, allowed models and effort. Record grant conditions, reserve rules, review independence and overage restrictions here. The manager must verify the live catalog and funding route before dispatch.
- `performance-history.jsonl` records outcomes by attempt, including elapsed time, QA, retries, rework and defects.
- `usage-history.jsonl` records observations for individual quota windows. Never store raw provider responses, prompts, account identifiers or credentials.

The utility coordinates access through `.history.lock`. Windows serializes reports and writes. If contention causes a timeout, wait for the active operation to finish and retry with the same payload and attempt ID. Never remove the lock file to force access. A read-only session can run `report` after initialization.

Pipe one JSON object to `python scripts/agents/resource_history.py record`. This example uses fictitious data for an isolated directory.

```json
{
  "attempt_id": "example-a1", "task_type": "review", "scope": "infra",
  "profile": "worker1", "model": "example-model", "effort": "medium",
  "started_at": "2026-01-01T10:00:00Z", "ended_at": "2026-01-01T10:12:00Z",
  "qa": "PASS", "defects": 0, "retries": 0, "rework": false, "interrupted": false,
  "windows": [
    {
      "window": "5h", "unit": "pp", "estimate": 3, "before": 70, "after": 68,
      "reset_before": "2026-01-01T14:00:00Z", "reset_after": "2026-01-01T14:00:00Z",
      "fresh": true, "shared": false
    }
  ]
}
```

Use UTC timestamps and a stable ID for the same attempt across retries. Supply one window per binding pool and period. For percentage points (`pp`), use remaining percentages. Set `fresh` only when the readings bracket the work and the provider timestamps confirm a refresh. Set `shared` when concurrent consumption cannot be separated. Use null for missing readings and reset times. Use an empty array when no windows are available. QA values are `PASS`, `FAIL`, `BLOCKED` and `UNKNOWN`.

Run `python scripts/agents/resource_history.py report` before planning. Compare like tasks and scopes on the same profile, model and effort. Check sample counts, median, maximum and mean absolute forecast error separately per window and unit. Review duration, rework and QA alongside cost. Missing observations do not establish zero usage. Follow [resource-management](../../.agents/skills/resource-management/SKILL.md) for reservations and admission.

## Local coordination

Use a dedicated checkout of the local `agents` branch. Keep the user's `main` checkout untouched. The [coordination utility](../../scripts/agents/coordination.py) runs from the root of a Git worktree. It shares a registry and a file lock under the common Git directory. It coordinates cooperating processes in this clone. It does not enforce filesystem permissions or coordinate separate clones.

### Claim and dispatch

Follow [project-management](../../.agents/skills/project-management/SKILL.md). Record the originating manager thread and unique run alias in the private register. Use stable task IDs and lowercase ASCII slugs. Branches are named `task/<id>-<slug>`. Choose a new absolute directory outside all checkouts. This PowerShell example assumes an authorized task, a reviewed plan and an available owner.

```powershell
python scripts/agents/coordination.py status
python scripts/agents/coordination.py claim --manager run-101
if ($LASTEXITCODE) { throw 'Reconcile manager ownership' }
$base = git rev-parse --verify refs/heads/agents
if ($LASTEXITCODE) { throw 'Missing integration base' }
$tree = Join-Path (Split-Path -Parent $PWD.Path) 'Finance-AI-task-101'
python scripts/agents/coordination.py start --manager run-101 --task 101 --slug review-tools --owner worker-1 --base $base --worktree $tree --path scripts/agents --path tests/infra/test_coordination.py
if ($LASTEXITCODE) { throw 'Reconcile the reservation and Git state' }
```

Use one non-overlapping repository-relative path per `--path`. Directory reservations include descendants. Reserve shared files once and serialize dependent changes. A worker must receive the exact checkout path, base, branch, owned paths and acceptance tests. Check the actual working directory before writing. Compare all changed and untracked files against the assignment before QA.

The registry records `reserved` before Git creates the worktree and `active` after verification. The utility uses local objects and skips Git hooks and automatic LFS downloads during checkout. Check prerequisites in the task tree before starting work. On a lock timeout, wait for the active operation to finish and read the state again.

A failed or interrupted command can leave a reservation, branch or checkout. Inspect `git worktree list --porcelain`, local refs, the registry, project item and live threads. Preserve dirty files. Follow [task-handoff](../../.agents/skills/task-handoff/SKILL.md) for recovery. Release only after confirming that no old writer can resume. Never clear the registry or force a checkout to bypass a collision.

### Review and integration

1. Freeze the task checkout. Commit only reviewed-scope files locally and record the exact candidate SHA. Check the diff from the recorded base, including new files. Obtain independent QA for that revision. Rework invalidates the verdict.
2. Integrate one accepted task at a time in dependency order. Confirm the integration checkout is clean, on `agents` and at the reviewed base. Verify the candidate is a descendant and its branch still points to the reviewed SHA. Use `git merge --ff-only <reviewed-sha>` there. If the base advanced, reconcile it in the task checkout and repeat review and checks on the updated candidate. Never force a merge.
3. Verify the resulting SHA and clean status. Run the affected integration checks and the applicable checks in [AGENTS.md](../../AGENTS.md). Include `python scripts/agents/sync_agents.py`, `python scripts/check_solutions.py` and `python -m pytest tests/infra/test_coordination.py` for coordination changes. Stop further integration on failure, preserve evidence and route a corrective task. Mark Integrated only after passing checks. Keep user acceptance separate.
4. After confirming all writers stopped, record evidence and release the reservation with `python scripts/agents/coordination.py release --manager run-101 --task 101 --confirmed-stopped`. Release the manager with the same command without `--task 101` only when all tasks are released and the run ends. Release does not delete branches or worktrees.
5. For authorized cleanup verify the exact registered directory, branch and integrated SHA, check ancestry in `agents`, and inspect untracked and ignored files too. Preserve anything unmerged, dirty, locked or uncertain. From outside the task tree use `git worktree remove <verified-path>` without force. Verify the worktree list and keep the branch unless deletion was separately approved.

### Scheduled manager

In T3 Scheduled tasks bind one interval to the manager conversation in the integration checkout. Use queued delivery, continued context and a 30-minute interval. Keep it disabled until controlled trials are authorized. Never duplicate a schedule on retry. Verify the task ID, destination, enabled state and provider before activation. A wake can consume capacity even when no work is available. The operator controls the schedule and verifies it is disabled at the deadline. The manager stops assigning work at the deadline even if another wake arrives. Check active threads separately because disabling a schedule does not stop running work.

## Coordinated goals

For a broad goal, start the root session with the [manager instructions](../../.agents/roles/manager.md). This leaves both nesting levels available to leads. A native manager subagent can also relay deeper assignments to the root. A role file describes behavior and does not start a background scheduler.

1. The [strategist](../../.agents/roles/strategist.md) commissions a file-level component map from the [architect](../../.agents/roles/architect.md) and builds a versioned dependency plan. Include exact paths and owners inside each affected service.
2. The manager routes the goal, plan and evidence to the [plan reviewer](../../.agents/roles/plan-reviewer.md) in a separate model family from both authors. When native children inherit the same family, delegate to a different provider session and verify the actual model. REVISE goes back to the strategist. BLOCKED pauses dependent work. PASS applies only to the reviewed version.
3. For authorized execution, first verify the local integration branch `agents` exists at the agreed base. If absent, report the setup dependency without creating it or falling back to `main`. The manager sends approved tasks to the development lead, then asks the QA lead for independent verification of the resulting changes. A planning request ends with the reviewed plan.
4. On quota exhaustion, verify the original worker has stopped. Recover its revision, local edits, checks and next unfinished step before transferring ownership. If no eligible worker is available, record the next reset and the resume point.

Example planning request

> Act as manager. Plan a change to the project documentation without editing files. Ask strategist and architect for a task graph and a file map. Obtain independent plan review and return the verdict. Stop before implementation.

## Development team

The main agent selects separate model families for development and review, including leads and specialists. When a provider inherits the parent model, start QA from a separate session with a different family. Keep routing information outside blind audit prompts.

The main agent routes design work to [design-lead](../../.agents/roles/design-lead.md), who assigns visual design to [ui-designer](../../.agents/roles/ui-designer.md), interaction design to [ux-designer](../../.agents/roles/ux-designer.md), and the consolidated revision to a separate [design-reviewer](../../.agents/roles/design-reviewer.md). Use both designers for mixed tasks. Keep design work read-only. Return revisions for another review. Report missing independent review. Only separately authorized implementation goes through dev-lead to [mobile-developer](../../.agents/roles/mobile-developer.md) for .NET MAUI or desktop-developer for Avalonia. Design review does not replace QA.

Use the [platform matrix and design skill guide](../../.agents/skills/interface-design/SKILL.md). The eight local editions adapt the [source list](https://x.com/gkurttech/status/2137800282390036811) for read-only work. Each skill records its source revision. The Una checklist uses a distinct name to avoid a collision with Felipe Basurto’s skill. No upstream CLI, installer, telemetry or hooks are bundled.

The main agent passes the task criteria to [`dev-lead`](../../.codex/agents/dev-lead.toml). For a task in one area, the lead assigns one implementer. For a cross-area task, it agrees on the contract and the owners of shared files, runs independent parts in parallel, and checks the integration points. Implementers return their changes and the results of targeted checks to the lead.

| Developer | Responsibility | Relevant skills |
| --- | --- | --- |
| [`backend-developer`](../../.codex/agents/backend-developer.toml) | Python agent runtime and its tools, `src/admin/servers`, `src/admin/document_processing`, and `src/connectors`. Server API, RAG, data, banking, investments, digital ruble, and workers. | `ledger` for monetary operations, `service-boundaries` for contracts, `security-baseline` and `pki-and-tls` for trust and TLS. |
| [`mobile-developer`](../../.codex/agents/mobile-developer.toml) | Future .NET MAUI user client, only within an authorized assignment. | [mobile-client](../../.agents/skills/mobile-client/SKILL.md) and the reviewed mobile design. |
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

The [Codex configuration](../../.codex/config.toml) allows two levels of nesting on the V1 mechanism. The V2 mechanism ignores the depth parameter. Actual parallelism depends on the environment. If nested calls are unavailable, the lead gives the main agent the roles, scope, criteria and permitted paths for delegation. The main agent returns the results to the lead. If delegation is unavailable at both levels, the lead performs feasible work and reports what could not be independently verified.

In Cursor, `readonly` is enabled for manager, strategist, design-lead, ui-designer, ux-designer, design-reviewer, architect, plan-reviewer, code-reviewer and the three auditors. If Task is unavailable, relay requests through the root. In Codex, not editing is part of these roles' instructions, while technical permissions are inherited from the main session. To block writing technically, choose read-only mode in the parent Codex session. In Antigravity, `ui-designer`, `ux-designer`, `design-reviewer`, `architect`, `plan-reviewer`, `code-reviewer`, `bank-auditor`, `security-auditor`, and `deploy-auditor` have write and command line tools disabled (`read_file`, `manage_task`, `search_web`, `send_message`), `manager`, `strategist`, `design-lead` and `qa-lead` have sandboxed commands and delegation with `edit_file` and `write_file` disabled. Role instructions restrict command use and paths. If `invoke_subagent` is unavailable, the main agent calls the roles according to the lead's plan and returns their results to it for the summary. Run checks that create caches or artifacts in a permitted isolated environment if the source tree must stay read-only. [Codex subagent permissions](https://learn.chatgpt.com/docs/agent-configuration/subagents#approvals-and-sandbox-controls) · [Cursor role fields](https://cursor.com/docs/subagents#configuration-fields) · [Antigravity subagents](https://antigravity.google/docs/subagents)

## Example requests

- Implementation across a boundary. "Give `dev-lead` a task that changes an API response and a screen. Have the lead agree on the response format and divide the work between the server and client developers. After integration, pass the result to `qa-lead`."
- Routine change. "Check the change using the routine scenario. Give QA the task criteria and the exact diff."
- Critical change. "Check the risk of the change to repeated execution of a transfer. Have QA bring in `bank-auditor` and run the checks of the monetary area."
- Full audit. "Call `qa-lead` for a full audit of the current tree. Check without the implementation history. Run commands that create caches and artifacts in an isolated environment to keep the source working tree read-only."

To verify the configuration, open a new Antigravity, Codex, or Cursor chat in the repository root (hand over between Antigravity and Codex through the shared working tree). For a trial development call, ask `dev-lead` to use the relevant implementer to find, in read-only mode, where the test for a given contract is located. For a trial QA call, ask `qa-lead` to check the project instructions through a nested `code-reviewer`.
