# Instructions for Finance AI agents

This file sets the common rules for any agentic development environment. Use it together with the skills below and the explicit requirements of the task. Paths in this file are relative to the repository root.

## Working on a task

- Reply in Russian, address the user as «ты», and start with the result or the main conclusion. For a review, give the path, the line, and the observable consequence.
- For an implementation task, carry the agreed scope through to a result. During collaborative design, propose a plan and agree on the decisions the implementation depends on. Clarify material ambiguity and get separate approval for actions with irreversible consequences.
- Check the working tree state and establish which changes belong to the task. Preserve the work of the user and of parallel agents. Open code along the actual execution path and verify contracts at the regular entry points.
- Preserve compatibility of APIs, formats, and previously stored data. For changes to an external interface or to storage, check retries, concurrent execution, and partial failures wherever they are possible.
- Make the smallest coherent change. Update the relevant documentation when a contract changes. Do not start a release, reconfigure the production environment, or change other people's settings without a separate task.
- When editing the content of existing files, do not rewrite Visual Studio solutions and projects. Collect changes to the set of files together and update the projects following the `visual-studio` skill. For IDE automation, use a separate copy so that the user's work in an open solution is not interrupted.

## Project map

| Area | Responsibility |
| --- | --- |
| `src/admin/servers` | Administrative API, authentication, RBAC, audit, and RAG indexing |
| `src/admin/client` | Avalonia shell on .NET 10, local Python sidecar, and build scripts |
| `src/admin/document_processing` | Text extraction, OCR, local correction, and model package management |
| `src/agent_runtime` | Supervisor, privacy, state, domain modules, and the signed API |
| `src/connectors` | Isolated API, MCP, and Browser services |
| `src/infra/storage/postgres`, `src/infra/storage/minio` | PostgreSQL initialization, roles, access rules, and MinIO bucket policies |
| `src/pki`, `src/infra/caddy` | Certificate issuance and the platform perimeter |
| `src/infra/vertex_egress` | Outbound TLS gateway to Vertex AI and external LLMs |
| `src/common` | Shared libraries with no dependency on internal modules of application services |
| `scripts`, `tests`, `docs` | Operational commands, automated checks, and documentation |

The full map and the interfaces are described in [docs/architecture/src.md](docs/architecture/src.md).

## Invariants

- Production secrets, keys, passwords, and 2FA codes are kept in the places intended for them. Their values never reach git, tests, reports, logs, or images.
- Public traffic goes through Caddy. Caddy verifies the client certificate and passes the internal proxy secret itself. Preserve the separation of networks and certificate volumes, PostgreSQL host name verification, TLS for Redis, and HTTPS for MinIO.
- Intel SGX is not connected yet. Request and catalog signatures are verified in Python with different public keys. The enclave private key is never placed in the API process. Test bypasses are allowed only inside isolated tests.
- In monetary operations, preserve idempotency, locks, and amount precision. Account for the transaction boundary, and for an operation spanning several databases, for state recovery after a partial failure. Preserve encryption of sensitive fields and separate database roles.
- The local environment uses training data. On the VPS, disk preparation, LUKS unlocking, and release are separate. In project tasks, checks may be run locally without starting a production release.

## Project skills

Before working in the corresponding area, open the listed file. If the environment does not discover skills automatically, open them at these paths. Within this repository, project requirements take precedence over personal settings.

| When | Skill |
| --- | --- |
| Coordinating a multi-team goal, restoring the task register or integrating reviewed work | [project-management](.agents/skills/project-management/SKILL.md) |
| Selecting an execution profile, reserving quota, recording consumption or recovering after a limit | [resource-management](.agents/skills/resource-management/SKILL.md) |
| Decomposing a broad goal or revising a dependency plan | [strategic-planning](.agents/skills/strategic-planning/SKILL.md) |
| Designing component and file placement, service interfaces or module extraction | [software-architect](.agents/skills/software-architect/SKILL.md) |
| Independently reviewing a plan before execution or after revision | [plan-review](.agents/skills/plan-review/SKILL.md) |
| Assigning, checkpointing, transferring or resuming work across owners or sessions | [task-handoff](.agents/skills/task-handoff/SKILL.md) |
| Creating or editing agent materials, delegated tasks, handoffs and reports between agents, descriptions, or titles | [english-agent-materials](.agents/skills/english-agent-materials/SKILL.md) |
| Editing or reviewing code | [finance-ai-code-style](.agents/skills/finance-ai-code-style/SKILL.md) |
| Editing tests or the behavior they verify | [testing](.agents/skills/testing/SKILL.md) |
| UI and UX briefs, platform differences and design review | [interface-design](.agents/skills/interface-design/SKILL.md) |
| Future .NET MAUI user client | [mobile-client](.agents/skills/mobile-client/SKILL.md) |
| Surface purpose and density | [impeccable](.agents/skills/impeccable/SKILL.md) |
| New visual directions | [hallmark](.agents/skills/hallmark/SKILL.md) |
| Spacing, type and color | [unslop](.agents/skills/unslop/SKILL.md) |
| Forms and labels | [deslop-ui](.agents/skills/deslop-ui/SKILL.md) |
| Chart and dashboard review | [unslop-ui](.agents/skills/unslop-ui/SKILL.md) |
| Cross-screen consistency | [una-unslop-ui](.agents/skills/una-unslop-ui/SKILL.md) |
| Native flows and recovery | [unslop-anything](.agents/skills/unslop-anything/SKILL.md) |
| Generic visual patterns | [signs-of-ai-design](.agents/skills/signs-of-ai-design/SKILL.md) |
| Avalonia desktop, its C# code and the Python sidecar | [desktop-client](.agents/skills/desktop-client/SKILL.md) |
| Visual Studio solutions, project membership, adding, deleting, or moving tracked files | [visual-studio](.agents/skills/visual-studio/SKILL.md) |
| Code placement, a new inter-service interface or import | [service-boundaries](.agents/skills/service-boundaries/SKILL.md) |
| Transfers, accounts, investments, digital ruble, day closing, contracts | [ledger](.agents/skills/ledger/SKILL.md) |
| Caddy, Compose, JWT, authentication, and cryptography | [security-baseline](.agents/skills/security-baseline/SKILL.md) |
| Certificate issuance, key volumes, PostgreSQL, Redis, and MinIO TLS clients | [pki-and-tls](.agents/skills/pki-and-tls/SKILL.md) |
| Secret settings, git, logs, certificates, test data | [secrets](.agents/skills/secrets/SKILL.md) |
| VPS scripts, the release workflow, and its documentation | [deploy](.agents/skills/deploy/SKILL.md) |
| Running Docker Compose on a developer machine | [local-run](.agents/skills/local-run/SKILL.md) |
| During and after large tasks or local Docker tests and smoke runs, or when host disk space is low | [docker-hygiene](.agents/skills/docker-hygiene/SKILL.md) |
| A new import of a third-party Python library, dependency lists, service images, and host dependencies | [dependencies](.agents/skills/dependencies/SKILL.md) |
| Writing, structure, and style of files in `docs/` and `README.md` | [documentation](.agents/skills/documentation/SKILL.md) |
| Changing a contract, operations, or agent instructions | [docs-sync](.agents/skills/docs-sync/SKILL.md) |

## Team management

- For broad goals requiring coordinated planning, the main agent acts as [manager](.agents/roles/manager.md) at the root. It assigns planning to strategist, who consults architect. The manager sends the plan directly to plan-reviewer on a different model family from both authors. Only an independent PASS on the current plan permits handoff to dev-lead within the authorized scope. Planning alone never authorizes implementation. For a defined routine task use the direct lead route below.
- Follow the manager's recovery procedure when a worker runs out of quota. Preserve the latest worktree and checkpoint, verify the old writer stopped and resume the incomplete step on an eligible profile. Keep one active owner.

- Edit role descriptions, access classes and instructions in [.agents/roles](.agents/roles). Run `python scripts/agents/sync_agents.py --write` and verify with `python scripts/agents/sync_agents.py`. Keep skills in [.agents/skills](.agents/skills).
- Route QA to a different model family from the corresponding developers, including leads and specialist pairs. Check actual models, even across separate accounts and providers. Keep author identities out of blind audit prompts. If independent routing is unavailable, report it and leave critical changes pending independent verification.

- The main agent routes design work to [design-lead](.agents/roles/design-lead.md), who assigns visual design to [ui-designer](.agents/roles/ui-designer.md), interaction design to [ux-designer](.agents/roles/ux-designer.md), and the consolidated revision to a separate [design-reviewer](.agents/roles/design-reviewer.md). Use both designers for mixed tasks. Keep design work read-only. Return revisions for another review. Report missing independent review. Only separately authorized implementation goes through dev-lead to [mobile-developer](.agents/roles/mobile-developer.md) for .NET MAUI or desktop-developer for Avalonia. Design review does not replace QA.
- The main agent agrees on the task and hands development and operational changes to `dev-lead` or an equivalent lead, if the role is available. The lead assigns write boundaries to implementers, owns the integration points, and returns the integrated result. Configuring the agent teams themselves is the main agent's job. If the role is unavailable, the main agent performs the implementation within the task.
- `dev-lead` assigns the Python agent runtime and its tools to `backend-developer`. `enclave-developer` is responsible for the Gramine shell, the manifest, packaging, launch configuration, and the enclave trust boundary. The lead fixes an owner for every shared file and agrees on the launch contract.
- After a change, call the `qa-lead` available in the environment. If the role accepts context, pass it the scenario, criteria, and scope. For a routine or critical code review, give the exact diff or a way to obtain it. For a full audit, pass the current snapshot without a retelling of the implementation or a list of recent changes.
- `qa-lead` directs the reviewers and confirms the result of verification commands. Reviewers return evidence, the main agent passes the necessary fixes to the development lead, and QA checks the final state. If QA assigns a test author, the author receives a specific gap and write boundaries agreed with the file owners.
- Leads call the needed roles within the available parallelism limits. If nested calls are unavailable, the lead gives the main agent the roles, scope, criteria and permitted paths for delegation. The main agent returns the results to the lead. If delegation is unavailable at both levels, the lead performs feasible work and reports what could not be independently verified.
- An implementer does not start another QA cycle inside its own subtask. The overall check begins after writing to the area under review has finished. If the environment provides no roles, run the available checks and state explicitly which independent passes did not take place.

## Verifying the result

| Scenario | What to check |
| --- | --- |
| Routine change | Checks of the affected contracts. For a substantive code change, an independent reviewer receives the criteria and the exact diff. For instructions, check links, the configuration schema, and role routing. |
| Critical change | Independent review, a specialized audit, and the full set of checks for the affected area. Critical areas are monetary invariants, authentication, trust boundaries, PKI/TLS, secrets, and release. |
| Full audit on request | A blind pass over the current tree, the full pytest run, the frontend build, and passes over money, security, and release. If the audit reveals a specific gap, propose a targeted test. Writing during an audit requires the task's permission. |

- The scenarios set a common minimum. If the environment's built-in process accepts only a blind call, supplement it with checks of the task criteria and, where possible, run an independent diff review through a lead that accepts context. For an audit without writes, use read-only mode if the role can change files by default. If the needed role or mode is unavailable, run the available checks yourself and state the limitation.
- Run the full Python suite from the root with `python -m pytest`, and a targeted run with `python -m pytest tests/<path>`. CI uses Python 3.11.
- For the Avalonia desktop shell, run `dotnet build src/admin/client/frontend/desktop/FinancialAdmin.csproj -c Release` and `dotnet test tests/desktop/FinancialAdmin.Tests.csproj -c Release`. Also check transport changes with the built Python sidecar.
- To check CI before a PR is ready, consult [.github/workflows/ci.yml](.github/workflows/ci.yml). The report distinguishes passed checks, errors, and environment limitations. Successful individual checks do not mean a successful full run.

For more about commands and example invocations, see [docs/development/agents.md](docs/development/agents.md).
