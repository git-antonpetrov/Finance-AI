---
name: strategic-planning
description: Turn a broad Finance AI goal into a versioned plan with dependencies, file ownership and acceptance checks. Use when strategist plans or revises multi-component work. Skip for direct routine edits or independent review of an existing plan.
---

# Build an executable plan

Read [AGENTS.md](../../../AGENTS.md) and the [architecture map](../../../docs/architecture/src.md). Work read-only. Distinguish the requested outcome from candidate solutions. Preserve explicit user constraints, exclusions, authorization and deadline.

## Establish scope

Trace current entry points, callers, tests and documented contracts. Separate verified behavior, missing behavior, assumptions and unknowns. Assign a requirement ID to each observable outcome. For each requirement identify the baseline evidence, proposed change and proof of completion. Flag consequential choices that the user must resolve. Do not invent new requirements to fill uncertainty.

Ask architect for a [component map](../software-architect/SKILL.md) covering task candidates, service boundaries and shared contracts. Supply the exact paths and evidence needed by a limited reader. Relay through manager if native nesting fails. Reuse a verified map only when its baseline and scope still apply.

## Build the dependency graph

Write the revision, baseline, rationale, exclusions and assumptions above a table with one row per independently verifiable deliverable.

| ID | Requirements | Outcome | Depends on | Owner and exact paths | Acceptance evidence | Effort range and checkpoint |
| --- | --- | --- | --- | --- | --- | --- |
| T1 | R1 | Observable change | None | Authorized writer and file map reference | Command, scope and expected result | Estimate, uncertainty and next safe stop |

- Give each task a stable ID. Label prerequisites as blocking only when they supply required behavior, contracts, data or exclusive ownership. Separate dependency order from priority.
- Check every dependency exists. Repeatedly remove tasks whose dependencies have been satisfied. If any remain, isolate the cycle and split out its contract or resolve the conflicting ownership. Never dispatch a cyclic plan.
- Using consistent effort units, estimate each earliest finish as its duration plus the largest prerequisite finish. Trace the longest chain and report uncertain assumptions. Check worker availability and shared files before claiming parallel execution. Serialize edits to a shared file or give it a single integration owner.
- Keep implementation with dev-lead and authorized writers. The main agent handles agent configuration outside the manager role. Never assign writes to the planning team. Include independent qa-lead verification after writes stop, fixes and rechecks, combined integration checks and recovery steps. Use the [testing rules](../testing/SKILL.md) and skills required by scope. Agent materials require [language and link checks](../english-agent-materials/SKILL.md).
- Check both directions of traceability. Every requirement has a task and acceptance evidence. Every task serves a requirement or necessary prerequisite. Remove speculative work. Account for failed checks, interrupted work and partial migrations.

## Submit or revise

Return the plan and map to manager with ready batches, blocked work, critical path, conflicts and decision points. A plan is a proposal. Do not publish tasks or start implementation. For each revision, identify changed tasks and affected downstream assumptions, answer every finding with supporting evidence and resubmit for [independent review](../plan-review/SKILL.md).
