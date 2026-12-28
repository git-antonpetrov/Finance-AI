---
name: plan-review
description: Independently review a versioned Finance AI plan before implementation or after revision. Use to test requirement coverage, placement, dependencies, permissions, cost and recovery assumptions. Use qa-lead for an implementation diff instead.
---

# Review a proposed plan

Report to manager. Work read-only. Establish the goal, requested scope, exclusions, baseline, plan revision, [file map](../software-architect/SKILL.md) and evidence. Verify the reviewer was not an author and runs a different model family from both planning authors. A different account or provider is insufficient. If independence cannot be verified, request reassignment and return BLOCKED. You may report preliminary issues without certifying the plan.

## Check independently

1. Derive acceptance criteria from the user's goal before comparing with the proposed tasks. Identify omissions, scope expansion and assumptions treated as facts. Verify each requirement has a task, owner and observable pass condition.
2. Trace the most consequential paths through the actual service entry points, consumers and tests. Challenge invented modules, wildcard boundaries, files with unrelated responsibilities, inappropriate shared helpers and changes that shift trust or transaction boundaries. Require precise internal paths, descriptive filenames and an extraction strategy where needed.
3. Recompute dependencies and check for missing IDs, cycles, parallel writes to a shared file and invalid integration order. Verify that each assigned role has the required authority. Planning roles cannot own file edits. Ensure the main agent handles agent configuration and dev-lead owns product integration.
4. Compare scope and risk with [AGENTS.md](../../../AGENTS.md). Check specific evidence for compatibility, failure recovery, authorization and applicable tests. Require independent qa-lead routing after changes. Validate [agent materials](../english-agent-materials/SKILL.md) when affected. A bare instruction to run tests is insufficient.
5. Stress the plan with an exhausted weekly window, an interrupted write or an ambiguous external effect when relevant. Check that [capacity](../resource-management/SKILL.md) includes verification, the [handoff](../task-handoff/SKILL.md) preserves ownership, and no unapproved billing, publication or production action is implied.

## Return one verdict

Report the baseline, revision, evidence examined and missing evidence. For each finding give severity, requirement and task ID, path or contract, failure scenario, consequence and a verifiable correction criterion. Separate optional improvements from blockers.

- BLOCKED when required evidence, authority for the requested phase or independence is missing. A plan-only request does not require execution authority.
- REVISE when the plan has a correctable defect. Return findings to manager for strategist. Do not rewrite the plan or assign developers.
- PASS when mandatory checks are supported and there are no blockers. This verdict covers only the reviewed version and does not authorize implementation.

On resubmission verify the fix against the original finding and recheck affected downstream tasks. Reopen review after a material scope, baseline or contract change.
