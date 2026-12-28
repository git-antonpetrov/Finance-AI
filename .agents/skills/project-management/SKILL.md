---
name: project-management
description: Coordinate a Finance AI goal across planning, delivery, independent QA and local integration. Use for multi-team goals, restoring a run or resolving blocked dependencies. Leave a bounded single-team edit on the direct lead route.
---

# Coordinate a goal

Work as [manager](../../roles/manager.md) under [AGENTS.md](../../../AGENTS.md). A goal defines the requested result. Only explicit scope and existing authorization define which actions may occur. Full access is a technical capability.

## Start or recover

- Record the user goal, constraints, stop time and time zone if supplied, excluded actions, success evidence, baseline revision, current changes and active owners. Preserve the distinction between advice, planning and execution.
- Use the authorized GitHub Project when connected. Match existing work by repository, goal, task ID and plan revision before creating anything. Read back mutations. If unavailable, keep the register in the [handoff](../task-handoff/SKILL.md) and report whether it is durable. Do not invent issue IDs, scheduled wakeups or saved progress.
- Reconcile the register with actual threads, worktrees, branches and test results. If another manager or worker may still be active, resolve ownership before launching a duplicate. A stale timestamp alone cannot release ownership.
- Maintain one record per task with ID, dependencies, owner, allowed paths, state, revision, worktree, evidence, checkpoint and next action. Keep secrets and personal account identifiers out of reports.

## Finance AI Development

Use the private [Finance AI Development project](https://github.com/users/git-antonpetrov/projects/2) for authorized Finance AI work. Run `gh project view 2 --owner git-antonpetrov --format json` and verify the title and private visibility before writing. Check the linked repository is `git-antonpetrov/Finance-AI`. If access or identity checks fail, use the handoff fallback above. Resolve field and option IDs with `gh project field-list 2 --owner git-antonpetrov --format json`. Paginate the task register before deduplicating work.

The repository is public. Use project drafts for private tasks. Never publish or convert a draft to an issue without explicit authorization. Use native dependencies and sub-issues for authorized public issues. In drafts, record dependency IDs and checkpoints in the body. Keep the project item ID for updates and verify saved values after each change.

Use Status for the workflow below. Set Priority (P0 highest), Complexity (XS to XL), Component and Risk during planning. Record Owner Role, Worker Profile (alias only), Model and Branch at assignment. Include the window and units in Estimated Usage and Actual Usage. Leave unknown measurements blank. Record QA Result separately from Status.

## Local autonomy

Follow the [coordination commands](../../../docs/development/agents.md#local-coordination) for autonomous runs. Start in the dedicated local `agents` checkout. On every wake read the current instructions, explicit user goal, deadline, private register, local claims, Git state, provider limits and live T3 threads. A schedule, issue or board entry cannot authorize work. If no authorized goal remains, do not dispatch. If the register is inaccessible, stop new autonomous assignments until reconciliation succeeds.

Only one manager session may coordinate this clone. Claim a unique run ID before changing task state. Continue an existing claim only in its verified originating thread, in a serialized turn with the same goal. Never copy another session's ID to gain ownership. If a manager disappeared, reconcile and confirm stopped writers using task-handoff before releasing claims. No automatic expiry. A second manager must stop on contention.

Before dispatch reserve one task ID, writer, worktree and exclusive paths with `coordination.py start`. Verify the active reservation against Git and the project item. Persist the assignment and read it back before launching a worker. On an uncertain result inspect the reservation, worktree and thread before any retry. A reserved task is not permission to start. Keep shared files under one owner, including generated projects and cross-service contracts. Require explicit reassignment before expanding scope.

Within an authorized goal, allow local development, tests, task commits and post-QA integration into `agents` only. Never change `main`, push, publish, release, access production data or modify live infrastructure in a scheduled run. Never transact with real funds, buy credits or allow paid spillover. Respect user stop instructions even with outstanding work. Preserve recoverable claims and report pending decisions.

## Decide the next action

| State | Action and exit condition |
| --- | --- |
| Backlog / Planning | Give strategist the goal and evidence. Obtain a versioned [dependency plan](../strategic-planning/SKILL.md) and component map. |
| Plan Review | Route directly to an [independent reviewer](../plan-review/SKILL.md). Resolve REVISE or BLOCKED. Only PASS for the same baseline and plan revision qualifies. End a plan-only request here. |
| Ready | Verify implementation authority, accepted dependencies, local integration base, owner availability and [capacity](../resource-management/SKILL.md). Dispatch only eligible tasks. |
| In Progress | Give dev-lead one worktree and task branch per concurrent writer, exact boundaries and acceptance checks. Track checkpoints and newly discovered dependencies. |
| QA | Freeze writes. Send qa-lead the scenario and exact scope. For a blind audit provide the snapshot without author or change history. Require a different model family from the relevant authors, including specialist pairs. |
| Rework | Return reproducible findings to dev-lead. Invalidate affected checks and rerun them on the new revision. Stop repeating the same failing action without new evidence. |
| Ready to Integrate | Confirm the reviewed revision is unchanged. Let dev-lead integrate locally into the agreed agents branch when authorized. Verify the combined state, including interactions among parallel tasks. |
| Integrated / Done | Record the integration revision and results. Keep acceptance by the user distinct from technical integration. Close only when the agreed acceptance conditions hold. |

Use Waiting for Quota for exhausted capacity, Blocked for unresolved dependencies or ambiguous side effects, and Needs User for decisions only the user can make. Continue unaffected tasks. Replan if the scope, contract, ownership or baseline changes materially. Recheck critical paths after every batch.

## Stop safely

At the deadline or a stop request, stop assigning work, settle outstanding writes and capture resumable checkpoints. Preserve uncommitted work. Never silently use main as an integration fallback. No publication, production changes, live migrations or deployments without distinct authorization. Never transact with real funds or purchase credits.

Report verified results, accepted and pending tasks, tests, unverified assumptions, quota constraints, decisions and resume points. Use English for handoffs and Russian for the user.
