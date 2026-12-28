---
name: resource-management
description: Allocate approved coding profiles across concurrent Finance AI tasks, estimate quota demand, reserve independent review and recover from an exhausted window. Use before dispatch, after completion, on interruption or reset. Do not use for application-level financial calculations.
---

# Allocate execution capacity

## Read the evidence

On Windows read `%LOCALAPPDATA%\AgentManagement\Finance-AI\resource-policy.json` and run `python scripts/agents/resource_history.py report` from the repository root before assigning a batch. Follow the [local history contract](../../../docs/development/agents.md#local-resource-history). Match profile aliases to verified provider instances, never to account order. Apply the policy and current user instructions before comparing costs. The recorder does not authorize dispatch. If policy is unavailable, use only independently confirmed permissions. Do not infer permission from historical records.

Inspect the provider catalog and actual model family. In T3 use orchestrator_capabilities before delegate_task when required. Read `t3 usage limits` locally when available. It returns cached data. Check checkedAt, notices, reset times, units, account and model group. Keep only non-sensitive aliases and measurements. A model appearing in a picker does not establish spending authority.

Use the user's current allowlist of profile, model and reasoning level. Verify the selected model and effort after dispatch. Reject an unapproved substitution. Preserve independent model families for plan review and QA. Separate accounts on one family do not qualify. Do not pool unrelated percentages or count the same shared account limit twice.

Recheck before each batch, after completion, interruption and reset. An observation predating a known spend or reset cannot establish current capacity. If the snapshot is missing or stale, use an authorized provider reading or mark capacity unknown. Never assume a reset restored 100%. Never poll continuously while idle.

## Select a worker

1. Consider tasks with accepted dependencies and exclusive write ownership. Prioritize work that unblocks the critical path. Preserve capacity for coordination, rework and independent QA before adding parallel work.
2. For each compatible profile enumerate every binding window from the evidence. A five-hour and a weekly window may both apply. Other providers can have different periods and model pools. Use UTC internally. Compare percentages in **percentage points of the same window**, counts in the same native units.
3. Estimate cost per window from completed comparable jobs with the same task type, model, effort and scope. Use the median as a typical cost and an upper observed range for admission when uncertain. With little history, label the estimate and split work into bounded checkpoints. Do not start an unbounded job on unknown capacity.
4. For each window compute `available = remaining - reserved - committed`. Reserved covers future obligations. Committed covers outstanding work not reflected in the snapshot. Avoid counting already measured spend twice. Reject a candidate if estimated demand exceeds available in any required window. Reconcile shared commitments before assigning another task.
5. Among eligible workers prefer verified expiring grants with suitable coverage, then the best expected completed work before the deadline, accounting for quality, reset time and handoff cost. A soon-to-reset window only helps if the next checkpoint fits. Record the deciding constraint and chosen profile.

Example with independent windows and no commitments. A job needs 10 short and 8 weekly points, with 5 points reserved in each. Remaining 90/3 fails the weekly test. Remaining 60/65 leaves 55/60 available and fits. Never average the two percentages.

## Grants and interruptions

A one-time grant is separate evidence. Verify remaining value, expiry including time zone, eligible product, model and billing route, and that paid fallback is disabled or otherwise impossible. Zero plan balance proves neither grant availability nor exhaustion. Unknown eligibility means skip the grant. Never test by making a potentially billable call.

On quota exhaustion, immediately apply [task-handoff](../task-handoff/SKILL.md). Confirm the old worker is stopped. Reassign to another eligible authorized profile and continue from the first incomplete step on the recovered worktree. A replacement must preserve scope, permissions and review independence. If no worker fits, record Waiting for Quota, the limiting windows and the earliest useful recheck. For simultaneous constraints on one profile, use the latest relevant blocking reset, then compare eligible profiles. If a reset is unknown, say so. Continue other work. A scheduler must be configured before claiming automatic wakeup.

## Learn from outcomes

Capture the original estimate and pre-run snapshot before dispatch. At the end of each attempt, including interruptions, obtain a second snapshot and the available QA evidence. Pipe one normalized JSON object to `python scripts/agents/resource_history.py record`. Use a stable attempt ID across delivery retries and a new ID for each new execution. Keep task status in GitHub Projects. When the session cannot write to local storage, pass the normalized observation to the authorized host for recording or keep it in the handoff as pending. Verify successful recording before marking it persisted.

Record one observation per attempt and window in the authorized history or return it in the handoff if storage is unavailable. Include task class, scope, anonymous profile alias, model family, effort, timestamps, estimated and measured cost, elapsed time, retries, QA verdict and reason for exclusions. Count rework in total delivery cost.

Only measure `remaining_before - remaining_after` for fresh comparable snapshots in the same window with attributable spend. Exclude resets, shared concurrent consumption, stale readings, negative deltas and mixed grant units from estimation. Mark interrupted samples as partial. Keep unknown values distinct from zero. Compare estimates with accepted outcomes and revise future estimates without editing user policy.
