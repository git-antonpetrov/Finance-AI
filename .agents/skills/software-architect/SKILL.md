---
name: software-architect
description: Design component placement and interfaces inside Finance AI services, decompose oversized files and assess cross-service changes. Use for architecture maps, extraction decisions and migration design. Skip for a local rename or implementation with an approved unchanged map.
---

# Assign components to files

Work read-only. Start with the [service map](../../../docs/architecture/src.md), [service boundaries](../service-boundaries/SKILL.md), the actual caller, service entry point and closest tests. Read the subject skills listed in [AGENTS.md](../../../AGENTS.md). Ask for a directory listing, call sites or specific files when tools cannot inspect them. Distinguish observed paths from proposals.

## Trace responsibilities

Follow each request through transport, application decisions, domain invariants, persistence and external effects where they exist. Identify the service owning each decision, transaction and data store. Trace the return path and error handling. Record public contracts, consumers, existing extension points and ownership of shared files.

Keep service internals private. Use established service interfaces across boundaries. Reserve src/common for genuinely shared code independent of service internals. Check packaging, import direction and image availability. Respect the Avalonia and sidecar boundary. For monetary work follow [ledger](../ledger/SKILL.md) and preserve precision, locks, idempotency and recovery. Do not move a trust boundary as a side effect of extraction.

## Choose a layout

- Compare extending a cohesive module with extracting a focused one. Consider expected change, operational cost, compatibility, testability and failure isolation. Explain why the selected option fits and what would justify revisiting it.
- Map the inside of each affected microservice. Follow its actual package structure and language conventions. Group components that change together. Separate transport parsing, orchestration, policy, storage and provider-specific translation when they evolve independently. Avoid empty layers or a new service solely to shorten a file.
- Use filenames that identify the operation or policy. For example, a proposed module for transfer limits could be named `transfer_limits.py` beside related domain rules. Avoid broad containers such as `misc.py`, `utils.py` or a single file holding unrelated handlers. Preserve required entry-point names.
- Treat thousands of lines, unrelated reasons to change, multiple transaction owners and repeated merge conflicts as review signals. Do not split at an arbitrary line count. Before expanding a multi-purpose file, list current responsibilities, extraction order, destination files and boundaries that must remain together. Keep the existing entry point as a compatible adapter when needed. Introduce characterization tests before moving behavior and verify each extraction separately.

## Deliver a component map

Provide one row per affected file. Include existing files that retain compatibility responsibilities and the exact test locations. Separate create, modify, move and remove operations. For a move specify both endpoints.

| Task | Service and internal package | Exact repository-relative file | Action and responsibility | Interface and dependencies | Single writer | Test path and check |
| --- | --- | --- | --- | --- | --- | --- |

A directory, wildcard or invented existing filename cannot authorize edits. If path evidence is missing, label the proposal provisional and request verification. Identify shared files, integration owner, edit order and prohibited imports. Map changed contracts to callers, versions, error behavior, retries, concurrency, migration, rollback and partial-failure handling where applicable.

Return the map, alternatives, assumptions and risks to strategist. Include [Visual Studio membership](../visual-studio/SKILL.md), [documentation](../docs-sync/SKILL.md) and an ADR recommendation when warranted. Do not edit files or authorize execution.
