---
name: documentation
description: Writing and formatting Finance AI documentation. Apply when creating, reorganizing, or editing files in docs/ and README.md.
---

# Writing documentation

Finance AI documentation is written for any developer, administrator, or reviewer who has opened the repository for the first time and does not know the history of its creation.

## Main principle: describe the system, not the development process

- Describe the current state of the repository: architecture, contracts, configuration, launch, security, and operations.
- Do not write about development history or past iterations. Mentions of stages («Этап 2», «Этап 14», «в рамках этапа…») and wording such as «раньше было», «убрано при рефакторинге», «после отказа от…» are prohibited.
- Do not refer to plans, chats, dialogs, agent sessions, internal discussions, or task and PR numbers.
- If a document describes a target architecture that is not yet implemented (for example, hardware SGX or HSM), move it into a separate, clearly marked section and distinctly separate it from the current behavior.

## Language and style

- Write in correct, natural Russian. Keep technical identifiers, variable names, commands, paths, and names of protocols and services in their original form. Agent materials, including `docs/development/agents.md`, are written in English following [english-agent-materials](../english-agent-materials/SKILL.md).
- Use a calm, factual style without filler, bureaucratic phrasing, colloquialisms, or first-person narration («мы решили», «я добавил»).
- Keep terminology consistent across the whole repository (for example, `VPS`, not a mix of `VPS` and `ВПС`).
- Do not include real secrets, keys, tokens, passwords, or production addresses — use only fictitious values in examples.

## Structure and navigation

- One document has one clear area of responsibility. Choose short, understandable headings that reflect the subject rather than the history of changes.
- Place files in the corresponding `docs/` directories:
  - `docs/architecture/` — services, API, runtime, enclave, connectors, tools, and storage;
  - `docs/rag/` — working with RAG and the document processing pipeline;
  - `docs/security/` — network, PKI, encryption, and personal data protection;
  - `docs/deploy/` — VPS release, local launch, environment variables, and monitoring;
  - `docs/development/` — organization of agentic development and auxiliary guides.
- Every document in `docs/` must be listed in the [docs/README.md](../../../docs/README.md) table of contents.
- Use tables, lists, and Mermaid diagrams where they make relationships and contracts easier to understand.

## Checks before finishing

- Check commands, paths, ports, variables, and limitations against the code and `.env.example` (see [docs-sync](../docs-sync/SKILL.md)).
- Check that all internal Markdown links point to existing files and anchors.
- Read the final text as an outside reader: no context understandable only to the author of the change should remain.
