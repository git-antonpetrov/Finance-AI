---
name: english-agent-materials
description: "Require English for all agent-facing materials in Finance AI. Apply when creating or editing AGENTS.md, skills, agent roles, rules, agent documentation, delegated tasks, handoffs and reports between agents, descriptions, or titles. Does not change the language of replies to the user."
---

# English agent materials

Write every agent-facing material in this repository in English. The request may arrive in Russian; translate its meaning into the material. This skill governs what agents read and what agents write for other agents. It does not govern what the user reads in conversation.

## Replies to the user

Keep the existing reply-language rules unchanged: reply in Russian and address the user as «ты», as set in [AGENTS.md](../../../AGENTS.md) and the global instructions, unless the user asks for another language. Plans, explanations, questions, progress updates, and final reports written to the user as messages are replies, even when they discuss agent materials. Titles, descriptions, plan and todo items, and agent or session names are agent materials and are written in English even when the user can see them.

## What must be in English

| Material | Includes |
| --- | --- |
| Project instructions | `AGENTS.md` at any level, and the rules and README files that configure or explain agents |
| Skills | `SKILL.md` frontmatter (`name`, `description`), headings and body, reference files, and metadata such as `agents/openai.yaml` (`display_name`, `short_description`, `default_prompt`) |
| Agent roles | Names, descriptions, instructions, and comments in `.agents`, `.codex`, `.cursor`, `.gemini`, and any directory added for another environment |
| Agent documentation | `docs/development/agents.md` and any other document whose subject is how agents work in this repository |
| Tasks | Prompts to subagents, briefs, acceptance criteria, scope and write boundaries, handoffs, and reports passed between agents |
| Titles and descriptions | Skill and role names, task and subtask titles, plan and todo items, agent or session names, and automation names and descriptions |
| New files | File and directory names of agent materials, in lowercase with hyphens where the format allows |

Agent materials under `docs/` follow this skill for language and the [documentation](../documentation/SKILL.md) skill for structure and navigation. An index entry that points to them, such as a row in `docs/README.md`, stays in the language of the index.

## What keeps its original language

- Exact literals: identifiers, paths, commands, configuration keys, log and error messages, interface strings, and search patterns.
- Text that a rule requires in another language, for example the address form «ты», the Russian docstring section labels in `finance-ai-code-style`, or the banned Russian phrases listed in `documentation`. Explain the literal in English.
- Verbatim quotes of the user or of a source. Quote only when the exact wording matters; otherwise restate it in English.
- Personal and global settings outside the repository.

The following are not agent materials and keep their own rules: product source code and its docstrings and comments (including the runtime prompts and modules under `src/agent_runtime`), product interface text, product documentation, test data, and commit messages.

## Writing and translating

1. Write plain, direct English. Keep one term for one concept across all files, such as `lead`, `implementer`, `reviewer`, `write boundaries`, `handoff`.
2. When translating, preserve meaning, obligation strength (must, should, may), conditions, exceptions, and negations. Do not add, drop, or soften rules.
3. Preserve structure: headings, lists, tables, frontmatter keys, configuration syntax, links, code spans, numbers, and versions. When a heading changes, update the links that point to its anchor.
4. Keep skill `name` values and directory names identical to each other. Do not rename existing skills or roles only for style.
5. Keep role definitions consistent across `.codex`, `.cursor`, and `.gemini`. Preserve intentional differences in permissions and tools.
6. When editing a material that still contains Russian prose, translate the part you touch and any other agent material the task covers. Do not widen the task silently.

## Verification

Before finishing:

1. Search the changed materials for Cyrillic, for example `rg -n "\p{Cyrillic}" AGENTS.md .agents .codex .cursor .gemini docs/development/agents.md`. Every match must be an exception listed above.
2. Check that frontmatter, TOML, YAML, and JSON still parse.
3. Check that relative links and anchors resolve.
4. Compare the result with the source for lost or changed requirements.
5. Check that the reply-language rules are unchanged.
6. When files are added, removed, or moved, follow the [visual-studio](../visual-studio/SKILL.md) skill.
