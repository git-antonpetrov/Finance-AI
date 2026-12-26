---
name: finance-ai-code-style
description: Finance AI source code style. Apply when writing, editing, or reviewing Python, TypeScript, JavaScript, Rust, SQL, or scripts. Describes typing, Russian docstrings, comments, and checks.
---

# Finance AI code style

The basis is the [personal code-style skill from AI Workspace](https://github.com/git-antonpetrov/AI-Workspace/blob/main/skills/code-skills/code-style/SKILL.md). The rules below account for the project's languages and tools.

## Readable code

Preserve correctness, language semantics, and API and format compatibility. When editing style, preserve observable behavior, including errors and side effects. Use explicit types and English names following the language rules. Names describe purpose and make side effects visible to the caller.

A function, type, and module must have a clear responsibility. Keep one level of abstraction in a function. Reduce nesting with early returns and extract independent steps under clear names. Keep the public interface small. Give significant constants names. An error must explain which operation failed. Handle expected exceptions specifically. Remove dead code and commented-out alternatives within the scope of the change.

## Language rules and project tools

- Python targets Python 3.11. Follow PEP 8, the PEP 257 docstring form, and type annotations. Annotations on public signatures are mandatory. A private helper may omit a type when it is obvious from the line. Use four spaces, standard import groups, explicit imports, and `is` for comparisons with None. In pyproject.toml, Ruff sets 120 characters, the E, F, and W groups, and per-file exclusions.
- In TypeScript, explicitly type exported signatures. For unknown data, use unknown with a type check. Follow the lint and build scripts from the frontend's package.json. For JavaScript, take into account the settings and conventions of the particular directory.
- In Rust, apply rustfmt, the Rust API Guidelines, and the applicable Clippy checks. For Bash, use ShellCheck and strict flags where they match the error handling. In SQL, keep explicit column lists and a readable query structure.
- Language requirements and configured project tools take priority. Interface text follows the product language.

## Docstrings and comments

Write a docstring for every module, class, method, and function that is created or edited, including private ones. A simple helper may have a one-line docstring. For a complex unit, describe the contract, argument constraints, return value, possible errors, side effects, and material invariants. State units, time zone, encoding, or idempotency when they affect the call.

Write docstrings and comments in grammatical Russian, in the third person, singular, present tense. In Python, use the applicable section labels «Аргументы», «Возвращает», «Вызывает», «Побочные эффекты» followed by a colon. In languages without docstrings, use their standard format, for example JSDoc or Rustdoc. Keep tool tags and identifiers in their original form.

Comments explain a reason, a constraint, or a non-obvious invariant. Write complete sentences. Keep TODO, FIXME, and NOTE markers with a specific explanation in Russian. When editing, bring the affected docstrings and comments in line with these rules within the scope of the task.

## Checks

Check the applicable formatter, linter, type check, build, and targeted tests against the project configuration. Check the affected area, fix errors introduced by the change, and report the checks actually performed. Do not include real secrets in code, diagnostic output, or tests.
