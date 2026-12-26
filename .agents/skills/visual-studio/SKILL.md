---
name: visual-studio
description: Organization of Visual Studio solutions, projects, and virtual folders in Finance AI. Apply when changing .slnx, .pyproj, .csproj membership, or the generator, and when adding, deleting, or moving tracked files. Not required for content edits that do not change project membership.
---

# Visual Studio solutions

Check the Git tree against the [registry](../../../solutions/coverage.csv), the [generator](../../../scripts/check_solutions.py), and the [coverage table](../../../docs/development/visual-studio.md). Keep project placement identical in the common solution and the applicable profiles. For overlapping paths, choose the most specific owner.

## Organization

- Preserve the owner's directory hierarchy. Use Source Code for src, Documentation for docs, and Scripts and Tests for the trees of the same names. In Automation, group automation tools and agent instructions; in Configuration, group common settings. Keep local README files, Dockerfiles, SQL, resources, and scripts next to their subsystem.
- Name virtual folders in English Title Case. For example, src/admin/document_processing becomes Source Code → Admin → Document Processing. Account for API, IPC, RAG, OCR, PKI, PostgreSQL, and MinIO. When display names coincide, explicitly distinguish the owners. Keep the real file name and import paths.
- Use Solution Folders for the hierarchy, Solution Items for individual files, and Link to display Python sources relative to the project. Do not repeat the chain of ancestors inside a project. Keep the standard IDE nodes, assembly names, and project identifiers. Do not move sources for the sake of presentation.
- Include one project in all solutions that need it. Check that the shared library, targeted tests, and the launch point are present. For a new language, record the environment and a safe verification command. Opening a solution and a regular build must not start operations with keys, a release, or migrations.

- Name a Python project after its purpose. In Visual Studio 2026 the node caption is taken from the `.pyproj` file name. For example, use Python Tests in the Tests section. When renaming, keep the group key in the registry and the project GUID. Update the path in all solutions through the generator.

- In Configuration → Local, keep a link to the root `.env`, and in the Data subfolder, to `data/gcp-service-account.json`. These two paths are excluded from the Git index. Generation and verification of solutions must work without these files too. Do not read their contents, do not create the files, and do not add them to Git. Do not build a list of local files from `data` automatically.

## Updating

For a regular edit of code, tests, and documentation that does not change project membership, do not run generation with `--write`. `python scripts/check_solutions.py` is enough for verification.

When membership changes, check `git status` and collect the task's additions, deletions, and moves in the index. When owners change, update the registry and the table. First run the check without writing. If changes are required, compare them with the task and preserve unrelated edits. Update the solutions in one pass from the root:

```text
python scripts/check_solutions.py --write
python scripts/check_solutions.py
python -m pytest tests/infra/test_solutions.py
```

Check the diff of the common and profile solutions. Check that there are no omissions, duplicates, stale paths, or local settings. When the rules change, add a check of the XML structure and of repeated generation without rewriting matching files. In an available Visual Studio, open the affected solutions on a separate clean copy in a new IDE instance. Check loading, navigation to real files, saving of projects and the solution, and the absence of Git changes after closing. Leave the user's open windows and settings unchanged. For .NET, use the commands from [desktop-client](../desktop-client/SKILL.md). State unverified scenarios separately.
