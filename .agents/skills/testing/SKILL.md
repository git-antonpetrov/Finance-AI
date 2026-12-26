---
name: testing
description: Selecting, writing, and running Finance AI checks. Apply when changing behavior, reviewing, editing tests and pytest.ini, investigating a defect, or checking the frontend.
---

# Project checks

The basis is the [personal test-writer skill from AI Workspace](https://github.com/git-antonpetrov/AI-Workspace/blob/main/skills/code-skills/test-writer/SKILL.md). Choose the depth of checks by risk, and check commands and write boundaries against [AGENTS.md](../../../AGENTS.md).

## What to cover

1. Establish the expected behavior, the regular entry point, and the affected consumers. Check the existing tests, fixtures, and CI. Determine which failures and compatibility conditions matter.
2. Choose the check to fit the risk. A unit test covers local logic. An integration test checks a transaction, serialization, or a service boundary. A contract test checks compatibility of inputs, responses, and access rights. An end-to-end test checks an important user scenario. A build and a smoke check confirm that the changed area builds and starts in the tested environment.
3. Update a test if its contract has changed. For a reproducible defect, add a targeted regression test if there is none yet. When possible, confirm that the test reproduces the required failure before the fix and passes after it.
4. Check the observable result through the usual entry point. Use clear scenarios, precise assertions, parameterization, and existing fixtures. Isolate external dependencies. If a test claims to check a real integration, use that integration in the test environment and mark the boundaries of the simulation.

Check the applicable successful, rejected, boundary, and failure scenarios. For money these may be a repeated request, a parameter conflict, insufficient funds, concurrency, partial failure, and compensation. For cryptography, check that correct material is accepted and incorrect material is rejected. For a migration, check the applicable cases of an empty and an existing database, constraints, and recovery. When security changes, assess access boundaries and protective tests. When a performance regression is suspected, separate measurements from assumptions. Coverage percentage helps find gaps. A test's value is determined by the regression it detects.

## Environment and running

- From the root, run `python -m pytest tests/file_name.py` for a targeted run and `python -m pytest` for the full one. Use the project environment. Starlette `TestClient` requires the `httpx2` package (pinned in CI in the `TEST_HTTPX2` variable); the runtime needs `TEST_POSTGRES_DSN` of a disposable local PostgreSQL 15 (database `postgres`). See `docs/architecture/storage.md` and `.github/workflows/ci.yml`. CI uses Python 3.11. `pytest.ini` sets the warning mode and cache. Eliminate new warnings or justify an exception separately.
- For the Avalonia shell, run `dotnet build src/admin/client/frontend/desktop/FinancialAdmin.csproj -c Release` and `dotnet test tests/desktop/FinancialAdmin.Tests.csproj -c Release`. Also check transport changes with the built Python sidecar.
- Use temporary directories, fictitious data, and test services. Set `FINANCE_AI_ALLOW_TEST_BRIDGES` only inside isolated tests. Production credentials and services are not used. Remove leftover resources after a test, including when it fails.
- Control time, randomness, order, and parallelism where they change the result. For synchronization, wait for a condition with a time limit. In case of flakiness, find the source of the failure and distinguish a product defect, a test problem, and an environment limitation.

Start with targeted checks and widen the run according to risk and the QA scenario. After a fix, repeat the affected checks. In the report, state the verified contract, the command, the result, the confirmed defects, and important limitations. Record a successful result only when it was actually obtained.
