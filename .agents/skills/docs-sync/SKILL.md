---
name: docs-sync
description: Cross-checking Finance AI documentation against code and configuration. Apply when changing interfaces, security, release, launch, environment, or agent scenarios.
---

# Documentation synchronization

Use the docs/README.md table of contents. Check specific commands, parameters, paths, and limitations against their owner in the code. Preserve the distinction between what is implemented and what is planned. Do not move into neighboring sections that are unrelated to the task.

- Networks, ports, protocols — docs/security/network.md.
- PKI, TLS, and data encryption — parts I and II of docs/security/pki.md. Part III describes the target HSM and hardware enclave model.
- VPS and release workflow — docs/deploy/vps.md. Local Compose — docs/deploy/local.md.
- Environment settings — docs/deploy/env.md, .env.example, and the actual reads in the code.
- Service boundaries — docs/architecture/src.md.
- Agent work — AGENTS.md for mandatory rules, docs/development/agents.md for an explanation of scenarios. Check a role description against the configuration of the corresponding environment.

Open changed links and check commands in a suitable environment when appropriate. Use fictitious values in examples.
