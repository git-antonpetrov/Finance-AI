---
name: mobile-client
description: "Use for future Finance AI .NET MAUI mobile client tasks, device lifecycle and mobile API integration."
---

# Mobile user client

Scope the assigned .NET MAUI project, supported target frameworks and devices before implementation. If absent, report that fact. Create scaffolding only on an explicit implementation assignment. Keep the Avalonia admin client and its sidecar separate.

Read [interface design](../interface-design/SKILL.md) and the [user API contract](../../../docs/architecture/user-server.md).

Use the public Caddy device mTLS entry point under `/user/v1/*`. Preserve certificate verification, session scope and server-side authorization. Never connect directly to internal services. For routes requiring `X-Request-ID`, retain the original ID and body for retries of the same request. Reconcile uncertain outcomes before repeating an action. Use platform-protected storage and the project security, PKI and secrets rules.

Derive build commands from the actual project and installed workloads. Run relevant tests and verify navigation, text scaling, keyboard overlap, device rotation, interrupted requests and recovery on available target devices or emulators with synthetic data. Report missing targets and distinguish source inspection from device results.
