---
name: local-run
description: Local launch and safe verification of the Finance AI Docker Compose stack. Apply on a developer machine with training data.
---

# Local launch

Use docs/deploy/local.md. Create the configuration from .env.example if there is no local .env yet. scripts/deploy/setup_env.py is intended for preparing values. Do not replace an existing environment for the sake of a check. If Compose needs to be checked, use docker compose config --quiet so that expanded variables are not printed.

From the root, run docker compose up -d --build when a live stack is needed. Check docker compose ps and the logs of a specific service, following the secrets rules. The /health check is performed inside each of the caddy-app and caddy-rag containers. The GCP key in data/gcp-service-account.json is needed for calls to Vertex. The vertex-egress outbound gateway runs in the main stack, while tavily-driver runs separately in the web profile together with connectors.

To check storage, use python tests/smoke/smoke_storage.py; for diagnostic pgAdmin, docker compose --profile tools up -d pgadmin. To stop, use docker compose down. Local mode uses training data. Production release and volume deletion scripts are not part of verification.
