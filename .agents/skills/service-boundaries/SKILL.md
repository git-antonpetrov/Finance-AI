---
name: service-boundaries
description: Code placement and contracts between Finance AI services. Apply when adding an import, moving a module, or changing an inter-service interface.
---

# Service boundaries

Start with docs/architecture/src.md, the container entrypoint, and the actual calling code. `src/admin/servers`, `src/admin/client`, `src/agent_runtime`, `src/connectors`, and `src/pki` do not import each other's internal modules. Preserve the agreements on HTTP, Redis, and certificate volumes. PostgreSQL scripts are in src/infra/storage/postgres. app-server and rag-api use the separate admin_app and rag_api_app roles. Workers use document_app and vector_app. The core stores state in PostgreSQL (runtime_db, role runtime_app) over runtime_pg_net.

Place shared helpers that know nothing about the application domain in src/common. Check that they are available in all Docker images that import them. A service secret or private key is not read from a neighboring service's tree.

Public routes to app-server are described in src/infra/caddy/Caddyfile.app, and internal routes to rag-api in src/infra/caddy/Caddyfile.rag. The outbound TLS gateway to Vertex AI is in src/infra/vertex_egress (the main Compose stack), and the tavily-driver web search driver is in src/connectors (the web profile together with connectors). When changing an inter-service contract, check the client, the server, the location of secrets, the tests, and the corresponding documentation section.
