---
name: pki-and-tls
description: Certificate issuance and TLS clients of Finance AI. Apply when editing src/pki, certificate volumes, Caddy, or PostgreSQL, Redis, or MinIO connections.
---

# PKI and TLS

Check src/pki/bootstrap_pki.py, the mounts in docker-compose.yml, the TLS clients, and parts I and II of docs/security/pki.md. Part III describes the target hardware model. root-ca issues the materials and exits. The root key is encrypted with ROOT_CA_PASSPHRASE. Current validity periods are checked against the issuer configuration.

Trace the issuance, export, mounting, and reading of every changed private key. The public ca_public contains no private keys. The administrator client key is isolated in admin_client_certs. JWT stays in admin_certs, and caddy-app has a separate edge_certs. caddy_internal_certs is dedicated to caddy-rag, and rag_api_certs to rag-api. Knowledge base search certificates are placed in agent_runtime_rag_certs. SSL_CERT_FILE for platform clients points to the platform's ca.crt.

For a client, check the trusted CA, the server name, the absence of a fallback to a plaintext connection, and the error profiles. Do not reissue valid certificates without a rotation task. FORCE_REGENERATE may replace issued materials. Handle the host certs/ according to the release rules and do not move production keys into the working tree.
