---
name: security-baseline
description: Finance AI perimeter, authentication, and security invariants. Apply when changing Caddy, Compose, JWT, trust boundaries, cryptography, or production settings.
---

# Security baseline

Check the applicable rules against docker-compose.yml, src/infra/caddy/Caddyfile.app and src/infra/caddy/Caddyfile.rag, the implementation of the entry points, and docs/security. Stay fail-closed when a mandatory setting is missing, a signature is wrong, or authentication data is invalid.

- Compose publishes only ports 80 and 443 of the caddy-app service. caddy-rag has no public ports. data_net and pki_net remain internal; application ports and /health are not opened on the host.
- Protected public routes require mTLS require_and_verify. Caddy removes the X-Proxy-Secret sent by the client and sets the internal value itself. The caddy-app and app-server pair uses PROXY_APP_SECRET, while caddy-rag and rag-api use a separate PROXY_RAG_SECRET. Applications reject an empty or foreign secret.
- PostgreSQL keeps chain and server name verification, Redis uses only TLS, and the MinIO client uses HTTPS. Certificates and private keys are placed according to their purpose as defined in pki-and-tls.
- Production STRICT_SECURITY is not weakened by test bridges, a fallback secret, debug mode, or built-in credentials.
- Intel SGX is not connected yet. X-Enclave-Signature is verified in software with a public key. The enclave private key is not placed in the API.

To verify, go through the configuration, the receiving code, and the corresponding protective tests. Use pki-and-tls for certificates and secrets for handling credentials.
