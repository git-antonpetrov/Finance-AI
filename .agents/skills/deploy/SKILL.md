---
name: deploy
description: Releasing Finance AI to a VPS. Apply when changing bootstrap, LUKS, deploy_prod.sh, deploy_prod.py, the release workflow, or docs/deploy.
---

# VPS release

The process document is docs/deploy/vps.md. Check it against the bootstrap_host.sh, setup_volumes.sh, unlock_volumes.sh, deploy_prod.sh, and deploy_prod.py scripts and .github/workflows/cd.yml.

Disk preparation is a separate interactive root step. It configures LUKS2 aes-xts with a 512-bit key, moves the Docker data-root to the encrypted volume, and prepares /opt/finance-ai. After a reboot the volume is opened with unlock_volumes.sh. The passphrase is not saved. Docker starts after unlocking.

The regular release checks that the repository and Docker are on the same open LUKS volume, prepares the environment, checks the GCP file mode, and starts Compose. Availability of the required services and /health is checked inside the perimeter. An unready healthcheck results in a non-zero exit. The GitHub workflow updates /opt/finance-ai and starts the release; the repository token is stored on the server.

The connectors, web, and tools profiles are started separately. To check a change, use syntax parsing, orchestrator tests, and a documentation cross-check. Actions on the VPS are performed only under a separate task.
