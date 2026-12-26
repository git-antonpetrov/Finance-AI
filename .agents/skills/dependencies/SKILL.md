---
name: dependencies
description: Coordinating direct Python dependencies of Finance AI. Apply when editing requirements.txt, scripts/requirements.txt, images, or importing new libraries.
---

# Dependencies

Find the owner of the import and the dependency list that its Dockerfile copies. Entries for a direct library in the services and in the root requirements.txt must have the same exact version. When adding an import, update the consumer's list and the root. scripts/requirements.txt holds the host release dependencies. Do not add application libraries there.

If chromadb changes, check the package against the image tag in docker-compose.yml. When changing litellm or pydantic, check the metadata requirements of the chosen versions and code compatibility. Do not pin transitive dependencies on separate lines without a specific reason.

Run python -m pytest tests/infra/test_requirements_alignment.py. When a version changes, check installation in a suitable environment and the affected tests. Update only related lists.
