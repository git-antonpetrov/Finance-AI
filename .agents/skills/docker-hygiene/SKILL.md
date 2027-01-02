---
name: docker-hygiene
description: "Apply during and after large multi-step tasks, local Docker tests and smoke runs, or whenever host disk space runs low."
---

# Docker hygiene

## Every worker and subagent

Track disposable resources by run label or exact ID. Before finishing, even after a failed run, remove your own test containers (use `docker run --rm` or `docker rm -f <id>`), then temporary networks (`docker network rm <name>`) and ephemeral volumes (`docker volume rm <name>`). Verify removal and report any leftovers. Never remove unrelated user resources, including stopped containers and their data.

## Manager or dev-lead

1. Confirm the local Docker context. Coordinate with parallel workers to pause new runs and confirm builds have finished. Once `docker ps` shows no active project test or build containers, check `docker system df` and free space on the host drive that stores Docker data (`Get-PSDrive -PSProvider FileSystem` on Windows or `df -h` on Linux).
2. Check `docker ps -a`, `docker volume ls` and `docker image ls -a`. Verify ownership against run records and labels. Preserve shared resources, persistent data and base or test images needed later in the run. Skip anything uncertain.
3. If space is needed, remove only verified stale one-off project test or smoke images with `docker image rm <tag-or-id>`. Treat `faa-*`, `finance-*` and `<none>` as search hints only. Check all tags and container references first.
4. Use `docker volume prune -f` only when every unused anonymous volume on the daemon is disposable and belongs to this task. Otherwise remove verified volumes individually. Use `docker builder prune --all -f` only on an idle, dedicated project builder whose unused cache can be discarded. Skip broad cleanup if other workers can create resources concurrently.
5. Never run a blind `docker system prune -a --volumes`. Never use it while parallel agents are active or before checking for unrelated user workloads. Recheck Docker usage and host free space after cleanup.

## Windows with WSL2

Only after Docker work has explicitly paused or finished and `docker ps` shows zero running containers across all projects, remind the user about compaction of `docker_data.vhdx` or schedule a reminder. Do not stop Docker or WSL or compact the disk as part of routine cleanup.
