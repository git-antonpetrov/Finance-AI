#!/usr/bin/env bash
# Принимает от ограниченного SSH-ключа только проверенный коммит main.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin GIT_TERMINAL_PROMPT=0

revision=${SSH_ORIGINAL_COMMAND:-}
if [[ "$revision" == "probe" ]]; then
    printf '%s\n' 'VPS deploy key is restricted'
    exit 0
fi
if [[ ! "$revision" =~ ^[a-f0-9]{40}$ ]]; then
    echo 'Ожидается полный SHA коммита main.' >&2
    exit 64
fi

repository=git-antonpetrov/Finance-AI
project=$(realpath /opt/finance-ai)
cd "$project"
owner=$(stat -c '%U' "$project")
[[ "$owner" != root && "$owner" != UNKNOWN ]]
git_site() { runuser -u "$owner" -- git -C "$project" "$@"; }

# Возвращает успех для секретов и служебных путей, которые выпуск не открывает.
is_protected_release_path() {
    local candidate=${1#./}
    case "$candidate" in
        .env|.secrets|.secrets/*|data|data/*|.monitoring|.monitoring/*|.venv|.venv/*|.git|.git/*)
            return 0
            ;;
    esac
    return 1
}

# umask 077 оставляет секреты и временные файлы выпуска закрытыми. Git на Linux
# создаёт рабочие файлы с учётом umask, поэтому после checkout режим 100644
# становится 600. Тогда контейнер не читает bind-mount, а служба мониторинга
# без CAP_DAC_OVERRIDE не открывает collect_metrics.py. Режимы возвращаются
# по индексу git, без обхода неотслеживаемых секретов.
restore_tracked_file_modes() {
    local listing record mode path target parent
    local -A directories=()

    listing=$(mktemp "$stage/tracked-modes.XXXXXXXX")
    git_site ls-files -s -z >"$listing"
    while IFS= read -r -d '' record || [[ -n "$record" ]]; do
        [[ -n "$record" ]] || continue
        mode=${record%% *}
        path=${record#*$'\t'}
        [[ "$path" != "$record" && -n "$path" ]] || continue
        case "$path" in
            /*|*../*|../*|*/..) continue ;;
        esac
        is_protected_release_path "$path" && continue
        target="$project/$path"
        case "$mode" in
            100644)
                if [[ -f "$target" && ! -L "$target" ]]; then
                    chmod 0644 -- "$target"
                fi
                ;;
            100755)
                if [[ -f "$target" && ! -L "$target" ]]; then
                    chmod 0755 -- "$target"
                fi
                ;;
            *)
                continue
                ;;
        esac
        parent=$(dirname -- "$path")
        while true; do
            if is_protected_release_path "$parent"; then
                break
            fi
            directories["$parent"]=1
            [[ "$parent" == "." ]] && break
            parent=$(dirname -- "$parent")
        done
    done <"$listing"
    rm -f -- "$listing"

    if ((${#directories[@]} > 0)); then
        for parent in "${!directories[@]}"; do
            if [[ "$parent" == "." ]]; then
                target="$project"
            else
                target="$project/$parent"
            fi
            if [[ -d "$target" && ! -L "$target" ]]; then
                chmod a+rX -- "$target"
            fi
        done
    fi

    if [[ -f "$project/.env" && ! -L "$project/.env" ]]; then
        chmod 600 -- "$project/.env"
    fi
}

test -x .venv/bin/python
test -f .env
test ! -L .env
test "$(git_site branch --show-current)" = main
test -z "$(git_site status --porcelain)"
volume=$(dirname "$project")
exec 7>"$volume/.release-deploy.lock"
flock -n 7

git_site -c credential.helper= fetch --no-tags "https://github.com/$repository.git" refs/heads/main:refs/remotes/origin/main
test "$(git_site rev-parse refs/remotes/origin/main)" = "$revision"
old=$(git_site rev-parse HEAD)
git_site merge-base --is-ancestor "$old" "$revision"

# Ключ не может обойти проверку CI даже при прямом вызове по SSH.
curl --fail --silent --show-error --retry 2 --max-time 12 \
    "https://api.github.com/repos/$repository/actions/workflows/ci.yml/runs?branch=main&event=push&head_sha=$revision&per_page=1" |
    python3 -c 'import json, sys
runs = json.load(sys.stdin)["workflow_runs"]
ok = bool(runs) and all(runs[0].get(key) == value for key, value in {
    "head_sha": sys.argv[1], "head_branch": "main", "event": "push",
    "status": "completed", "conclusion": "success",
}.items())
if not ok:
    sys.exit("CI не подтверждён для запрошенного коммита")' "$revision"

# Копия .env и чистый контекст сборки остаются только на томе проекта.
mount_source=$(findmnt -n -o SOURCE --target "$project")
docker_root=$(docker info --format '{{.DockerRootDir}}')
test "$mount_source" = "$(findmnt -n -o SOURCE --target "$docker_root")"
mapper=$(basename "$mount_source")
[[ "$mount_source" == /dev/mapper/* && "$(cryptsetup status "$mapper")" == *"is active"* ]] || {
    echo 'Проект и Docker должны находиться на открытом LUKS-томе.' >&2
    exit 1
}
stage=$(mktemp -d "$volume/github-deploy.XXXXXXXX")
# Удаляет только собственный эфемерный каталог выпуска. Изменённый env.before
# сохраняет рядом с томом, если рабочий .env уже отличается от копии.
preserve_changed_env_before() {
    if [[ -f "$stage/env.before" && -f "$project/.env" ]] && ! cmp -s "$stage/env.before" "$project/.env"; then
        local backup="$volume/github-deploy-env.before"
        cp --preserve=mode,ownership -- "$stage/env.before" "$backup"
        chmod 600 -- "$backup"
        printf 'Сохранена копия .env: %s\n' "$backup"
        return 0
    fi
    return 1
}
cleanup_ephemeral_stage() {
    local status=$?
    trap - EXIT
    if [[ -n "${stage:-}" && -d "$stage" ]]; then
        preserve_changed_env_before || true
        rm -rf -- "$stage"
    fi
    exit "$status"
}
trap cleanup_ephemeral_stage EXIT
mkdir "$stage/source"
git_site archive "$revision" | (umask 022; tar -xf - -C "$stage/source")
cp --preserve=mode,ownership -- .env "$stage/env.before"
chmod 600 "$stage/env.before"

# Проверяет тип хранилища и выбирает профили по правилам проверенной ревизии.
unset USER_API_ENABLED AGENT_RUNTIME_ISSUER_KEY AGENT_RUNTIME_PROOF_KEY AGENT_RUNTIME_CONNECTOR_KEY
profiles=$(.venv/bin/python -I -c 'import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from deploy_prod import release_profiles, _read_docker_storage_root
if _read_docker_storage_root("docker") != sys.argv[2]:
    sys.exit("Изменился каталог Docker")
print(",".join(release_profiles(Path(".env"))))' "$stage/source/scripts/deploy" "$docker_root")
export COMPOSE_PROFILES="$profiles"
live=(docker compose --env-file "$project/.env" -f "$project/docker-compose.yml")
IFS=, read -ra selected <<<"$profiles"
for profile in "${selected[@]}"; do
    live+=(--profile "$profile")
done
name=$("${live[@]}" config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')
candidate=(docker compose --env-file "$project/.env" --project-directory "$stage/source" -p "$name"
    -f "$stage/source/docker-compose.yml")
for profile in "${selected[@]}"; do
    candidate+=(--profile "$profile")
done
"${candidate[@]}" config --format json | .venv/bin/python -I -c 'import json, subprocess, sys
from pathlib import Path
stage, revision, profiles, *live = sys.argv[1:]
sys.path.insert(0, str(Path(stage, "source/scripts/deploy")))
from deploy_prod import ONE_SHOTS, release_services
compose = json.load(sys.stdin)
previous = json.loads(subprocess.check_output([*live, "config", "--format", "json"]))
selected = profiles.split(",") if profiles else []
services = release_services(compose, selected)
if services != release_services(previous, selected):
    sys.exit("Изменён состав сервисов. Требуется ручной выпуск.")
active = subprocess.check_output(["docker", "ps", "--filter", "label=com.docker.compose.project=" + compose["name"],
    "--format", "{{.Label \"com.docker.compose.service\"}}"], text=True).splitlines()
if set(active) - set(services) or (set(services) - ONE_SHOTS) - set(active):
    sys.exit("Состав работающих сервисов отличается от .env. Требуется ручной выпуск.")
rows, override = [], {}
for name in services:
    service = compose["services"][name]
    old = previous["services"][name]
    if ("build" in old) != ("build" in service) or old.get("image") != service.get("image"):
        sys.exit("Изменён источник образа. Требуется ручной выпуск.")
    if "build" not in service:
        container = subprocess.check_output([*live, "ps", "--all", "--quiet", name], text=True).strip()
        if not container or len(container.split()) != 1:
            sys.exit(f"Нет контейнера {name} для отката. Требуется ручной выпуск.")
        previous_id = subprocess.check_output(["docker", "inspect", "--format", "{{.Image}}", container])
        tag_id = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", service["image"]])
        if previous_id != tag_id:
            sys.exit(f"Тег {name} не соответствует работающему образу. Требуется ручной выпуск.")
        continue
    base = compose["name"] + "-" + name
    candidate = f"{base}:vps-{revision[:12]}"
    override[name] = {"image": candidate, "build": {"labels": {"org.opencontainers.image.revision": revision}}}
    rows.append((name, service.get("image", base), candidate, f"{base}:previous-vps-deploy"))
if not rows:
    sys.exit("Не найдены собираемые сервисы Compose")
Path(stage, "services").write_text("".join(name + "\n" for name in services))
Path(stage, "images.tsv").write_text("".join("\t".join(row) + "\n" for row in rows))
Path(stage, "release.json").write_text(json.dumps({"services": override}))' "$stage" "$revision" "$profiles" "${live[@]}"

# Не меняет ни одного тега, пока не найдены все предыдущие контейнеры.
declare -A previous_images=()
while read -r service; do
    container=$("${live[@]}" ps --all --quiet "$service")
    if [[ -z "$container" || "$container" == *$'\n'* ]]; then
        echo "Нет единственного контейнера $service для отката. Выполните ручной выпуск." >&2
        exit 1
    fi
    previous_images[$service]=$(docker inspect --format '{{.Image}}' "$container")
    test -n "${previous_images[$service]}"
done < "$stage/services"

services=()
while IFS=$'\t' read -r service target image backup; do
    services+=("$service")
    docker image tag "${previous_images[$service]}" "$backup"
done < "$stage/images.tsv"
"${candidate[@]}" -f "$stage/release.json" build "${services[@]}"

# Восстанавливает проект и теги до повторного запуска с исходными профилями.
rollback() {
    local status=$?
    trap - EXIT
    echo 'Не удалось завершить выпуск. Возвращаю предыдущую ревизию и образы.' >&2
    while IFS=$'\t' read -r service target image backup; do
        docker image tag "$backup" "$target" || exit 1
    done < "$stage/images.tsv"
    if [[ "$(git_site rev-parse HEAD)" == "$revision" && "$old" != "$revision" ]]; then
        git_site reset --keep "$old" || exit 1
    fi
    test "$(git_site rev-parse HEAD)" = "$old" || exit 1
    cp --preserve=mode,ownership -- "$stage/env.before" .env || exit 1
    restore_tracked_file_modes
    "${live[@]}" up -d --no-build --pull never
    if [[ -n "${stage:-}" && -d "$stage" ]]; then
        preserve_changed_env_before || true
        rm -rf -- "$stage"
    fi
    exit "$status"
}

test "$(git_site rev-parse HEAD)" = "$old"
test -z "$(git_site status --porcelain)"
cmp -s "$stage/env.before" .env
trap rollback EXIT
git_site merge --ff-only "$revision"
restore_tracked_file_modes
while IFS=$'\t' read -r service target image backup; do
    docker image tag "$image" "$target"
done < "$stage/images.tsv"
.venv/bin/python scripts/deploy/deploy_prod.py --skip-build --timeout 260

for service in "${services[@]}"; do
    container=$("${live[@]}" ps --all --quiet "$service")
    image=$(docker inspect --format '{{.Image}}' "$container")
    test -n "$image"
    test "$image" = "$(docker image inspect --format '{{.Id}}' "$name-$service:vps-${revision:0:12}")"
    test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "$revision"
    printf 'Проверен образ %s: %s\n' "$service" "$revision"
done
test "$(git_site rev-parse HEAD)" = "$revision"
test -z "$(git_site status --porcelain)"
trap - EXIT
if ! systemctl start "financial-monitoring@${name}.service"; then
    echo 'Предупреждение: не удалось запустить службу мониторинга. Выпуск не откатывается.' >&2
fi
if cmp -s "$stage/env.before" .env; then
    echo 'Рабочий .env не изменился.'
fi
preserve_changed_env_before || true
rm -rf -- "$stage"
printf 'VPS_DEPLOYED_SHA=%s\n' "$revision"
