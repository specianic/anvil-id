#!/usr/bin/env bash
# scripts/measure-dx.sh IMAGE [IDLE_SECONDS=10] [RUNS=3]: image size, startup time and idle memory.
#
# Measures, for a local image:
#   - image_size_bytes: `docker image inspect -f '{{.Size}}'`
#   - startup_ms.zero_config / startup_ms.seeded: wall time from starting the container to the
#     first 200 from /health/ready, median of RUNS runs. Each run starts the container through
#     scripts/anvilid-ci-start.sh (the same start path as the GitHub Action), so the time includes
#     `docker run` and the start script's own checks; the image is already local (no pull).
#     zero_config: no seed, no dev mailbox. seeded: examples/seed with a generated
#     EXAMPLE_CLIENT_SECRET and the dev mailbox on (the Action defaults).
#   - idle_rss_kib / idle_hwm_kib: VmRSS / VmHWM of the anvilid process IDLE_SECONDS after the last
#     zero-config run became ready (seeded_idle_rss_kib / seeded_idle_hwm_kib: same for the last
#     seeded run). Read from the host's /proc/<pid>/status (pid from `docker inspect`); where the
#     Docker daemon runs in a VM (Docker Desktop) the host has no such /proc entry, and the file is
#     read from a helper container that shares the container's PID namespace instead
#     (rss_source: "host-proc" or "pid-namespace").
#
# Output: one JSON object on stdout; progress on stderr. Every container it starts is removed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
START="$ROOT/scripts/anvilid-ci-start.sh"
SEED_DIR="$ROOT/examples/seed"
# Helper for the pid-namespace fallback (alpine 3.24.4, pinned by digest).
HELPER_IMAGE="alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"

log() { echo "measure-dx: $*" >&2; }
die() {
    log "error: $*"
    exit 1
}

if [[ $# -lt 1 || $# -gt 3 ]]; then
    echo "usage: $0 IMAGE [IDLE_SECONDS=10] [RUNS=3]" >&2
    exit 2
fi
IMAGE=$1
IDLE_SECONDS=${2:-10}
RUNS=${3:-3}
[[ "$IDLE_SECONDS" =~ ^[0-9]+$ ]] || die "IDLE_SECONDS must be a whole number, got '$IDLE_SECONDS'"
[[ "$RUNS" =~ ^[1-9][0-9]*$ ]] || die "RUNS must be a positive whole number, got '$RUNS'"
for cmd in docker curl python3 openssl; do
    command -v "$cmd" >/dev/null || die "$cmd is not installed"
done
docker image inspect "$IMAGE" >/dev/null 2>&1 || die "image $IMAGE is not available locally"

# Start every run from the same environment: no stray ANVILID_* settings forwarded into the
# container by the start script.
while IFS= read -r name; do
    unset "$name"
done < <(compgen -e | grep '^ANVILID_' || true)

CONTAINERS=()
cleanup() {
    local c
    for c in "${CONTAINERS[@]}"; do
        docker rm -f "$c" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}
now_ns() { date +%s%N; }

# status_source CID: where the container's /proc/<pid>/status is readable from.
status_source() {
    local pid
    pid=$(docker inspect -f '{{.State.Pid}}' "$1")
    if [[ "$pid" =~ ^[0-9]+$ && "$pid" != 0 && -r "/proc/$pid/status" ]]; then
        echo "host-proc /proc/$pid/status"
    else
        echo pid-namespace
    fi
}

# read_status CID SOURCE: /proc/<pid>/status of the container's main process.
read_status() {
    case "$2" in
        host-proc*) cat "${2#host-proc }" ;;
        *) docker run --rm --pid "container:$1" "$HELPER_IMAGE" cat /proc/1/status ;;
    esac
}

# start_once MODE: starts one container, prints "<ms> <container-id>".
start_once() {
    local mode=$1 port t0 t1 out cid
    port=$(free_port)
    local -a env=(ANVILID_CI_IMAGE="$IMAGE" ANVILID_CI_PORT="$port")
    if [[ "$mode" == seeded ]]; then
        env+=(ANVILID_CI_SEED="$SEED_DIR" ANVILID_CI_PASS_ENV=EXAMPLE_CLIENT_SECRET
            EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)")
    else
        env+=(ANVILID_CI_DEV_MAILBOX=false)
    fi
    t0=$(now_ns)
    # GITHUB_OUTPUT unset: the start script prints its outputs on stdout.
    out=$(env -u GITHUB_OUTPUT "${env[@]}" "$START") || return 1
    t1=$(now_ns)
    cid=$(sed -n 's/^container-id=//p' <<<"$out")
    [[ -n "$cid" ]] || return 1
    echo "$(((t1 - t0) / 1000000)) $cid"
}

median() { tr ' ' '\n' <<<"$*" | sort -n | awk '{a[NR]=$1} END {if (NR % 2) print a[(NR+1)/2]; else print int((a[NR/2]+a[NR/2+1])/2)}'; }

declare -A STARTUP RSS HWM SRC
for mode in zero_config seeded; do
    times=()
    for ((i = 1; i <= RUNS; i++)); do
        res=$(start_once "$mode") || die "$mode run $i failed to start"
        ms=${res%% *}
        cid=${res#* }
        CONTAINERS+=("$cid")
        times+=("$ms")
        log "$mode run $i/$RUNS: ready after ${ms} ms"
        if ((i == RUNS)); then
            log "$mode: idling ${IDLE_SECONDS}s before sampling memory"
            sleep "$IDLE_SECONDS"
            source=$(status_source "$cid")
            SRC[$mode]=${source%% *}
            status=$(read_status "$cid" "$source")
            RSS[$mode]=$(awk '/^VmRSS:/{print $2}' <<<"$status")
            HWM[$mode]=$(awk '/^VmHWM:/{print $2}' <<<"$status")
            [[ "${RSS[$mode]}" =~ ^[0-9]+$ && "${HWM[$mode]}" =~ ^[0-9]+$ ]] ||
                die "could not read VmRSS/VmHWM of the $mode container"
            log "$mode: idle VmRSS ${RSS[$mode]} KiB, VmHWM ${HWM[$mode]} KiB (${SRC[$mode]})"
        fi
        docker rm -f "$cid" >/dev/null 2>&1 || true
    done
    STARTUP[$mode]=$(median "${times[@]}")
    log "$mode: median ${STARTUP[$mode]} ms over $RUNS run(s) (${times[*]})"
done

SIZE=$(docker image inspect -f '{{.Size}}' "$IMAGE")
IMAGE_ID=$(docker image inspect -f '{{.Id}}' "$IMAGE")
DOCKER_VERSION=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)
# The daemon's machine (a VM under Docker Desktop) next to the host's kernel and CPU count.
DOCKER_OS=$(docker info --format '{{.OperatingSystem}}' 2>/dev/null || echo unknown)
DOCKER_CPUS=$(docker info --format '{{.NCPU}}' 2>/dev/null || echo 0)
DOCKER_MEM=$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)

IMAGE="$IMAGE" IMAGE_ID="$IMAGE_ID" SIZE="$SIZE" RUNS="$RUNS" IDLE_SECONDS="$IDLE_SECONDS" \
    ZC_MS="${STARTUP[zero_config]}" SD_MS="${STARTUP[seeded]}" \
    ZC_RSS="${RSS[zero_config]}" ZC_HWM="${HWM[zero_config]}" \
    SD_RSS="${RSS[seeded]}" SD_HWM="${HWM[seeded]}" RSS_SOURCE="${SRC[zero_config]}" \
    DOCKER_VERSION="$DOCKER_VERSION" DOCKER_OS="$DOCKER_OS" DOCKER_CPUS="$DOCKER_CPUS" \
    DOCKER_MEM="$DOCKER_MEM" COMMIT="$COMMIT" KERNEL="$(uname -r)" CPUS="$(nproc)" \
    python3 -c '
import json, os, datetime
e = os.environ
print(json.dumps({
    "image": e["IMAGE"],
    "image_id": e["IMAGE_ID"],
    "image_size_bytes": int(e["SIZE"]),
    "startup_ms": {"zero_config": int(e["ZC_MS"]), "seeded": int(e["SD_MS"])},
    "idle_rss_kib": int(e["ZC_RSS"]),
    "idle_hwm_kib": int(e["ZC_HWM"]),
    "seeded_idle_rss_kib": int(e["SD_RSS"]),
    "seeded_idle_hwm_kib": int(e["SD_HWM"]),
    "idle_seconds": int(e["IDLE_SECONDS"]),
    "rss_source": e["RSS_SOURCE"],
    "runs": int(e["RUNS"]),
    "measured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "commit": e["COMMIT"],
    "docker_server": e["DOCKER_VERSION"],
    "docker_os": e["DOCKER_OS"],
    "docker_cpus": int(e["DOCKER_CPUS"]),
    "docker_mem_bytes": int(e["DOCKER_MEM"]),
    "kernel": e["KERNEL"],
    "cpus": int(e["CPUS"]),
}, indent=2))
'
