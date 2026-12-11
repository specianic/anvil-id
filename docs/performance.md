# Startup time, image size and idle memory

This page reports three numbers for the AnvilID container image:

- how large the image is
- how long a container takes from start until it answers `/health/ready`
- how much memory an idle instance uses

Every number here comes from a recorded run of
[`scripts/measure-dx.sh`](https://github.com/specianic/anvil-id/blob/main/scripts/measure-dx.sh).
The page contains no estimates. The numbers depend on the machine, so treat them as one data point
rather than a guarantee.

## What is measured, and how

`scripts/measure-dx.sh IMAGE [IDLE_SECONDS=10] [RUNS=3]` prints one JSON object with these values:

| Field | Meaning |
|---|---|
| `image_size_bytes` | `docker image inspect -f '{{.Size}}'` of the image |
| `startup_ms.zero_config` | Wall time from starting the container to the first `200` from `GET /health/ready`, median of `RUNS` runs. Nothing is configured: no seed, no mailbox, an empty SQLite database created on start. |
| `startup_ms.seeded` | The same, with [`examples/seed`](https://github.com/specianic/anvil-id/blob/main/examples/seed) applied at startup (generated `EXAMPLE_CLIENT_SECRET`) and the development mailbox on. These are the defaults of the GitHub Action. |
| `idle_rss_kib`, `idle_hwm_kib` | `VmRSS` (resident memory now) and `VmHWM` (peak resident memory) of the `anvilid` process, read `IDLE_SECONDS` after the last zero-config run became ready |
| `seeded_idle_rss_kib`, `seeded_idle_hwm_kib` | The same for the last seeded run |
| `rss_source` | Where the memory figures were read from. `host-proc` means the host's `/proc/<pid>/status`. `pid-namespace` means a helper container that shares the container's PID namespace, used when the Docker daemon runs in a VM (Docker Desktop). Both read the same kernel counters. |
| `kernel`, `cpus`, `docker_*`, `commit`, `measured_at` | The environment the numbers came from |

Each run starts the container through
[`scripts/anvilid-ci-start.sh`](https://github.com/specianic/anvil-id/blob/main/scripts/anvilid-ci-start.sh),
the same start path the GitHub Action uses. The startup time therefore includes `docker run`, the
start script's own checks, and its readiness polling, which runs every 0.1 s. The image is already
local, so pull time is not included. Every container the script starts is removed again.

Run it yourself against a local image:

```sh
just docker-image                       # builds anvilid:ci
scripts/measure-dx.sh anvilid:ci 10 3
```

## In CI

The `measure` job of the `dx` workflow runs `scripts/measure-dx.sh anvilid:ci 10 3` against the
image built in that workflow run. This happens on every change to the image, the scripts or the
examples, and on the weekly schedule. The job uploads the JSON as the `measure-dx` artifact and
adds a table to the run's summary. It only reports the numbers and does not fail on them. The idle
memory limit (below 100 MiB) is enforced separately: by
[`scripts/measure-idle.sh`](https://github.com/specianic/anvil-id/blob/main/scripts/measure-idle.sh)
on every release binary, and by the load test.

Numbers from a GitHub-hosted runner can differ from the local run below, because the runner has a
different CPU, disk and Docker setup.

## Recorded run in CI (1.1.0)

This run is the `measure` job of the `dx` workflow on the 1.1.0 release commit, on a GitHub-hosted
runner.

| | |
|---|---|
| Date | 2026-12-10 (`2026-12-10T23:21:15Z`) |
| Machine | GitHub-hosted runner, Ubuntu 24.04, Docker Engine 28.0.4, kernel `7.0.0-1018-aws`, 4 CPUs, 16 GB |
| Image | `anvilid:ci` built in that workflow run, image id `sha256:ceb340dcf9c4…` |
| Script | `scripts/measure-dx.sh anvilid:ci 10 3` at commit `88b45aa` |

| Measure | Value |
|---|---|
| Image size | 44,753,510 bytes (42.7 MiB) |
| Start to ready, zero-config (median of 3) | 370 ms |
| Start to ready, seeded (median of 3) | 472 ms |
| Idle VmRSS after 10 s, zero-config | 66,564 KiB (65.0 MiB); peak 66,948 KiB |
| Idle VmRSS after 10 s, seeded | 67,872 KiB (66.3 MiB); peak 88,460 KiB |

Raw output:

```json
{
  "image": "anvilid:ci",
  "image_id": "sha256:ceb340dcf9c42f1cfff6fce1167ce8f0b7926c90064d01a9c5be203397de8f4a",
  "image_size_bytes": 44753510,
  "startup_ms": {
    "zero_config": 370,
    "seeded": 472
  },
  "idle_rss_kib": 66564,
  "idle_hwm_kib": 66948,
  "seeded_idle_rss_kib": 67872,
  "seeded_idle_hwm_kib": 88460,
  "idle_seconds": 10,
  "rss_source": "host-proc",
  "runs": 3,
  "measured_at": "2026-12-10T23:21:15Z",
  "commit": "88b45aa",
  "docker_server": "28.0.4",
  "docker_os": "Ubuntu 24.04.5 LTS",
  "docker_cpus": 4,
  "docker_mem_bytes": 16464265216,
  "kernel": "7.0.0-1018-aws",
  "cpus": 4
}
```

## Recorded run (local)

This run was local, not on a CI runner. It used Docker Desktop on WSL2, which has more CPUs and
memory than a hosted runner, and the daemon runs inside the Docker Desktop VM.

| | |
|---|---|
| Date | 2026-12-10 (`2026-12-10T20:06:51Z`) |
| Machine | Local workstation, Windows with WSL2, Docker Desktop (Docker Engine 29.1.3), kernel `6.6.87.2-microsoft-standard-WSL2`, 12 CPUs available to Docker |
| Image | `anvilid:ci`, built locally with `just docker-image` on 2026-12-10, image id `sha256:f5e5e2d2b18f…` |
| Script | `scripts/measure-dx.sh anvilid:ci 10 3` at commit `46a7362` |

| Measure | Value |
|---|---|
| Image size | 46,322,278 bytes (44.2 MiB) |
| Start to ready, zero-config (median of 3: 548, 556, 558 ms) | 556 ms |
| Start to ready, seeded (median of 3: 569, 574, 575 ms) | 574 ms |
| Idle VmRSS after 10 s, zero-config | 64,636 KiB (63.1 MiB); peak 64,788 KiB |
| Idle VmRSS after 10 s, seeded | 62,744 KiB (61.3 MiB); peak 84,820 KiB |

The seeded instance's peak (`VmHWM`) is higher than its idle value. Applying the seed uses memory
for a moment, and that memory is released again once the instance is idle.

Raw output:

```json
{
  "image": "anvilid:ci",
  "image_id": "sha256:f5e5e2d2b18f9ee27ed81c830ea58426132d5e27f4122316c40f23d35293e3d2",
  "image_size_bytes": 46322278,
  "startup_ms": {
    "zero_config": 556,
    "seeded": 574
  },
  "idle_rss_kib": 64636,
  "idle_hwm_kib": 64788,
  "seeded_idle_rss_kib": 62744,
  "seeded_idle_hwm_kib": 84820,
  "idle_seconds": 10,
  "rss_source": "pid-namespace",
  "runs": 3,
  "measured_at": "2026-12-10T20:06:51Z",
  "commit": "46a7362",
  "docker_server": "29.1.3",
  "docker_os": "Docker Desktop",
  "docker_cpus": 12,
  "docker_mem_bytes": 50515329024,
  "kernel": "6.6.87.2-microsoft-standard-WSL2",
  "cpus": 12
}
```
