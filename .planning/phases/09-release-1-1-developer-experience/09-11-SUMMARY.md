---
phase: 09-release-1-1-developer-experience
plan: 11
subsystem: DX measurement (startup, image size, idle memory)
tags: [dx, performance, ci, docs]
requires:
  - "09-10 (scripts/anvilid-ci-start.sh, dx.yml image job, anvilid:ci)"
provides:
  - "scripts/measure-dx.sh IMAGE [IDLE_SECONDS=10] [RUNS=3] -> one JSON object"
  - "dx.yml job `measure`: measure-dx artifact + step-summary table"
  - "docs/performance.md: method + recorded local run (raw JSON)"
affects: [09-20]
tech-stack:
  added: []
  patterns:
    - "Memory from host /proc/<pid>/status, else a pid-namespace helper container (alpine pinned by digest) under Docker Desktop; rss_source records which"
    - "Startup timed around scripts/anvilid-ci-start.sh (same start path as the Action), nanosecond clock, median of RUNS"
key-files:
  created:
    - scripts/measure-dx.sh
    - docs/performance.md
  modified:
    - .github/workflows/dx.yml
    - scripts/anvilid-ci-start.sh
    - docs/SUMMARY.md
key-decisions:
  - "Idle memory falls back to a helper container sharing the container's PID namespace when host /proc has no entry (Docker Desktop VM); same kernel counters"
  - "Start script readiness poll 0.5 s -> 0.1 s so the start-to-ready time is not quantized to 500 ms"
  - "measure job reports, does not gate; the 100 MiB idle limit stays in measure-idle.sh / load test"
  - "Published numbers labelled as a local Docker Desktop/WSL2 run, not CI"
metrics:
  duration: 12min
  completed: 2026-12-10
---

# Phase 9 Plan 11: Startup, image size and idle memory measurement Summary

`scripts/measure-dx.sh` measures image size, median start-to-ready time (zero-config and seeded)
and idle VmRSS/VmHWM and prints one JSON object. The `dx` workflow's `measure` job publishes that
JSON as an artifact and as a step-summary table, and `docs/performance.md` publishes one recorded
local run (DX-07).

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | measure-dx.sh and the dx.yml measure job | 46a7362 |
| 2 | docs/performance.md with recorded numbers | 68f346a |

## Recorded run (local: Docker Desktop on WSL2, 12 CPUs; not CI)

`scripts/measure-dx.sh anvilid:ci 10 3`:

```json
{
  "image": "anvilid:ci",
  "image_id": "sha256:f5e5e2d2b18f9ee27ed81c830ea58426132d5e27f4122316c40f23d35293e3d2",
  "image_size_bytes": 46322278,
  "startup_ms": { "zero_config": 556, "seeded": 574 },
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

## Verification

- Task 1 automated verify passed (`measure-dx.sh anvilid:ci 5 1` produced valid JSON, and dx.yml
  has a `measure` job).
- shellcheck (koalaman/shellcheck:stable) is clean on measure-dx.sh and anvilid-ci-start.sh.
  actionlint 1.7.12 is clean on dx.yml.
- The step-summary Python was replayed locally against the script's JSON and rendered the table
  correctly.
- Task 2 verify passed: mdbook built from a copy without docs/research, check-docs-site.sh is green,
  and performance.html is in the built site.
- No leftover `anvilid:ci` containers. The tool images pulled for linting were removed.
- **CI only:** the `measure` job on ubuntu-24.04 (artifact upload, `$GITHUB_STEP_SUMMARY`, and
  probably `rss_source: host-proc` there).

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] Host /proc has no entry for container pids under Docker Desktop**
- **Found during:** Task 1
- **Issue:** `docker inspect .State.Pid` is a PID inside the Docker Desktop VM, so the host has no
  `/proc/<pid>/status` for it. The technique the plan asked for cannot work locally.
- **Fix:** When host /proc is unreadable, the script reads `/proc/1/status` from a helper container
  run with `--pid container:<cid>` (alpine 3.24.4, pinned by digest). The `rss_source` field in the
  JSON records which method was used.
- **Files modified:** scripts/measure-dx.sh
- **Commit:** 46a7362

**2. [Rule 1 - Bug] Readiness poll interval quantized the startup timing**
- **Found during:** Task 1
- **Issue:** anvilid-ci-start.sh slept 0.5 s between readiness probes, so a start-to-ready time
  measured around it could only land on roughly 500 ms steps.
- **Fix:** The poll interval is now 0.1 s. The change is one line in the shared start script, and
  the Action behaves the same apart from becoming ready sooner.
- **Files modified:** scripts/anvilid-ci-start.sh
- **Commit:** 46a7362

### Other notes

- The JSON has more fields than the plan listed: `image_id`, `seeded_idle_*`, `idle_seconds`,
  `rss_source`, `commit` and `docker_*`. The `docker_*` fields describe the daemon's machine, which
  under Docker Desktop is not the host.
- dx.yml now also triggers on changes to `scripts/measure-dx.sh`.
- DX-07 is not ticked (09-20 does that).

## Self-Check: PASSED
