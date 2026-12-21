---
gsd_state_version: 1.0
milestone: v0.1
milestone_name: milestone
status: unknown
stopped_at: "09.3-24 at Task 3 checkpoint (owner: push and tag 1.3.0)"
last_updated: "2026-12-21T02:09:29.762Z"
last_activity: "2026-12-19 (Phase 9.2 complete, 1.2.0 released: tag v1.2.0 on 9859159, release run 50467930890; remaining roadmap is owner-gated Phase 8)"
progress:
  total_phases: 13
  completed_phases: 7
  total_plans: 274
  completed_plans: 265
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-11-25)

**Core value:** A standards-correct, secure OIDC provider that anyone can run in two minutes.
**Current focus:** 1.1.1 released 2026-12-11 (Phase 9.1 complete). Remaining roadmap work is owner-gated: Phase 8 (OpenID certification, external review, SAML real-IdP check) and the open owner sign-offs of Phases 4-6.

## Current Position

**Released:** AnvilID 1.0.0 on 2026-11-28 — tag v1.0.0 on 9770bd5 (all 9 workflows green: ci 46193420881,
e2e 46193421018, conformance 46193420993, release-build, saml-interop, docs, deploy, load, fuzz); release workflow
46195739699; GitHub release (not prerelease, 8 assets, latest = v1.0.0); image ghcr.io/specianic/anvil-id:1.0.0 and
:latest same digest sha256:9d0ffa88…e15b, pullable anonymously; docs site https://specianic.github.io/anvil-id/
published (docs run 46199310614, HTTP 200).
**Phase 7:** complete for 1.0.0 (07-24, 07-25, 07-26 moved to Phase 8 by owner decision 2026-11-28).
**Released 1.1.0:** tag v1.1.0 on 88b45aa; release run 48673015405; GitHub release Latest (8 assets); ghcr.io/specianic/anvil-id:1.1.0 == :latest sha256:d89aaca35b54…fd04.
**Released 1.1.1:** tag v1.1.1 on f8d4b1d (all 11 workflows green first); release run 48724319734; GitHub release Latest (8 assets); ghcr.io/specianic/anvil-id:1.1.1 == :latest sha256:a2b2b0cf277c…68aa. Phase 09.1 complete (verification passed 7/7).
**Next:** no autonomous roadmap work left; remaining items are owner-gated.
**Parallel:** Phase 8 "1.x Certified" — owner-gated: OpenID certification, external security review (+ gap plans),
SAML real-IdP checklist (e.g. AWS IAM Identity Center / Okta) and experimental-flag removal.
Later (PRD): 2.0 incl. SAML identity provider, Terraform provider; admin MCP server (owner-deferred).
**Last Activity:** 2026-12-19 (Phase 9.2 complete, 1.2.0 released: tag v1.2.0 on 9859159, release run 50467930890; remaining roadmap is owner-gated Phase 8)

## Performance Metrics

**Velocity:**
- Total plans completed: 0
- Average duration: -
- Total execution time: 0.0 hours

**By Phase:**

| Phase | Plans | Total | Avg/Plan |
|-------|-------|-------|----------|
| - | - | - | - |

**Recent Trend:**
- Last 5 plans: -
- Trend: -

*Updated after each plan completion*
| Phase 01 P01 | 15min | 3 tasks | 28 files |
| Phase 01 P04 | 5min | 2 tasks | 7 files |
| Phase 01 P03 | 4min | 3 tasks | 13 files |
| Phase 01 P02 | 15min | 3 tasks | 3 files |
| Phase 01 P06 | 9min | 2 tasks | 6 files |
| Phase 01 P05 | 4min | 2 tasks | 10 files |
| Phase 01 P07 | 10min | 3 tasks | 9 files |
| Phase 01 P08 | 20min | 2 tasks | 4 files |
| Phase 02 P03 | 10min | 2 tasks | 21 files |
| Phase 02 P04 | 8min | 2 tasks | 12 files |
| Phase 02 P01 | 16min | 3 tasks | 29 files |
| Phase 02 P02 | 31min | 3 tasks | 50 files |
| Phase 02 P11 | 25min | 2 tasks | 6 files |
| Phase 02 P07 | 20min | 2 tasks | 5 files |
| Phase 02 P10 | 20min | 2 tasks | 5 files |
| Phase 02 P08 | 30min | 2 tasks | 5 files |
| Phase 02 P09 | 25min | 2 tasks | 8 files |
| Phase 02 P05 | 30min | 3 tasks | 16 files |
| Phase 02 P06 | 50min | 3 tasks | 16 files |
| Phase 02 P12 | 14min | 3 tasks | 40 files |
| Phase 02 P22 | 25min | 2 tasks | 9 files |
| Phase 02 P14 | 35min | 2 tasks | 11 files |
| Phase 02 P13 | 35min | 2 tasks | 10 files |
| Phase 02 P17 | 30min | 2 tasks | 9 files |
| Phase 02 P16 | 25min | 2 tasks | 11 files |
| Phase 02 P15 | 16min | 2 tasks | 16 files |
| Phase 02 P18 | 45min | 3 tasks | 18 files |
| Phase 02 P20 | 25min | 3 tasks | 15 files |
| Phase 02 P19 | 90min | 2 tasks | 13 files |
| Phase 02 P21 | 80min | 3 tasks | 10 files |
| Phase 03 P03 | 40min | 2 tasks | 37 files |
| Phase 03 P01 | 13min | 3 tasks | 16 files |
| Phase 03 P04 | 55min | 2 tasks | 15 files |
| Phase 03 P02 | 110min | 3 tasks | 74 files |
| Phase 03 P07 | 15min | 2 tasks | 7 files |
| Phase 03 P09 | 15min | 2 tasks | 5 files |
| Phase 03 P05 | 20min | 3 tasks | 18 files |
| Phase 03 P06 | 45min | 3 tasks | 17 files |
| Phase 03 P08 | 45min | 2 tasks | 20 files |
| Phase 03 P11 | 25min | 2 tasks | 10 files |
| Phase 03 P10 | 40min | 2 tasks | 8 files |
| Phase 03 P15 | 55min | 2 tasks | 12 files |
| Phase 03 P13 | 50min | 2 tasks | 11 files |
| Phase 03 P16 | 60min | 3 tasks | 24 files |
| Phase 03 P14 | 55min | 2 tasks | 7 files |
| Phase 03 P12 | 150min | 3 tasks | 16 files |
| Phase 03 P22 | 25min | 2 tasks | 3 files |
| Phase 03 P19 | 75min | 2 tasks | 4 files |
| Phase 03 P30 | 15min | 2 tasks | 5 files |
| Phase 03 P18 | 75min | 2 tasks | 10 files |
| Phase 03 P21 | 50min | 2 tasks | 13 files |
| Phase 03 P17 | 75min | 2 tasks | 11 files |
| Phase 03 P20 | 95min | 2 tasks | 11 files |
| Phase 03 P24 | 25min | 2 tasks | 10 files |
| Phase 03 P23 | 75min | 3 tasks | 16 files |
| Phase 03 P26 | 20min | 2 tasks | 3 files |
| Phase 03 P27 | 35min | 2 tasks | 11 files |
| Phase 03 P28 | 50min | 2 tasks | 6 files |
| Phase 03 P25 | 75min | 2 tasks | 20 files |
| Phase 03 P31 | 15min | 1 tasks | 2 files |
| Phase 03 P33 | 25min | 2 tasks | 17 files |
| Phase 03 P29 | 65min | 3 tasks | 16 files |
| Phase 03 P34 | 40min | 2 tasks | 18 files |
| Phase 04 P03 | 25min | 2 tasks | 8 files |
| Phase 04 P02 | 50min | 3 tasks | 29 files |
| Phase 04 P01 | 31min | 3 tasks | 97 files |
| Phase 04 P10 | 25min | 2 tasks | 4 files |
| Phase 04 P08 | 25min | 1 tasks | 3 files |
| Phase 04 P09 | 25min | 1 tasks | 1 files |
| Phase 04 P07 | 25min | 1 tasks | 4 files |
| Phase 04 P04 | 20min | 3 tasks | 75 files |
| Phase 04 P05 | 75min | 3 tasks | 15 files |
| Phase 04 P06 | 30min | 3 tasks | 60 files |
| Phase 04 P14 | multi-session | 2 tasks | 8 files |
| Phase 04 P11 | 100min | 2 tasks | 15 files |
| Phase 04 P15 | multi-session | 2 tasks | 18 files |
| Phase 04 P13 | 90min | 2 tasks | 13 files |
| Phase 04 P19 | 35min | 2 tasks | 10 files |
| Phase 04 P18 | 90min | 2 tasks | 17 files |
| Phase 04 P16 | 150min | 2 tasks | 15 files |
| Phase 04 P17 | 2h | 2 tasks | 8 files |
| Phase 04 P22 | 40min | 1 tasks | 7 files |
| Phase 04 P23 | 30min | 2 tasks | 5 files |
| Phase 04 P20 | 90min | 2 tasks | 10 files |
| Phase 04 P21 | 1h45m | 2 tasks | 16 files |
| Phase 04 P26 | 75min | 2 tasks | 8 files |
| Phase 04 P25 | 35min | 1 tasks | 6 files |
| Phase 04 P24 | 2h | 2 tasks | 13 files |
| Phase 04 P30 | 35min | 2 tasks | 13 files |
| Phase 04 P29 | 45min | 2 tasks | 6 files |
| Phase 04 P27 | 45min | 2 tasks | 7 files |
| Phase 04 P31 | 50min | 2 tasks | 6 files |
| Phase 04 P28 | 35min | 2 tasks | 7 files |
| Phase 04 P34 | 50min | 3 tasks | 40 files |
| Phase 04 P35 | 75min | 2 tasks | 16 files |
| Phase 04 P36 | 95min | 3 tasks | 16 files |
| Phase 04 P37 | 45min | 3 tasks | 14 files |
| Phase 04 P32 | 55min | 2 tasks | 8 files |
| Phase 05 P03 | 80min | 2 tasks | 31 files |
| Phase 05 P04 | 75min | 2 tasks | 60 files |
| Phase 05 P01 | 45min | 2 tasks | 46 files |
| Phase 05 P08 | 50min | 2 tasks | 10 files |
| Phase 05 P11 | 90min | 2 tasks | 10 files |
| Phase 05 P02 | 75min | 2 tasks | 56 files |
| Phase 05 P05 | 27min | 3 tasks | 18 files |
| Phase 05 P09 | 45min | 2 tasks | 5 files |
| Phase 05 P10 | 40min | 2 tasks | 6 files |
| Phase 05 P06 | 45min | 2 tasks | 65 files |
| Phase 05 P07 | 70min | 2 tasks | 64 files |
| Phase 05 P18 | 36min | 2 tasks | 7 files |
| Phase 05 P13 | 45min | 2 tasks | 8 files |
| Phase 05 P16 | 70min | 2 tasks | 6 files |
| Phase 05 P19 | 75min | 2 tasks | 8 files |
| Phase 05 P15 | 50min | 2 tasks | 9 files |
| Phase 05 P14 | 25min | 2 tasks | 8 files |
| Phase 05 P17 | 45min | 2 tasks | 12 files |
| Phase 05 P12 | 35min | 2 tasks | 19 files |
| Phase 05 P22 | 25min | 2 tasks | 27 files |
| Phase 05 P21 | 55min | 2 tasks | 10 files |
| Phase 05 P20 | 60min | 2 tasks | 22 files |
| Phase 05 P23 | 35min | 2 tasks | 16 files |
| Phase 05 P25 | 55min | 2 tasks | 9 files |
| Phase 05 P27 | 60min | 2 tasks | 13 files |
| Phase 05 P24 | 70min | 3 tasks | 18 files |
| Phase 05 P26 | 75min | 2 tasks | 10 files |
| Phase 05 P32 | 45min | 2 tasks | 17 files |
| Phase 05 P31 | 25min | 3 tasks | 16 files |
| Phase 05 P33 | 10min | 2 tasks | 13 files |
| Phase 05 P30 | 80min | 2 tasks | 13 files |
| Phase 05 P28 | 75min | 2 tasks | 10 files |
| Phase 06 P03 | 25min | 2 tasks | 7 files |
| Phase 06 P01 | 75min | 2 tasks | 8 files |
| Phase 06 P02 | 60min | 4 tasks | 80 files |
| Phase 06 P05 | 20min | 3 tasks | 12 files |
| Phase 06 P06 | 30min | 1 tasks | 3 files |
| Phase 06 P04 | 60min | 3 tasks | 65 files |
| Phase 06 P10 | 35min | 1 tasks | 4 files |
| Phase 06 P08 | 55min | 2 tasks | 12 files |
| Phase 06 P09 | 55min | 3 tasks | 12 files |
| Phase 06 P11 | 55min | 1 tasks | 7 files |
| Phase 06 P07 | 35min | 2 tasks | 14 files |
| Phase 06 P16 | 25min | 2 tasks | 5 files |
| Phase 06 P15 | 50min | 2 tasks | 8 files |
| Phase 06 P13 | 45min | 2 tasks | 13 files |
| Phase 06 P14 | about 1h | 2 tasks | 7 files |
| Phase 06 P12 | 75min | 3 tasks | 11 files |
| Phase 06 P21 | 45min | 2 tasks | 16 files |
| Phase 06 P19 | 50min | 2 tasks | 8 files |
| Phase 06 P18 | 75min | 2 tasks | 8 files |
| Phase 06 P20 | 50min | 2 tasks | 17 files |
| Phase 06 P17 | 80min | 3 tasks | 18 files |
| Phase 06 P23 | 17min | 2 tasks | 14 files |
| Phase 06 P22 | 45min | 2 tasks | 13 files |
| Phase 06 P24 | 35min | 2 tasks | 7 files |
| Phase 06 P25 | 70min | 2 tasks | 9 files |
| Phase 06 P30 | 10min | 2 tasks | 10 files |
| Phase 06 P29 | 50min | 2 tasks | 17 files |
| Phase 06 P28 | 80min | 2 tasks | 17 files |
| Phase 06 P31 | 1h30m | 2 tasks | 15 files |
| Phase 06 P26 | 160min | 3 tasks | 53 files |
| Phase 07 P04 | 70 min | 2 tasks | 22 files |
| Phase 07.1 P05 | 25min | 2 tasks | 4 files |
| Phase 07.1 P03 | 35min | 3 tasks | 17 files |
| Phase 07.1 P02 | 75min | 3 tasks | 26 files |
| Phase 07.1 P04 | 25min | 3 tasks | 53 files |
| Phase 07.1 P01 | 120min | 3 tasks | 22 files |
| Phase 07.1 P10 | 40min | 3 tasks | 18 files |
| Phase 07.1 P06 | 90min | 3 tasks | 32 files |
| Phase 07.1 P09 | 80min | 2 tasks | 20 files |
| Phase 07.1 P08 | 50min | 3 tasks | 37 files |
| Phase 07.1 P07 | 210min | 3 tasks | 40 files |
| Phase 07.1 P16 | 45min | 3 tasks | 9 files |
| Phase 07.1 P17 | 75min | 3 tasks | 20 files |
| Phase 07.1 P15 | 65min | 3 tasks | 12 files |
| Phase 07.1 P12 | 60min | 2 tasks | 21 files |
| Phase 07.1 P20 | 80min | 2 tasks | 11 files |
| Phase 07.1 P14 | 100min | 3 tasks | 39 files |
| Phase 07.1 P11 | 120min | 3 tasks | 14 files |
| Phase 07.1 P13 | 180min | 3 tasks | 40 files |
| Phase 07.1 P21 | 150min | 3 tasks | 40 files |
| Phase 07.1 P18 | 40min | 2 tasks | 8 files |
| Phase 07.1 P19 | 150min | 1 tasks | 15 files |
| Phase 09 P05 | 25min | 2 tasks | 8 files |
| Phase 09 P04 | 25min | 2 tasks | 1 files |
| Phase 09 P03 | 9min | 2 tasks | 6 files |
| Phase 09 P01 | 35min | 2 tasks | 4 files |
| Phase 09 P02 | 50min | 2 tasks | 12 files |
| Phase 09 P06 | 11min | 2 tasks | 10 files |
| Phase 09 P07 | 10min | 2 tasks | 6 files |
| Phase 09 P08 | 35min | 3 tasks | 11 files |
| Phase 09 P09 | 25min | 2 tasks | 5 files |
| Phase 09 P10 | 25min | 3 tasks | 12 files |
| Phase 09 P11 | 12min | 2 tasks | 5 files |
| Phase 09 P12 | 30min | 3 tasks | 9 files |
| Phase 09 P13 | 15min | 3 tasks | 8 files |
| Phase 09 P15 | 15min | 2 tasks | 11 files |
| Phase 09 P17 | 10min | 2 tasks | 7 files |
| Phase 09 P16 | 12min | 2 tasks | 6 files |
| Phase 09 P18 | 12min | 2 tasks | 7 files |
| Phase 09 P14 | 20min | 2 tasks | 13 files |
| Phase 09 P19 | 10min | 3 tasks | 16 files |
| Phase 09.1 P01 | 70min | 3 tasks | 45 files |
| Phase 09.1 P03 | 35min | 2 tasks | 8 files |
| Phase 09.1 P04 | 45min | 3 tasks | 12 files |
| Phase 09.1 P02 | 25min | 2 tasks | 4 files |
| Phase 09.1 P06 | 15min | 2 tasks | 8 files |
| Phase 09.1 P05 | 25min | 2 tasks | 4 files |
| Phase 09.2 P01 | 15min | 2 tasks | 14 files |
| Phase 09.2 P02 | 50min | 3 tasks | 16 files |
| Phase 09.2 P07 | 15min | 2 tasks | 7 files |
| Phase 09.2 P03 | 20min | 2 tasks | 11 files |
| Phase 09.2 P04 | 45min | 3 tasks | 11 files |
| Phase 09.2 P05 | 40min | 2 tasks | 5 files |
| Phase 09.2 P06 | 75min | 2 tasks | 5 files |
| Phase 09.3 P01 | 45min | 2 tasks | 10 files |
| Phase 09.3 P04 | 13min | 3 tasks | 15 files |
| Phase 09.3 P03 | 35min | 3 tasks | 20 files |
| Phase 09.3 P02 | 75min | 3 tasks | 30 files |
| Phase 09.3 P05 | 49min | 1 tasks | 3 files |
| Phase 09.3 P11 | 95min | 2 tasks | 13 files |
| Phase 09.3 P09 | 74min | 2 tasks | 15 files |
| Phase 09.3 P12 | 95min | 2 tasks | 12 files |
| Phase 09.3 P08 | 97min | 3 tasks | 19 files |
| Phase 09.3 P13 | 95min | 3 tasks | 21 files |
| Phase 09.3 P10 | 109min | 3 tasks | 19 files |
| Phase 09.3 P07 | 70min | 3 tasks | 15 files |
| Phase 09.3 P14 | 75min | 2 tasks | 16 files |
| Phase 09.3 P15 | 40min | 3 tasks | 45 files |
| Phase 09.3 P06 | 95min | 2 tasks | 14 files |
| Phase 09.3 P16 | ~3h 20m | 2 tasks | 60 files |
| Phase 09.3 P20 | 70min | 3 tasks | 27 files |
| Phase 09.3 P18 | ~3h | 3 tasks | 60 files |
| Phase 09.3 P19 | 3h | 3 tasks | 45 files |
| Phase 09.3 P22 | 50min | 3 tasks | 23 files |
| Phase 09.3 P24 | 120min | 2 tasks | 8 files |

## Accumulated Context

### Decisions

Decisions are logged in PROJECT.md Key Decisions table.
Recent decisions affecting current work:

- [Roadmap]: One phase per ARCHITECTURE.md §18 milestone; M5 (1.0) split into Phase 6 (organizations and SSO) and Phase 7 (certification and release)
- [Roadmap]: Cross-cutting requirements mapped to the phase where they are first fully delivered (e.g. ORG-01 and ADM-07 to Phase 5, ADM-02 to Phase 6), even though parts land earlier
- [Roadmap]: QUAL-01 (negative test per security control) is mapped to Phase 2 but remains a gate for every later phase
- [Phase 01]: Storage ports live in anvil_core::ports; backends normal-depend on anvil-core only, anvil-storage (contract suite) is a dev-dependency
- [Phase 01]: ConsumeOutcome::Consumed holds AuthorizationCode unboxed (documented clippy expect)
- [Phase 01]: If-None-Match uses RFC 9110 weak comparison; anvilid rejects issuers with query, fragment or non-http(s) scheme
- [Phase 01]: Discovery document serialised once at router build; advertised-but-unbuilt endpoints return 501 JSON
- [Phase 01]: SQLite storage passes the contract (incl. 32-way consume) with the production single-writer config; no multi-connection writer
- [Phase 01]: sqlx metadata prepared per crate via scripts/sqlx.sh (skips crates without sqlx.toml); dev Postgres bound to 127.0.0.1
- [Phase 01]: cargo-deny >= 0.22 required (0.21 fails on transitive dev-only unmaintained advisories); bans not loosened
- [Phase 01]: Dependency rules apply to normal+build edges only (cargo tree -p, --target all); self-test counts only RULE VIOLATION output as rejection
- [Phase 01]: Conformance: INTERRUPTED module counts as complete in run-test-plan.py, so the M0 ratchet passes over plain http (no TLS fallback needed for M0)
- [Phase 01]: M0 discovery advertises only ES256 but ARCHITECTURE makes RS256 default and certification requires it: Phase 2 must advertise RS256 (raised as doc/code divergence)
- [Phase 01]: Postgres backend passes the shared contract (incl. 32-way consume) with one PgPool and zero query overrides; two sqlx backends judged manageable (§2.1 condition 3 met)
- [Phase 01]: anvilid serve requires --database-url (no implicit default DB); unknown schemes rejected without echoing the URL; Postgres pool 10
- [Phase 01]: Spike B local x86_64 static-pie musl: 9.44 MiB, 18.3 MB idle RSS (vs probe 3.5 MB/9.1 MB, now with sqlx SQLite+Postgres + aws-lc-rs linked); arm64 proven in CI (plan 08)
- [Phase 01]: Phase 1 gate: §2.1 conditions 1-3 met (conformance green in CI, static musl amd64+arm64, two sqlx backends manageable); Rust stack confirmed
- [Phase 01]: Conformance suite fetched via blobless --no-checkout clone (sparse-checkout not portable across git versions); mongo on a named volume removed by down -v
- [Phase 02]: Theme selector/text contract (input id=name, {form.id}-submit, mgmt-client-*, error_key sentences) documented in themes/default/README.md; forms use novalidate so errors come from FormDescription
- [Phase 02]: Sample RP (examples/node-rp) uses client.ClientSecretBasic explicitly; openid-client 6 defaults to client_secret_post for a bare secret
- [Phase 02]: Sample RP allows insecure http only for localhost/127.0.0.1 issuers and fails on a refresh response without a rotated refresh token
- [Phase 02]: e2e helpers take all endpoints from ANVIL_URL/MAILPIT_URL/RP_URL; credentials are created at runtime via /setup
- [Phase 02]: anvil-jose signs/verifies via jsonwebtoken::crypto::{sign,verify} (public in 12.0); headers, JWKs and thumbprints are built in-crate; RSA PKCS#8 loaded as PRIVATE KEY PEM
- [Phase 02]: All Phase 2 deps declared up front (tower-http 0.6.x to match reqwest 0.13); deny.toml allows 0BSD for quoted_printable (lettre); ring absent
- [Phase 02]: Client assertions: aud exactly the issuer (string or 1-element array), iss==sub==client_id, exp within 5 min, jti required (<=256 chars); future nbf/iat rejected; jti replay left to GrantRepo::record_jti
- [Phase 02]: Storage ports use intent methods (create_code+family, rotate_refresh, record_jti, complete_recovery, complete_setup, install) instead of begin()/Tx; ARCHITECTURE §7.1 updated
- [Phase 02]: CoreError single mapping: Validation->invalid_request/422, NotFound/Conflict/Forbidden->not_found/conflict/forbidden (404/409/403), Overloaded->temporarily_unavailable/503, Internal/Storage->server_error/500 with generic description
- [Phase 02]: purge_expired keeps consumed-but-unexpired codes/refresh tokens so reuse detection survives purges; Page.next_cursor is Some iff more items follow
- [Phase 02]: Backends run on TRANSITIONAL pending.rs (StorageError::Unsupported) until 02-05/02-06; contract suite (67 tests) compiles and fails with Unsupported until then
- [Phase 02]: Mail: subject is the first .txt line (optional 'Subject:' prefix stripped); strict undefined so a missing payload key fails the row
- [Phase 02]: Mail: OutboxWorker depends on narrow OutboxAccess (StorageOutbox wraps Arc<dyn Storage>); backoff min(30s*2^(n-1),1h), parked at expires_at after 8 attempts, 2 min lease
- [Phase 02]: Mail: SmtpTransport::from_url needs a Tokio runtime (lettre pool) and never echoes the URL
- [Phase 02]: redirect_uri defaults to the single registered URI only for error reporting; OpenID requests must send it explicitly, so codes never bind an implicit redirect URI
- [Phase 02]: max_age is satisfied by a login during the request (auth_time >= request created_at), so max_age=0 acts like prompt=login without a resume loop
- [Phase 02]: id_token_hint sub is compared with session user_id.to_string(); ID tokens must use the user id as sub
- [Phase 02]: Admin page normalisation (limit 0 -> 50, clamp 1..=200) lives once in service::tenant::admin_page
- [Phase 02]: Tenant slugs immutable for every tenant; system/default protected from delete; confidential clients may not use auth none; jwks only with private_key_jwt
- [Phase 02]: complete_setup peeks the setup token before Argon2 hashing; SetupRepo::complete_setup stays authoritative; bad token -> Forbidden
- [Phase 02]: KeyService has a clock field; published_jwks(storage, clock, tenant) is the single JWKS path shared with AccessTokenVerifier (no KEK needed)
- [Phase 02]: All client-credential failures share one invalid_client description (CoreError::description returns the reason); grant/token failures likewise one description per class
- [Phase 02]: validate_refresh passes a consumed token from the right client to rotate_refresh (reuse detection) regardless of scope; wrong client rejected before consume
- [Phase 02]: Code exchange/refresh require an existing Active user; codes without challenge refused for public or require_pkce clients
- [Phase 02]: Flow engine style: transition(state,input,FlowEnv) plans effects; FlowService runs them; first Failure -> on_failure(state, pending) renders a form (no further I/O)
- [Phase 02]: FlowOutcome::Restarted(StartedFlow) for expired/unknown flows (new flow cookie + flow.expired)
- [Phase 02]: password_changed notice enqueued via OutboxRepo::enqueue after complete_recovery (recipient unknown until token consumed); port refinement raised
- [Phase 02]: require_verified_email honoured: unverified login -> login.email_not_verified after correct password; registration -> registration.check_email
- [Phase 02]: SQLite 0002 replaces Phase 1 authorization codes (not carried over; lack NOT NULL auth context); unit test proves 0002 applies on a populated Phase 1 DB
- [Phase 02]: SQLite: token families have no FK to user/session/client; codes, credentials, sessions, self-service tokens cascade from user via composite (tenant_id,user_id) FKs
- [Phase 02]: UserRepo::delete/ClientRepo::delete stamp family revocation with storage clock (ports take no now)
- [Phase 02]: Outbox payloads may hold plaintext token links (02-08 to decide: build link at send time or document)
- [Phase 02]: 02-06: Postgres token families/codes/refresh tokens reference only tenant (+family); user/client delete revokes families instead of cascading
- [Phase 02]: 02-12: fetch_metadata_layer() takes allowed origins from the tenant layer's AllowedOrigins extension (public origin + host-tenant origin), fail closed without it
- [Phase 02]: 02-12: security headers on every response (insert-if-absent); tenant layer skips /health/*; minijinja escapes '/' as &#x2f; (tests compare decoded HTML)
- [Phase 02]: Outbox payloads sealed with KEK (purpose anvilid/outbox-payload/v1, tenant AAD); FlowService/UserService/OutboxWorker take kek: Arc<Kek> and must share one KEK
- [Phase 02]: 02-14: /userinfo answers client-credentials ATs with 403 insufficient_scope (never carry openid); query access_token -> 401; header+body -> invalid_request
- [Phase 02]: 02-14: /token form-only, repeated parameter -> invalid_request, empty values treated as omitted; no-store + Pragma no-cache on all token/userinfo responses
- [Phase 02]: 02-17: Fuzz targets assert security invariants (RFC 7523 model for client assertions, redirects only to registered URIs, PKCE for public clients); fuzz/ has its own workspace and Cargo.lock seeded from the main lock
- [Phase 02]: 02-17: Release-graph gate forbids test crates and anvil-storage on anvilid normal/build edges; source check skips #[cfg(test)] mod blocks by rustfmt indentation; http-body-util allowed (axum dep)
- [Phase 02]: 02-16: Admin API rejects ATs of deleted system clients (live client check) and requires admin:write for system-tenant client writes (no escalation from admin:clients:write)
- [Phase 02]: 02-16: one api_router() feeds admin::routes() and admin::openapi(); docs/openapi/admin-v1.json drift-checked (just openapi-update)
- [Phase 02]: 02-15: UI POSTs without a parseable ?flow= id or csrf_token get the csrf 403 page; login with ?request= answers 303 to {issuer}/authorize/continue?request=…, without it the login.signed_in message page
- [Phase 02]: Binary logs go to stderr; stdout carries command output; json mode also prints the plain Setup URL line on stdout
- [Phase 02]: kek and smtp_url are env/file only (no CLI flags); config show redacts them and database passwords
- [Phase 02]: serve.lock is taken before KEK generation; Postgres never generates a KEK or creates a data dir
- [Phase 02]: Container image: distroless static-debian13:nonroot pinned by digest; 19.1 MB; /data via COPY --chown of an empty dir
- [Phase 02]: QUAL-04 measured at 5 s (sqlite) / 8 s (postgres) vs 120 s limit; e2e suite runs with one worker sharing one setup via E2E_STATE_FILE
- [Phase 02]: C1 amended by user: confidential clients with require_pkce=false may omit nonce (OIDC Core / Basic OP); PKCE default, public-client PKCE, S256-only and downgrade defense unchanged
- [Phase 02]: Conformance harness runs anvilid on 9443 (suite nginx owns 8443/8444); one reviewed skip; expected failures []
- [Phase 02]: 02-21: QUAL-01 security-test map (scripts/check-security-tests.sh, 107 control/test pairs, checks fn exists + registered via cargo test --list) runs in just ci and CI
- [Phase 02]: 02-21: serde_json float_roundtrip enabled workspace-wide (jwt_decode fuzz finding: f64 claims did not round-trip)
- [Phase 02]: 02-21: scripts/fuzz.sh pins --target to the nightly host triple (prebuilt cargo-fuzz defaults to musl; ASan cannot link)
- [Phase 02]: 02-21: Conformance on GitHub Linux runners showed 0 TLS handshake interruptions in 3 runs; the 02-19 local interruptions are a Docker Desktop/WSL2 environment issue
- [Phase 03]: 03-03: Console list paging uses the API's after/next_cursor; src/routeTree.gen.ts committed and drift-checked in CI
- [Phase 03]: 03-03: Console sign-out revokes the refresh token at /t/system/revoke (404 ignored until 03-18) then clears sessionStorage; return targets restricted to /console/ paths
- [Phase 03]: 03-03: No console component needs inline styles; /console CSP can stay script-src 'self' and style-src 'self' (recheck in 03-25)
- [Phase 03]: 03-01: Ed25519 uses RFC 9864 name Ed25519; EdDSA neither emitted nor accepted
- [Phase 03]: 03-01: deny.toml rsa allowed only via crypto-glue; RUSTSEC-2023-0071 ignored (rsa 0.10.0 fix unreachable via crypto-glue 0.2.2); MPL-2.0 per-crate exceptions (webauthn-rs crates, crypto-glue, option-ext)
- [Phase 03]: 03-01: verify_op_token stays RS256-only; verify_op_token_algs takes an explicit allow-list
- [Phase 03]: 03-01: Kek::derive_key uses HKDF salt anvilid/derive/v1 so peppers never equal AEAD data keys; recovery codes peppered with info anvilid/recovery-code/v1
- [Phase 03]: 03-04: run.sh takes optional spec args after the backend (run.sh sqlite specs/x.spec.ts); default list includes a11y/keyboard/nojs/fixtures, both Playwright projects (chromium, nojs)
- [Phase 03]: 03-04: e2e specs needing an RP spawn examples/node-rp themselves on a free port; nojs specs are named nojs*.spec.ts
- [Phase 03]: 03-04: theme has --anvil-input-border (3:1) and focus ring #1d4ed8 / dark #a9c0ff; optional fields labelled (optional)
- [Phase 03]: 03-02: Audit events appended right after the state change commits; anvil-core mirrors via a process-wide AuditMirror (install_mirror) because core cannot depend on tracing; the binary emits tracing target audit (03-24)
- [Phase 03]: 03-02: Open questions resolved: can_introspect for tenant-wide introspection (confidential clients always for own tokens); family claim is fid; passkey amr [hwk|swk,user,mfa], password+TOTP/recovery [pwd,otp,mfa], acr urn:anvilid:acr:mfa
- [Phase 03]: 03-02: complete_recovery takes RecoveryNotice addressed by storage to the consumed token email; backends refuse non-default Phase 3 client/session values with Unsupported until 03-05/03-06
- [Phase 03]: 03-07: one RateLimiter (anvil-cache) - governor GCRA per route class via CoreClock adapter over the core Clock; moka progressive backoff (6th failure 1 s, doubling, cap 15 min, forgotten after 2*cap); identifier-only tier never locks, escalates to CAPTCHA/delay at 50/h
- [Phase 03]: 03-09: relying_party(tenant, issuer) returns Result (IP/non-http issuers cannot be WebAuthn RPs); finish_discoverable rejects a response whose credential id differs from the stored passkey
- [Phase 03]: 03-09: webauthn.js contract: form[data-webauthn=register|authenticate], input[name=response], [data-webauthn-trigger] hidden until supported, [data-webauthn-status] aria-live, options via data-options-url (POST csrf_token) or application/json script
- [Phase 03]: 03-05: SQLite 0004 rebuilds token_family as a sqlx -- no-transaction migration (foreign_keys OFF, BEGIN, copy, drop/rename, pragma_foreign_key_check count into CHECK(n=0) temp table, COMMIT, foreign_keys ON); last 0.1 migration version = 2; codes/refresh tokens preserved (unit test)
- [Phase 03]: 03-05: SQLite credential rows have own ids (migrated passwords randomblob(16)); TOTP sealed seed as base64url in credential.secret; passkey counter and TOTP last step share credential.counter
- [Phase 03]: 03-06: Postgres 0003 additive (credential uuid PK swap, CHECK swaps via DROP/ADD CONSTRAINT); TOTP seed hex in credential.data; user-owned inserts check tenant via WHERE EXISTS since PG FKs reference user(id) only; consent scopes merged by one ON CONFLICT DO UPDATE in C order
- [Phase 03]: 03-08: Client IP only via anvil_web::client_ip (ClientIp) and request_context::AuditContext(RequestContext); missing ConnectInfo is a generic 500; production trusts no proxies, dev mode trusts loopback
- [Phase 03]: 03-08: anvilid builds AppConfig via AppConfig::new + field assignment; trusted-proxy operator config still to be mapped in 03-24
- [Phase 03]: 03-11: single AuthorizationResponse builder; AuthorizeOutcome::Respond replaces Redirect; unsupported/repeated response_mode -> invalid_request via query
- [Phase 03]: 03-10: RotationPolicy 90 d / 7 d prepublish (>= JWKS max-age 1 h) / retire 1 h 5 min; ID-token alg per client with no fallback (server_error); /jwks max-age=3600 + strong ETag; rotate_now takes an AuditActor
- [Phase 03]: 03-15: one minijinja environment factory (strict undefined, .html autoescape, fuel 50k; defaults use <10%); tenant overrides render loader-less; unknown variables rejected statically against the per-kind contract (recovery_code_used = tenant_name, remaining)
- [Phase 03]: 03-15: outbox worker always runs; transport = tenant SMTP (SmtpTransportFactory, KEK-opened password, cached by updated_at), else installation smtp_url, else 'no SMTP configured' with backoff; SMTP password sealed/opened only via service::mail_settings::{seal_smtp_password, smtp_connection}
- [Phase 03]: 03-15: TemplateIssue messages prefixed with subject|body_html|body_text; MailSettingsService.put_template returns TemplateError::Invalid{field,line,message}; test sends audited with outcome only (no SMTP text/recipient)
- [Phase 03]: 03-13: rate-limit layer inside the tenant-routed service; classified requests without ConnectInfo get the MissingPeerAddress 500; 429 shapes per surface via the single too_many_requests builder
- [Phase 03]: 03-13: per-client token limit keys on the claimed client_id (bounded by the per-IP check first); record_attempt(state, tenant, ctx, keys, success) audits rate_limit_lockout on lock transitions
- [Phase 03]: 03-16: destructive migrations recognised by name only (NNNN_destructive_*, sqlx description 'destructive ...'); migrate() refuses them, migrate_with({allow_destructive}) / anvilid --allow-destructive-migrations applies; Postgres check+run under sqlx's advisory lock
- [Phase 03]: 03-16: released migrations pinned in scripts/released-migrations.sha256 (0.1 = 0001/0002 both backends); 03-29 appends 0.2 files at release; -- anvil:non-destructive-rebuild is file-level
- [Phase 03]: 03-14: settings flows are created/advanced by AccountService (FlowKind::Settings, tagged SettingsState with owner user id); checks: flow unexpired -> kind -> cookie+CSRF (Forbidden) -> owner -> auth_time within 15 min (account.reauth_required); pending passkey challenge / sealed TOTP secret consumed via swap_state before use
- [Phase 03]: 03-14: account pages set ACCOUNT_CSP (default + script-src/connect-src 'self') for webauthn.js; AccountService::admin_list/admin_remove(tenant, user, id, admin_id, ctx) for 03-23 (NotFound for password/other user's credential, audited with Admin actor)
- [Phase 03]: 03-12: password_changed notice stays post-transaction until the email-variable contract is resolved (worker injects recipient or contract drops email)
- [Phase 03]: 03-12: FlowContext.rp is &Result<RelyingParty, CoreError>; only passkey effects propagate the error
- [Phase 03]: 03-12: submit returns SubmitResult { outcome, attempt: Option<AuthAttempt> } for the 03-20 limiter
- [Phase 03]: 03-22: Console at /console/* on the outer router (outside tenant resolution); CSP script-src/style-src/connect-src 'self'; per-variant ETag; assets/ immutable, index no-cache; placeholder when dist missing
- [Phase 03]: 03-19: session touch throttled to once per 60 s (needs_touch); sessions page uses settings-flow binding without re-auth (SessionService::check_settings_binding); admin_list_user/admin_list_tenant/admin_revoke/admin_revoke_all return SessionInfo/NotFound for 03-23
- [Phase 03]: 03-30: password_changed notice now enqueued inside complete_recovery (RecoveryNotice without email); the outbox worker fills a missing `email` variable from the row recipient, never overriding a payload value
- [Phase 03]: 03-18: access-token aud stays client_id until RFC 8707 (Phase 4); family claim is fid
- [Phase 03]: 03-18: revoking another client's token is 200 with no effect (no oracle); can_introspect never grants revocation
- [Phase 03]: 03-18: JWT client-credentials access tokens cannot be revoked (unsupported_token_type); opaque CC tokens can
- [Phase 03]: 03-21: Tenant admin events audited in the system tenant (target = tenant id); client/user events in the owning tenant; admin actor = AuditActor::admin(token sub)
- [Phase 03]: 03-21: OQ5 - system-tenant users are admins; console = public client anvil-console of the system tenant, reconciled every start by ensure_console_client(public_url); system registration forced disabled
- [Phase 03]: 03-21: 0.2 client options in ClientOptions/ClientOptionsPatch and CAPTCHA via Option<CaptchaChange> beside the 0.1 structs (dto.rs untouched); signing algs via TenantPatch.settings, ensure_tenant on change
- [Phase 03]: 03-17: Consent is its own state machine (FlowKind::Consent, flow/consent.rs + service/consent.rs) reusing check_binding; the consent POST continues the request via AuthorizeService::finish_consent + AppState::authorize_response
- [Phase 03]: 03-17: id_token_hint verified with verify_op_token_algs over enabled_algs(tenant); authz test fixture clients are skip_first_party; API-created clients default to required consent (e2e/conformance clients must opt into skip_first_party)
- [Phase 03]: 03-20: second-factor page is the direct answer to the password POST (flow stores only the CSRF hash, so no PRG GET); per-user second-factor limiter key comes from a KEK-sealed factor_token (AAD tenant||flow)
- [Phase 03]: 03-20: locks answer 429 + Retry-After with the form and 'Try again in N seconds' (login.too_many_attempts); CAPTCHA verified before the password via AppConfig.captcha_endpoints
- [Phase 03]: 03-24: Audit stdout lines are raw event_json (one object per line) on a dedicated tracing layer for target audit, independent of RUST_LOG; never on stderr
- [Phase 03]: 03-24: key_rotation_days 1..3650 (prepublish = min(7 d, period/2) >= 1 h); audit_retention_days 0..36500 (0 = forever); rate-limit quota 0 rejected
- [Phase 03]: 03-24: Periodic jobs run under 15 min job leases released after each run; jobs.rs has no crate:: imports so tests include it via #[path]
- [Phase 03]: 03-23: Tenant settings PATCH is field-wise (absent fields keep their value); settings.captcha null clears, object {provider, site_key, secret} sets; secret write-only (view: configured: true)
- [Phase 03]: 03-23: TenantService::update refuses disabling a signing algorithm still used as a client's id_token_signed_response_alg: 409 Conflict naming the algorithms and client ids
- [Phase 03]: 03-23: e2e createClient and conformance static clients default to consent_mode=skip_first_party; API default stays required
- [Phase 03]: 03-26: TOTP e2e replay is deterministic: enrol with step S, sign in with step S+1 (+-1 window), replay that code; amr asserted via a dedicated code client since the sample RP hides the ID token
- [Phase 03]: 03-27: Account pages use a wider card and stack tables below 30rem with data-label cells; TOTP QR capped at 13rem, black on white in all schemes, forced-color-adjust none
- [Phase 03]: 03-28: conformance instance raises only the Auth login quota (ANVILID_RATE_LIMIT_AUTH_PER_MINUTE=600); the default 10/min caused the 429s in CI run 45574616586; expected-failures stays []
- [Phase 03]: 03-25: e2e run.sh builds admin-ui then a release anvilid so the tested binary embeds the console; console sign-in after an explicit sign-out sends prompt=login
- [Phase 03]: 03-25: console CSP (script-src/style-src 'self') needs no relaxation; console spec reports no violations
- [Phase 03]: 03-31: request_not_supported delivered via outer response_mode/state, else the unverified request object's (form_post only; >8 KiB/malformed -> outer params); request_uri never fetched
- [Phase 03]: 03-29: release.yml/release-build.yml build admin-ui once and fail unless each binary embeds it (scripts/check-console-embedded.sh)
- [Phase 03]: 03-29: QUAL-01 map extended to 230 pairs covering every Phase 3 control; just ci runs migrations-check and console-check
- [Phase 03]: 03-29: v0.2.0 released from main at 177b7f4 (anvilid 0.2.0 on main; 0.2 migrations pinned); ghcr package still private (anonymous pull 403)
- [Phase 03]: 03-34: anvil_jose::encoding is the only base64 implementation (b64url/b64url_decode, b64std/b64std_decode: padded or unpadded, canonical); check-deps.sh rejects base64 deps, base64:: and alphabet tables elsewhere under crates/
- [Phase 04]: 04-03: e2e mock IdP (lib/mock-idp.ts, node:http/crypto only) binds 127.0.0.1 vs AnvilID on localhost; sample RP verifies back-channel logout tokens with node:crypto against the issuer JWKS; run.sh default globs specs/*.spec.ts (a11y first, qual04 excluded)
- [Phase 04]: 04-02: one OutboundClient (adapters/outbound.rs) for every server-side fetch; dev mode allows loopback + http to allow-listed only; outbound_allow_cidrs replaces the default; outbound_ca_file merges extra roots
- [Phase 04]: 04-01: Revoking storage intents enqueue back-channel logout deliveries in the same transaction (one per revoked session x rp_session with backchannel_logout_uri; sub=user id, sid=session id, give_up 24h); create_code records rp_session
- [Phase 04]: 04-01: Backends refuse Phase 4 values they cannot store yet (client fields, resource, logout flows, email_change tokens) with Unsupported until 04-04/04-05; 32 new contract tests fail only with Unsupported
- [Phase 04]: 04-01: anvil_jose::pem is the only PEM parser (strict single PRIVATE KEY block); email codes hashed HMAC(derive_key anvilid/email-otp/v1, flow_id||0x00||code)
- [Phase 04]: 04-01: New EmailKinds (login_code, email_change, email_changed) have no template contract until 04-15 (explicit error via has_contract)
- [Phase 04]: 04-10: Conformance callback leaf is RSA-2048 signed by a per-run P-256 CA (suite nginx has an ECDHE-RSA-only listener); anvilid reaches it via ANVILID_OUTBOUND_CA_FILE + ANVILID_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32
- [Phase 04]: 04-10: Logout browser contract is URL-based: confirm page under /ui/logout*, signed-out page not under /ui/logout*, errors under the tenant base URL
- [Phase 04]: 04-08: End-session decisions are pure (oauth::logout::validate_end_session over a caller-verified HintCheck); added LogoutError::UnknownClient; a valid hint for another session confirms without redirect
- [Phase 04]: 04-08: Back-channel delivery: 200/204 delivered, 5xx/network/timeout retry 10s*2^n capped 1h until created_at+24h, everything else (incl. Blocked) gives up
- [Phase 04]: 04-08: MFA effective policy = max(tenant, client); essential ACR_MFA without a factor -> Unmet unless policy Required (-> Enroll); Off + no acr request never prompts
- [Phase 04]: 04-09: theme_stylesheet re-validates token syntax and custom CSS (Result<ThemeCss, ThemeError>); custom CSS = allow-listed at-rules/functions + case-insensitive deny-list in raw and comment/whitespace-free views; light colours without dark variant pin the full light palette in the dark media block
- [Phase 04]: 04-07: upstream rules are pure (upstream::{providers,claims,linking}); UpstreamTokenError adds UnknownKey (refresh JWKS once) and HostedDomain; Microsoft tid must be canonical lowercase UUID and is checked on every Microsoft token; issuer override => Exact rule (Microsoft override with {tenantid} stays template); Apple user JSON gives names only
- [Phase 04]: 04-07: email_verified is AND-ed with connection trust (Microsoft never trusted) at normalisation; link_decision: existing link wins, auto-link only verified+trusted upstream + verified local + auto_link + not Microsoft, candidate hidden when upstream unverified
- [Phase 04]: 04-04: SQLite 0005 widens flow/self_service_token/email_template CHECKs with in-transaction rebuilds (no inbound FKs); identity_link uses a composite (tenant_id, connection_id) FK
- [Phase 04]: 04-04: SQLite revoking intents enqueue logout deliveries for the ids their own UPDATE ... RETURNING revoked; rp_session recorded via INSERT OR IGNORE ... SELECT FROM browser_session; purge drops deliveries past give_up_at
- [Phase 04]: 04-05: Postgres 0004 additive; branding drafts in their own branding_draft table; composite FKs for rp_session/identity_link (UNIQUE (tenant_id,id) on browser_session and connection); logout deliveries leased with FOR UPDATE SKIP LOCKED and enqueued from the ids returned by each revoking UPDATE
- [Phase 04]: 04-05: Without Docker, Postgres verified on a local throwaway PG14 cluster (contract/upgrade/plaintext green); PG14-generated .sqlx byte-identical for unchanged queries; PG18 testcontainers run left to CI
- [Phase 04]: 04-06: i18n via Fluent: one .ftl per feature under themes/default/locales/{lang}/ (id = dotted key with '.'->'-'); negotiation ui_locales > user locale claim > Accept-Language > tenant default > en; core forms carry keys (label_key, FormMessage.args), web localizes; t() reads page.lang
- [Phase 04]: 04-06: UI handlers take RequestLocale and use error_page_in/core_error_page_in; layer error pages render in the tenant default locale; an honoured ui_locales is carried as &ui_locales= on form actions
- [Phase 04]: 04-14: throttled forced JWKS refresh serves the cached set; no-store/no-cache count as 5 min TTL
- [Phase 04]: 04-14: GitHub-style 200 token error is InvalidResponse; non-2xx is Status without echoing body
- [Phase 04]: 04-14: OutboundError::InvalidUrl maps to UpstreamError::Blocked
- [Phase 04]: 04-11: connections use admin:settings scopes (system tenant writes need admin:write); Microsoft email trust needs accept_email_trust_risk; email_otp/magic_link turn on only with installation or tenant SMTP
- [Phase 04]: 04-15: email change to a taken address answers like success but sends nothing; a conflict at confirmation keeps the token
- [Phase 04]: 04-13: /logout Confirm 303s to /ui/logout with validated client_id/URI/state (never the hint); GET /ui/logout re-decides without hint and creates the CSRF-bound FlowKind::Logout flow; confirmation ends at /ui/signed-out; refusals are 400 logged_out.html with logout.* keys
- [Phase 04]: 04-19: console secrets reach requests through a ref, never mutation variables (kept out of the query cache)
- [Phase 04]: 04-18: branding publish identifies the draft by preview token; logo upload is JSON base64; 400 KiB body limit only on the logo route
- [Phase 04]: 04-16: MFA step-up only checked on existing sessions when acr requested or policy Required; unmet essential acr signs in single-factor and resume answers unmet_authentication_requirements; session switch revokes the other user's session with families
- [Phase 04]: 04-17: a back-channel retry that would land at/after the 24 h deadline is given up (and audited) immediately
- [Phase 04]: 04-17: logout tokens use the tenant's canonical issuer and the client's current backchannel_logout_uri
- [Phase 04]: 04-22: console logo changes apply immediately (draft has no logo); Publish enabled only when the current draft's preview succeeded
- [Phase 04]: 04-23: backchannel_logout_uri on a dedicated conformance client with its own rendered config (a stray logout token is a suite FAILURE in other modules)
- [Phase 04]: 04-23: logout plan variants [response_type=code][client_registration=static_client], confirmed in suite source at release-v5.3.5
- [Phase 04]: 04-23: post_logout_redirect Verify Complete checks the URL only (suite resultCaptured.html has no submission_complete)
- [Phase 04]: 04-20: select_account chooser only for sessions older than the request; create only with open registration (validation and discovery share supported_prompt_values); chooser flow reuses FlowKind::Consent apps-form state bound to the request
- [Phase 04]: 04-21: upstream callback continues in a fresh login flow (no CSRF rotation, Strict flow cookie absent on provider return); purpose follows the start flow kind (login=Login, settings=Link)
- [Phase 04]: 04-21: step-up never adds the primary method to amr ([fed]+2FA = [fed, otp, mfa])
- [Phase 04]: A single-tenant Microsoft connection accepts only its own tid (resolve pins allowed_tenants)
- [Phase 04]: Linked-accounts unlink guard: password, passkeys, other links or tenant email_otp/magic_link must remain; unknown/foreign link 404, last method 409
- [Phase 04]: 04-24: email code / magic link sign-in only for active accounts with a verified address; unverified answers like unknown (no email)
- [Phase 04]: 04-30: German (de) is a shipped locale; tests/i18n_catalogs.rs enforces per-file id/variable/plural parity, so every new en/*.ftl needs a de counterpart
- [Phase 04]: 04-29: email sign-in e2e runs in a dedicated tenant (email_otp+magic_link) deleted afterwards; nojs-*.spec.ts names not matched by the nojs project regex must set javaScriptEnabled false themselves
- [Phase 04]: 04-27: upstream e2e specs use a fresh tenant per test; nojs project regex also matches nojs-*.spec.ts
- [Phase 04]: 04-31: Docs keep historical 'built in 0.x' paragraphs and add 'added in 0.3' text; known gaps are documented as open items, not as done
- [Phase 04]: 04-31: UPGRADING warns that breach_check_url and back-channel endpoints on private networks need outbound_allow_cidrs (guarded client covers HIBP and CAPTCHA)
- [Phase 04]: 04-28: e2e adds prompt/acr_values by rewriting the RP's /authorize redirect (Playwright routes only the first request of a redirect chain); specs changing tenant settings use withTenantSettings
- [Phase 04]: 04-34: logout-token iss recorded per RP session (SQLite 0006 / Postgres 0005); unlink is one guarded storage intent (DeleteLinkOutcome), unverified email never counts
- [Phase 04]: 04-35: email_otp = code, magic_link = link, enforced separately (route 404 + core refusal by what the email carried); login_code code/link optional, overrides must guard with 'is defined'
- [Phase 04]: 04-36: every sign-in wakes the back-channel worker (AppState::wake_logout_worker is the only notifier)
- [Phase 04]: 04-37: Upstream JIT accounts with an unverified email get a verification email in the same transaction; require_verified_email refuses upstream sign-in to unverified accounts (email_not_verified)
- [Phase 04]: 04-37: Upstream binding cookie cleared only when the callback proved state + binding (CallbackResult.binding_proved)
- [Phase 04]: 04-37: Tenant cookie suffix is hex16(sha256(tenant UUID bytes)); no transition read of old names, everyone signs in again after upgrade
- [Phase 04]: 04-37: Generic OIDC falls back to UserInfo when the ID token has no email; UserInfo sub must equal the ID token sub
- [Phase 04]: 04-32: AUTH-07 stays unticked until the owner's manual real-provider checklist (04-33); the other 10 Phase 4 requirements are ticked at the gate
- [Phase 04]: 04-32: fuzz runs only on schedule/dispatch/PR, so the gate dispatches it on the release commit; a stale authorize_parse target was fixed that way
- [Phase 05]: 05-03: one body-limit rejection check (ui::rejection_is_too_large) -> 413 on pages (rejected_form), JSON form endpoints (rejection_status) and admin JSON (AdminError::PayloadTooLarge)
- [Phase 05]: 05-03: load harness provisions through the real setup page + admin API; load.yml dispatch-only until 05-26; median-of-3 by p99 decides perf
- [Phase 05]: 05-04: console issuer comes from tenant discovery (TenantView has no issuer); 05-23 should expose it
- [Phase 05]: 05-04: console tenant pages under /console/t/$tenant; old links redirect to default until 0.5
- [Phase 05]: 05-08: Limiter KeyHasher is Arc<dyn Fn(&[u8])->[u8;32]> over canonical(LimitKey); anvilid supplies HMAC under the KEK-derived ratelimit key
- [Phase 05]: 05-08: Redis down -> Auth check and brute_force_gate Deny{rest of 5 s breaker cool-down} (Closed) or local (Local); other classes and backoff bookkeeping use the embedded InProcessLimiter
- [Phase 05]: 05-08: Redis-backed tests have redis in the name and are #[ignore]d; just test-redis runs them with --include-ignored (CI postgres job)
- [Phase 05]: 05-11: in-flow passkey enrolment is a second choice on the one enrolment page (authenticator app first); LoginState.enroll_passkey is single-use via compare-and-swap; the stored passkey signs in as SessionAuth::Passkey
- [Phase 05]: WebhookRepo::claim_due returns delivery+endpoint; complete() counts attempts and only changes Pending rows
- [Phase 05]: AppState::attribute_check()/cimd_fetcher() live in adapters/attribute_schema.rs and adapters/cimd.rs returning None until 05-10/05-15
- [Phase 05]: 05-05: health and /metrics routes live on the outer router (no tenant resolution, no rate limiting)
- [Phase 05]: 05-05: metric labels are bounded classes only; tenant slug only in spans/logs; AppConfig.metrics is a render callback
- [Phase 05]: 05-05: traceparent honoured only from trusted_proxies via AppConfig.trace_context hook; otel_endpoint is a base URL (+/v1/traces)
- [Phase 05]: 05-10: config plan treats an omitted secret as keep; {configured:false} clears; deletes are the prune-only list
- [Phase 05]: 05-10: webhook_event(tenant_slug, &NewAuditEvent) maps by exhaustive match; UserAttributesUpdated -> user.updated
- [Phase 05]: 05-10: claim names reserved/unique case-insensitively; mapped_claims also skips reserved names at runtime
- [Phase 05]: 05-06: SQLite complete_setup returns Conflict (full rollback) if the admin tenant lacks the administrator role; webhook delivery log purged with the audit retention cutoff in AuditRepo::purge_before; IATs purged 7 days after expiry/revocation
- [Phase 05]: 05-07: Postgres webhook claims use a CTE UPDATE with FOR UPDATE OF d SKIP LOCKED joined to enabled endpoints; schema mirrors SQLite 0007 (no enumerated event-type CHECK)
- [Phase 05]: 05-18: signer cache keyed by (tenant, alg, kid, row id, sha256(sealed), KEK fingerprint); active row still read per request; direct aws-lc signing (RS256 504->180us)
- [Phase 05]: 05-18: unknown-host negative cache only (TTL unknown_host_ttl, default 5 s, no invalidation hook); positive tenant/client rows never cached
- [Phase 05]: 05-13: remembered consent skips only when the grant covers every requested scope and resource; CIMD clients are named by client_id host with the name marked unverified
- [Phase 05]: 05-16: redis_url selects RedisLimiter in limiter.rs only; key names HMAC-SHA-256 (via rustls aws-lc provider) under Kek::derive_key(anvilid/ratelimit-key/v1); unreachable Redis fails startup
- [Phase 05]: 05-16: active-key insert Conflict counts as a lost race only if a winner's active key exists; otherwise the Conflict is returned
- [Phase 05]: 05-15: CIMD per-host fetch budget is installation-wide (nil-tenant Identifier key, auth quota); CIMD clients get dcr.allowed_resources; disabling the policy hides materialised CIMD rows

- [Phase 05]: 05-19: attribute values validated per definition fragment (object rules in the service); stored keys without a definition are kept on every write; define() is create-or-replace
- [Phase 05]: 05-19: attribute names may not be reserved/standard claims; account-page edits need the settings-flow binding but no re-auth; nav entry shown via account_attributes_nav (other account pages: deferred)
- [Phase 05]: 05-14: webhook payload data.tenant is the tenant id (AuditService has only the id; no per-event slug lookup)
- [Phase 05]: 05-17: admin recover reuses the Recovery self-service token + system /ui/recovery page with no email; fresh admin only when holders_of_permission(system, admin:write)=0
- [Phase 05]: 05-17: backup restore holds serve.lock, refuses corrupt/newer-version/wrong-KEK backups; Postgres backup refused with docs/OPERATIONS.md#postgres
- [Phase 05]: 05-12: system-tenant admin scopes = requested ∩ role permissions (minimal form); refresh token keeps the grant so role changes apply on refresh
- [Phase 05]: 05-12: escalation check covers create/edit/assign/unassign of system roles; system role definitions need admin:write at the route
- [Phase 05]: 05-22: Helm chart refuses unsafe values at template time (sqlite multi-replica, postgres without existingSecret, multi-replica without redis.url unless acknowledged, grace <= drain); pods disable service links
- [Phase 05]: 05-21: DCR empty allowed_scopes -> DEFAULT_DCR_SCOPES (= discovery scopes_supported); logo/client/policy/tos URIs validated but neither stored nor echoed; IAT verified before validation, consumed atomically after
- [Phase 05]: 05-20: config plan/apply need admin:write; the last-administrator guard runs for the whole role batch before any write (role::guard_roles_losing_admin), RoleService still guards each change
- [Phase 05]: 05-20: CAPTCHA and logos are not part of TenantConfig v1; secret references {env}/{file} are CLI-only, the API refuses them
- [Phase 05]: 05-23: DCR/CIMD settings validated by one function (service::tenant::registration_settings_issues) shared by TenantService and validate_document; system tenant always disabled
- [Phase 05]: 05-23: admin API validation stays 422; webhook rotation POST /webhooks/{id}/secret; redelivery POST /webhooks/deliveries/{delivery_id}/redeliver; TenantView exposes issuer and discovery_url
- [Phase 05]: 05-25: MCP docs and mocks pinned to MCP authorization revision 2026-07-28 (checked 2026-11-26)
- [Phase 05]: 05-25: CIMD clients take resources from dcr.allowed_resources (documented 0.4 limit)
- [Phase 05]: 05-24: one-time secrets in the console move into component state inside mutationFn (never in query/mutation caches); OneTimeSecret component
- [Phase 05]: 05-26: telemetry redaction is tested against the real anvilid binary (stderr log, OTLP bytes, /metrics, audit stdout)
- [Phase 05]: 05-26: shared-limit bound allowed <= Q + ceil(Q*W) + 1 (GCRA, rate = burst = Q, W <= 1 s); exactly-once judged after a 50 s grace > 45 s lease
- [Phase 05]: 05-26: first gating load run green: p99 2.27 ms at 1000 req/s (median of 3), idle VmRSS 51,164 kB, HA 0 failures over 3 restarts
- [Phase 05]: 05-32: one reserved admin-token rule (admin, admin:*); non-system static clients refuse it (422 on scopes), also in config validate_document
- [Phase 05]: 05-32: config plan/apply accept 1 MiB bodies (POST exact paths only); every other route stays 64 KiB
- [Phase 05]: 05-31: anvil_jose::hmac_sha256(key, parts) is the one HMAC-SHA-256 (limiter, email/recovery codes, webhook signatures); JOBS_SHUTDOWN_TIMEOUT derived as WEBHOOK_TIMEOUT + 5 s
- [Phase 05]: 05-33: account_attributes::attributes_nav is the one rule for the Attributes nav entry; handlers compute it before one-time changes
- [Phase 05]: 05-30: a passkey counts as a second factor everywhere (SecondFactorMethods::any, one helper service::authorize::second_factor_methods); under optional a password user with a passkey is asked for it
- [Phase 05]: 05-28: security map 632 pairs; anvil-cache limiter contract.rs maps to the limiter_contract binary, generic contract fns accepted
- [Phase 05]: 05-28: Redis breaker test proves the skip by exact retry_after/error counts, not a wall-clock bound
- [Phase 05]: 05-28: HA shared-limit burst opens connections before the barrier (window excludes TCP setup); 1 s guard and bound unchanged
- [Phase 05]: 05-28: all 14 Phase 5 requirements ticked; ORG-05 for its tenant-level 0.4 scope (org roles in Phase 6)
- [Phase 06]: 06-03: mock DNS answers non-TXT queries for known names with NODATA (ENODATA), unknown names NXDOMAIN; mock SAML IdP signs only the Assertion and each bad variant changes exactly one property
- [Phase 06]: D4 spike passed: bergshamra-dsig 0.12.0 on aws-lc + uppsala; chrono allowed only via wrapper tsp-ltv (owner review pending)
- [Phase 06]: 06-02: org claim mapping rules may keep their own reserved names (org_roles/org_permissions); every other rule may not
- [Phase 06]: 06-02: validate_org_slug uses the tenant slug rule (2-63 chars)
- [Phase 06]: 06-05: SamlAssertionData.has_conditions added so missing Conditions has its own SAML reason code; 06-09 must set it
- [Phase 06]: 06-06: second-factor allowCredentials injected into options JSON in core from PasskeyCredential.credential_id; no port change, finish path unchanged
- [Phase 06]: 06-04: OrgRepo::add_member returns AddMemberOutcome {Added, AlreadyMember, NotFound}; storage-level not-found stays bool/Option (no StorageError::NotFound)
- [Phase 06]: 06-04: operator keys saml_experimental (off; warning via Config.warnings) and domain_verification_resolvers (ip or ip:port, port 53 default, empty = system)
- [Phase 06]: 06-10: HickoryTxtLookup without readable system resolver config logs a warning and fails every lookup (startup continues); explicit resolvers fail startup on setup error
- [Phase 06]: 06-08: Postgres org_domain routing uses a composite FK to connection (tenant_id, org_id, id); ConnectionRepo::delete clears routing targets first (SQLite uses a trigger)
- [Phase 06]: 06-09: SAML verify-then-read on one uppsala Document; precheck before bergshamra refuses non-fragment Reference URIs, stray signatures, any second Assertion, attribute pollution (repeated attribute local name) and duplicate ids across ID/Id/id/AssertionID/xml:id
- [Phase 06]: 06-09: UntrustedKey vs Signature is reporting only (KeyInfo names an unconfigured cert -> UntrustedKey); trust always comes from configured certs
- [Phase 06]: Keys admin API: settings scope family, system-tenant rotation needs admin:write; KeyView is an allow-list without key material
- [Phase 06]: 06-07: SQLite org_domain.connection_id has no FK; same-org checked by the writes and cleared by an AFTER DELETE trigger on connection (Postgres may use ON DELETE SET NULL (connection_id))
- [Phase 06]: 06-07: tenant-level role queries filter role_assignment.org_id IS NULL; OrgRepo::delete also removes the org:{id} branding scope
- [Phase 06]: 06-16: console Signing keys page offers only the tenant's enabled algs; immediate activation off by default
- [Phase 06]: 06-15: org:admin unobtainable via DCR/CIMD (is_registration_forbidden_scope composes is_reserved_admin_token) and in the system tenant; tenant config hides org-owned connections/roles (StoredConfig::tenant_connections/tenant_roles), so prune never deletes them
- [Phase 06]: 06-13: lost org membership at code exchange/refresh revokes the family and answers invalid_grant; introspection/UserInfo recompute role and org claims at read time for JWT and opaque tokens
- [Phase 06]: 06-14: org connection email trust = enterprise_email_trust over the org's verified domains, AND-ed with the connection trust (OIDC); complete_identity is the one Login completion path (SAML reuses it); org JIT follows the tenant upstream_registration
- [Phase 06]: 06-12: org-admin principal = OrgAdminAuth (same verification path as AdminAuth); 401 for tokens not for the admin API, 403 for valid tokens that are not org admins of the path org; tenant-restricted system admins deferred to Phase 7
- [Phase 06]: 06-21: console org layout uses route-link section nav (ORG_SECTIONS) so 06-23 adds sibling files; user memberships and add-member-by-email are console-side workarounds for missing API filters (deferred-items)
- [Phase 06]: 06-19: org switcher choice is written to the stored request by delete + re-create under the same id (CAS without a new GrantRepo method); switcher only for required-policy requests naming no org
- [Phase 06]: 06-19: effective MFA = strictest(tenant, active org, client) once the session user selects an org; during first password login the org is unknown, so a stricter org adds a step-up before the code
- [Phase 06]: 06-18: SAML ACS consumes the pending request by CAS once the RelayState hash matches, before any XML; DB replay_guard as defence in depth
- [Phase 06]: 06-18: SAML ACS 256 KiB limit is a branch of the single body-limit middleware (admin/branding.rs)
- [Phase 06]: 06-20: invitation pages use a browser-bound CSRF (nonce cookie + KEK-derived HMAC over the token); acceptance audits org_invitation_accepted + org_member_added; registration via invite does not sign in
- [Phase 06]: 06-20: domain re-check is a leased daily job (cutoff 23 h); 7-day failure streak -> pending + org_domain_unverified webhook
- [Phase 06]: 06-17: org connections are OIDC or SAML, changed only under the org (tenant level 409); SAML create/change/metadata import need saml_experimental (disable/delete always work)
- [Phase 06]: 06-17: routing needs a verified domain + enabled same-org connection; allow_local_password=false also needs has_links (409); routing=false + allow_local_password=true is the recovery path
- [Phase 06]: 06-23: org connection opens in a side panel; SAML offered only when TenantView.features.saml; routing targets only enabled org connections; routing 409s inline
- [Phase 06]: 06-22: email-first only when tenant_has_routing; routing by email domain only; local sign-in (password, email code, magic link) refused for allow_local_password=false domains, passkeys allowed; SAML targets only while saml_experimental is on
- [Phase 06]: 06-24: mock SAML IdP serves https on request (https: true); SAML specs set ignoreHTTPSErrors; hrd's org OIDC IdP is a second AnvilID tenant (mock-idp has no generic OIDC kind)
- [Phase 06]: 06-25: docs name the org-admin resource {public_url}/api/admin/v1; D4 stays open (experimental, corpus green, review and interop in Phase 7); org JIT under closed registration documented as current behaviour + open decision
- [Phase 06]: 06-30: check-deps.sh enforces one aws-lc-rs/aws-lc-sys version from Cargo.lock (runs first in check())
- [Phase 06]: 06-29: listUserOrganizations accepts users or organizations read scope; org admin tokens get 401 on tenant routes (system-token extractor)
- [Phase 06]: 06-28: email-first uses routing_connections + idp_routable (flag-aware); lock/CAPTCHA pages take FlowService::initial_login_form
- [Phase 06]: 06-28: org connections JIT regardless of tenant registration only for emails trusted for the org (verified domain); others follow upstream_registration
- [Phase 06]: 06-31: login return target is an exact allowlist (/ui/invitation?token=), KEK-sealed in flow state, read from the stored flow by one continuation helper; auth request wins; registration through an invitation signs in via the shared session code
- [Phase 06]: 06-26: pre-0.4 console redirect pages removed (0.5 became 1.0); just doc denies broken and private rustdoc intra-doc links in just ci and ci.yml
- [Phase 06]: 06-26: Q8 tags v0.3.0/v0.4.0 absent; gate pushed under orchestrator authorization, no tag created; v1.0.0-beta.1 (06-27) blocked on both tags
- [Phase 06]: 06-26: tenant connections page org-name paging deferred to Phase 7 (needs org name on the connection view)
- [Phase 07]: 07-04: api_flows serves a JSON 404 catch-all below /api/flows/v1 (outside ui Fetch-Metadata); users import/export run(cfg,args) fail with TRANSITIONAL(07-14/07-15)
- [Phase 07.1]: 07.1-05: journey helpers in tests/e2e/lib (ux-state, console-ux, layout); clients cached in E2E_STATE_FILE.ux.json; fake RP on E2E_FAKE_RP_PORT (default 18199); consoleSignIn waits for the shell only (not consoleLogin's Users landing)
- [Phase 07.1]: 07.1-03: console dark mode follows prefers-color-scheme (media custom variant); links use text-link; destructive Alert renders its own icon
- [Phase 07.1]: 07.1-03: TENANT_PAGES (group, systemTenant) is the only nav source; only Organizations is hidden in the system tenant
- [Phase 07.1]: 07.1-03: DangerZone/CopyField/UnsavedChangesGuard/useUnsavedChanges/useSlugFromName are the shared console safety components; DangerZone and the guard build on Modal from ConfirmDialog.tsx
- [Phase 07.1]: 07.1-02: Default theme is Specianic (orange fill + ink text both schemes; links/focus via --anvil-link/--anvil-focus; 2px controls, square cards); fonts are official upstream files with pinned SHA256SUMS checked by just fonts-check
- [Phase 07.1]: 07.1-02: A lone customised primary/primary_text is paired with the legacy partner (#2f5bd3/#fff, dark #6d8ef0/#0d1020) in validation and stylesheet; primary also emits --anvil-link/--anvil-focus, radius_px also --anvil-card-radius
- [Phase 07.1]: 07.1-02: Every end-user document CSP adds font-src 'self'; theme.rs subresource CSP stays default-src 'none'
- [Phase 07.1]: 07.1-04: client_uri/initiate_login_uri stored on both backends (SQLite 0011, Postgres 0009, additive, unpinned until 07.1-19); CIMD refresh replaces them like other metadata
- [Phase 07.1]: 07.1-04: UserRepo::peek_self_service_token is a single read-only SELECT (tenant, kind, hash, unconsumed, expires_at > now) for U-M11
- [Phase 07.1]: 07.1-04: anvil-console scopes are openid profile email admin:read admin:write; existing installs reconciled by the startup drift check
- [Phase 07.1]: 07.1-01: ui::nav::NavContext is the single end-user link builder; GET validates request= (stale -> flow_expired, no oracle), re-renders read Flow.auth_request_id
- [Phase 07.1]: 07.1-01: signed-in page sign-out form POSTs to the end-session endpoint (asks for confirmation; no GET logout, no flow cookie)
- [Phase 07.1]: 07.1-01: emailed recovery/verification links carry &request= (self_service_email_for_request); invitations and upstream JIT do not
- [Phase 07.1]: Console forms track dirty state with lib/formState.ts (useFormState) and call useUnsavedChanges(isDirty && !pending); UnsavedChangesGuard renders outside the form
- [Phase 07.1]: Org connections (OIDC and SAML) are created disabled from the console; org delete confirms with the typed org slug
- [Phase 07.1]: 07.1-06: one client home URL rule (validate_client_home_uri): admin loopback http allowed, DCR https only, CIMD loopback http only in dev mode
- [Phase 07.1]: 07.1-06: anvil-console of the system tenant cannot be deleted (409, guard by tenant id)
- [Phase 07.1]: 07.1-06: admin recovery reuses self_service_email, 202 no body, user_recovery_sent; api_compat treats required inputs of new operations as additive
- [Phase 07.1]: Enabling an upstream connection needs every field incl. secret (all OAuth/OIDC kinds) and, for generic OIDC, discovery through the SSRF-guarded UpstreamClient; sign-in lists only Connection::is_offerable
- [Phase 07.1]: Error pages: one renderer (errors::error_page_nav), negotiated locale everywhere, dev-only detail, way forward for every key; Back to <app> only for static clients with absolute http(s) URLs
- [Phase 07.1]: After setup, any unusable setup link GET answers 200 'Setup is already complete' + console link; POST and pre-setup GET stay 403
- [Phase 07.1]: PRG: failed flow POSTs answer 303 + sealed flash; GET re-renders via derived CSRF (anvilid/ui-csrf/v1); locks/CAPTCHA stay direct
- [Phase 07.1]: Reset token rides sealed in the flash (never in flow state); expired verification link offers sign-in (resend deferred)
- [Phase 07.1]: Client type picker sits atop the create form with Web preselected; APP_TYPES defaults (SPA/Native public+PKCE+skip_first_party, M2M client_credentials, agent consent required)
- [Phase 07.1]: C-L7 deferred: secret rotation grace period needs server dual-secret support; UI states the old secret stops immediately
- [Phase 07.1]: Console lands on the tenant Overview (getting-started checklist from API state); Login settings is one form with one Save and an editable sign-up mode
- [Phase 07.1]: Console email change also sends email_verified: false; admin re-verifies with Mark email verified
- [Phase 07.1]: CSV import: dotted columns (claims.x, attributes.x, password.x) converted in the browser to NDJSON; one server import pipeline
- [Phase 07.1]: Audit admin actors resolve by id shape: UUID = system-tenant user, else system-tenant client
- [Phase 07.1]: return_to account targets: exact const list (ACCOUNT_PATHS), byte-equal, no query/fragment, no normalisation
- [Phase 07.1]: Account header sign-out posts to the existing end-session endpoint; CSRF lives on the /ui/logout confirmation (no second sign-out route)
- [Phase 07.1]: Account ?client_id= is carried between pages only when it resolved to a static client's home; never echoed otherwise
- [Phase 07.1]: 07.1-20: without an active session a logout that would ask is answered like a logout (validated post_logout_redirect_uri with state, else the signed-out page); refusals unchanged; conformance plans always carry a session
- [Phase 07.1]: 07.1-20: 'Stay signed in' links to the static client's home (initiate_login_uri, else client_uri), else /ui/account/sessions; /ui/signed-out?client_id= shows Back to <app> for static clients only
- [Phase 07.1]: 07.1-14: one 'Use another account' path (AuthorizeService::sign_in_as_other) for chooser, consent and org non-member page
- [Phase 07.1]: 07.1-14: org non-member page only for interactive requests; Return to app = same access_denied (deny_not_member); prompt=none and native completion answer directly
- [Phase 07.1]: 07.1-14: magic-link GET guidance from flow cookie + Sec-Fetch-Site (Strict cookie withheld on webmail clicks); POST still decides
- [Phase 07.1]: Tenant YAML: absent logo/organizations keep rc.3 meaning even with prune; export omits both when empty so old exports are byte-identical
- [Phase 07.1]: Tenant YAML: a document never verifies a domain; routing of unverified claims is held at stored values and applied by an apply after DNS verification
- [Phase 07.1]: Tenant YAML: organizations are never pruned; prune deletes only roles/connections/domains/branding missing from a listed org entry
- [Phase 07.1]: Recovery codes of an in-flow enrolment are held KEK-sealed (anvilid/flow-recovery-codes/v1) in a new non-engine flow until confirmed on GET /ui/login/recovery-codes
- [Phase 07.1]: Sign-in page has one address field; the email-code button posts it via formaction and UiForm falls back email<-identifier
- [Phase 07.1]: U-L9 (registration reveals existing account) deferred: needs a new email kind
- [Phase 07.1]: Destructive account actions use a server-rendered confirm step (confirm=yes, same binding); account form refusals use PRG with a fresh flow on GET
- [Phase 07.1]: 07.1-18: detour journeys shared in tests/e2e/lib/detours.ts (JS and no-JS specs run the same assertions); decision pages are swept for visible submit buttons; console axe waits for colour transitions
- [Phase 07.1]: 07.1-19: rc.4 gate green locally (just ci, e2e sqlite+postgres 218/218, conformance 5 plans 0 failures); 1.0.0-rc.4 + SQLite 0011/Postgres 0009 pinned; push and v1.0.0-rc.4 tag await the owner
- [Phase 07.1]: 07.1-19: deferred Lows U-L9, C-L4, C-L6, C-L7 grace period (UPGRADING); partial Medium remainders U-M11 resend verification and U-M16 UTC times recorded as known limitations
- [Phase 09]: 09-05: CHANGELOG lists only tagged releases (0.3/0.4/beta.1 folded into rc.1); deferred rc.4 Low items are not good first issues; owner actions: enable Discussions, create labels/issues, Marketplace later
- [Phase 09]: 09-04: ensure_automation_client adopts any automation-shaped system client (incl. mgmt-*), refuses foreign shapes with Conflict, never reconciles the name; audit reason environment
- [Phase 09]: 09-03: DevMailbox (anvil_mail) is a MailTransport+TransportFactory over one bounded tenant-scoped ring buffer (500); refuses tenant-less mail; CapturedMail keeps text, payload code, payload link + text URLs
- [Phase 09]: 09-01: dev_mailbox gated on PublicUrl::is_dev_mode only (insecure_http refused); Config::installation_mail() is the one mail rule; tenant_config::config_service/apply_document shared by CLI and startup seeding
- [Phase 09]: 09-02: plaintext import scheme gated by PublicUrl::is_dev_mode() (insecure_http does not qualify), idempotent via verify-before-hash; users_import::import_reader is the shared streaming entry for CLI and seeding
- [Phase 09]: 09-06: dev mailbox routes merged into the tenant router only when AppConfig.dev_mailbox is Some; latest without ?to= = newest; DELETE answers {deleted: n}; base.html has an empty head block
- [Phase 09]: 09-07: env admin client provisioned in startup right after ensure_console_client; core refusals mapped to config errors naming admin_client_id / admin_client_secret[_file]; crates/anvilid/tests/dx.rs is the single Phase 9 anvilid integration binary (Launch/Server helpers)
- [Phase 09]: 09-08: Seed dirs skip *.md and dotfiles; any other unknown entry stops startup naming it
- [Phase 09]: 09-08: Seeded confidential secret-based clients need an inline (env/file/value) secret; seed runs under JobRepo lease 'seed' before ensure_signing_keys
- [Phase 09]: 09-08: dev_mailbox replaces smtp_url and tenant SMTP delivery (one DevMailbox as outbox transport + factory and in AppConfig)
- [Phase 09]: anvilid dev runs the normal serve with synthesized CLI overrides and in-memory seed items (startup::start extra_seed); --data remembers generated credentials in dev-credentials.json
- [Phase 09]: 09-10: one CI start script (scripts/anvilid-ci-start.sh) behind the composite Action and every recipe check; service-container recipes seed via the admin API (seed-via-api.sh resolves {env}/{file} locally)
- [Phase 09]: measure-dx.sh reads idle memory from host /proc or a pid-namespace helper container (Docker Desktop); measure job reports, does not gate
- [Phase 09]: anvilid-ci-start.sh readiness poll is 0.1 s (startup timing precision)
- [Phase 09]: Example contract: example.env + run.sh reading ANVILID_ISSUER/CLIENT_ID/CLIENT_SECRET; scripts/example-signin.sh starts AnvilID only via anvilid-ci-start.sh
- [Phase 09]: examples.spec.ts skipped without EXAMPLE_URL so the main e2e config is unaffected
- [Phase 09]: Headless Playwright helper uses the public browser-mode flow API via context.request (no test-only endpoint)
- [Phase 09]: 09-13: second tenant as upstream OIDC for tenant default works (e2e passes; needs fetch_userinfo: true) - documentable
- [Phase 09]: 09-15: Spring Boot example relies on Spring Security 7 default PKCE (no customizer); harness run proves S256
- [Phase 09]: 09-17: Go example run.sh builds to gitignored bin/ and execs; go.mod go 1.25.0 with GOTOOLCHAIN=auto
- [Phase 09]: FastAPI example pins the full transitive set with == (no hashes: platform wheels make a one-machine hash list non-portable)
- [Phase 09]: 09-18: Rust example reads email from UserInfo when the ID token lacks it (AnvilID puts email-scope claims in UserInfo)
- [Phase 09]: Next.js example: Auth.js provider uses idToken: false because AnvilID's ID token has no email/profile claims when an access token is issued
- [Phase 09]: 09-19: guide troubleshooting leads with UserInfo-not-ID-token; quickstart index linked as directory (mdBook README->index)
- [Phase 09.1]: 09.1-01: upsert_cimd stores a SQL literal false for id_token_scope_claims on insert and conflict
- [Phase 09.1]: 09.1-01: SQLite upgrade LATEST_VERSION bumped to 12 here (plan 02 must not repeat)
- [Phase 09.1]: ID token scope claims come from claims::id_token_scope_claims -> scope_claims on the issued (narrowed) scope; default-off claim set frozen incl. sid
- [Phase 09.1]: Admin refusal of id_token_scope_claims on dynamic/CIMD clients uses the single Validation mapping (422 naming the field)
- [Phase 09.1]: Tenant YAML stays declarative for id_token_scope_claims: omitted key = false; patch only when the plan diff lists the field
- [Phase 09.1]: 1.1.0 upgrade fixtures use ids 0x0110_xxxx; the direct Postgres upgrade tests also hold a DropDatabase guard
- [Phase 09.1]: Docs keep the tested UserInfo workarounds as the primary path; id_token_scope_claims is documented as a 1.1.1 alternative
- [Phase 09.1]: 09.1-05: ClientForm takes registrationSource; the ID token claims checkbox is disabled for dynamic/CIMD clients (sends false, which the API accepts)
- [Phase 09.2]: 09.2-01: the environment admin client is refused in core (ClientService.environment_client_id, 409 ENVIRONMENT_CLIENT_REFUSED) for update/rotate/set_secret/delete in the system tenant; startup reconcile writes through storage and is unaffected
- [Phase 09.2]: 09.2-01: tenant YAML omits the environment client, never prunes it and refuses a document naming it (like the console client)
- [Phase 09.2]: 09.2-02: SAML login hint Subject always emailAddress; hint set only in hrd_route (email-first, SSO choice, routed OIDC login_hint), never from stored flow state, never stored; organization= and button routes send none
- [Phase 09.2]: 09.2-07: OPERATIONS 'Admin API clients' (console-first) sits above 'Automation admin client', whose anchor stays; setup.sh prefers ANVILID_ADMIN_CLIENT_SECRET over the _FILE variable
- [Phase 09.2]: 09.2-03: ClientView.managed_by computed only by admin/clients.rs client_view (system tenant only); From<Page<Client>> for ClientList removed
- [Phase 09.2]: 09.2-03: OpenAPI and schema.d.ts regenerated once for the phase (managed_by, send_login_hint; additive)
- [Phase 09.2]: 09.2-04: Admin API access filters the generic system client list (confidential, client_credentials only, no redirect URIs, static, application, admin scope); no new client type or endpoint
- [Phase 09.2]: 09.2-04: TENANT_PAGES scope all|application|system replaces systemTenant; console admin scope list generated from OpenAPI (check:api diffs it)
- [Phase 09.2]: 09.2-05: console SAML toggle 'Send the email entered at sign-in to the IdP' last in Subject and attributes; e2e SAML attempts without an authorize request end on the /continue GET response
- [Phase 09.2]: Login hint real-IdP behaviour (local runs 2026-12-19): Keycloak prefilled, SimpleSAMLphp ignored, Shibboleth IdP refused (Requester/UnknownPrincipal); docs recommend leaving send_login_hint off for Shibboleth
- [Phase 09.3]: 09.3-01: DataTable reuses ui/table's focusable container as the named scroll region (aria-label=caption); empty replaces the table only on an unfiltered empty single page
- [Phase 09.3]: 09.3-01: PageHeader is the only document.title mechanism; StatusBadge tones map to new Badge variants over --warning/--info tokens
- [Phase 09.3]: 09.3-04: email-delivery and preview use the settings read scopes; installation flag = config.installation_smtp (same as /system/info); render_sample shares check_and_render
- [Phase 09.3]: 09.3-03: account layout opt-in via base.html body_attrs/frame blocks; account_base also fills content (self.account()) so old base.html overrides keep the card; danger buttons outlined on --anvil-danger-bg; auto-width buttons only in the account column
- [Phase 09.3]: 09.3-02: nav model in lib/tenant.ts (systemLabel/systemGroup/systemNav); system tenant nav = Administration scope; Tenant settings page /t/$tenant/tenant holds tenant deletion; nav group lists carry no aria-labelledby (the Tenant heading collided with the switcher label)
- [Phase 09.3]: 09.3-05: UX tour seed/navigation shared in tests/e2e/lib/ux-tour.ts (seedTour strict|lenient, walkConsole/walkEndUser with Stop metadata); tour = 137 captures
- [Phase 09.3]: 09.3-11: test send only for source=tenant (POST /smtp/test needs stored tenant settings); preview iframe sandbox="" srcdoc inherits console CSP so inline template styles are not applied (noted under the preview, CSP not weakened); DataTable rowAttributes for data-* row hooks
- [Phase 09.3]: Org section headings live in the org layout: h1 org name on Overview, '<Section> · <org>' elsewhere; tab 'SSO' keeps /connections
- [Phase 09.3]: Org summary strip uses only existing list queries; member figure is the first page ('50+ members' with more pages)
- [Phase 09.3]: Branding preview 'Blocked script execution' comes from axe-core injecting into the sandboxed preview frame, not AnvilID; console-error gates must check before axe
- [Phase 09.3]: 09.3-08: Import enables Import only after a Check (dry run) of the same file and options
- [Phase 09.3]: 09.3-08: typeOf maps a schema to a picker type only on exact round trip; else Custom (JSON Schema)
- [Phase 09.3]: 09.3-08: DataTable rowLink labels must not contain a cell link's text (Playwright substring match)
- [Phase 09.3]: Account overview /ui/account/ is the account landing; #link-account and way-forward point there; /ui/account answers 303
- [Phase 09.3]: #link-console shows on every system-tenant account page (also next to back-to-app); NavContext::console is the one console URL formatter for end-user pages
- [Phase 09.3]: Linked accounts nav entry only when the tenant has any connection (ConnectionService::list), or on the Linked page itself
- [Phase 09.3]: Settings page sections follow the form's real fields; ids sign-up, email-sign-in, multi-factor, social-login, language, token-claims, advanced, more-settings
- [Phase 09.3]: Getting started progress counts doable steps (4 app tenant, 5 system); sign-up choice not counted
- [Phase 09.3]: 'Login settings saved.' kept until plan 16 updates console-roles/console-clients-v10 specs
- [Phase 09.3]: Applications list rows have one link (chevron named 'Open <name> (<client_id>)'); app kind derived from client fields (lib/app-kind.ts), never stored
- [Phase 09.3]: Relative times computed server-side (format::ago on state.clock()); after a week the UTC date; absolute UTC always secondary
- [Phase 09.3]: Invitation continue URL goes through NavContext::url(AccountSection::Overview)
- [Phase 09.3]: Signed-in page lists no apps (ConsentService::list holds consent grants only); identity + Manage your account
- [Phase 09.3]: Monogram hidden by the tenant theme stylesheet when a logo exists (logo_rule), no has_logo flag
- [Phase 09.3]: Language switcher = GET links with only the form's flow, the validated request and ui_locales
- [Phase 09.3]: Console shell picks desktop/phone layout with a matchMedia hook so #main-nav and console-admin exist once; account menu is a disclosure, not an ARIA menu
- [Phase 09.3]: UX gate: per-stop axe/overflow/console-error/way-back/title checks on the tour in the default e2e suite; failures collected and asserted empty
- [Phase 09.3]: No-JavaScript gate runs overflow, console errors and way back only (Playwright gets no page timers with JS off, so axe cannot run there)
- [Phase 09.3]: DataTable is the only console table; its empty prop is required (EmptyState on every list)
- [Phase 09.3]: Kind labels keep plain Badge; states use StatusBadge
- [Phase 09.3]: 09.3-20: the sign-in connection step is optional (not counted) like the sign-up choice
- [Phase 09.3]: 09.3-20: CopyField mono values are a wrapping read-only textarea
- [Phase 09.3]: 09.3-20: webhook delete uses DangerZone; delete-webhook test id dropped
- [Phase 09.3]: 09.3-18: .anvil-actions is the one action row (forms display:contents); phone account nav shows Overview + current group (CSS :has, no JS); account_method_row.html macro; two_step_warning only in the system tenant
- [Phase 09.3]: 09.3-19: DataTable column roles via ColumnMeta augmentation of @tanstack/table-core (mobile, truncate, fit); listIsEmpty is the one empty condition
- [Phase 09.3]: 09.3-19: EmptyState renders the create action from data (EmptyAction); while empty the header create action and search are hidden and the empty action reuses the header test id
- [Phase 09.3]: 09.3-19: UX gate gained controls, clipped (>=1280 px) and empty checks
- [Phase 09.3]: 404/generic: the contract sentence stays byte for byte but is visually hidden when the heading already says it
- [Phase 09.3]: Phone account nav: group label plus All settings (#account-nav-all); Overview hidden; no nav on the overview; #overview-links before the cards and hidden from 48rem
- [Phase 09.3]: 09.3-24: checklist keeps 'Currently open: …' (23 N12); console-first-run.spec asserts it and rejects 'Currently:'
- [Phase 09.3]: 09.3-24: dx.rs free_port() uses a process-wide registry (parallel tests shared a port)

### Roadmap Evolution

- Phase 09.2 inserted after Phase 09.1 (2026-12-19): Operator UX, admin API clients in the console and SAML login hint (1.2.0); owner request "do the Product work"
- Phase 09.3 inserted after Phase 09.2 (2026-12-20): UI/UX overhaul (1.3.0) from the 2026-12-20 audit; owner request "find a way to test and be critical about the UI/UX"

- Phase 9.1 inserted after Phase 9: ID token claims option (1.1.x), owner-approved follow-up 2026-12-11

- Phase 07.1 inserted after Phase 7 (2026-11-28): Operability and UX (rc.4) — hands-on UX review fixes, console user management, guided defaults, Specianic design system, YAML logos/orgs, e2e for every fix. Owner approved scope and rc.4-before-1.0; Terraform provider and admin MCP deferred to a later version.

### Pending Todos

None yet.

### Blockers/Concerns

- [Phase 6]: Decision D4 (pure-Rust SAML XML-DSig vs alternatives) must be resolved before M5; SAML stays experimental until it passes a signature-wrapping attack corpus
- [Phase 4]: Social login exit criterion requires testing against real providers in a staging environment (provider app registrations needed)
- 06-27 v1.0.0-beta.1 blocked: needs v0.3.0 (04-33 owner checklist) and v0.4.0 (05-29 owner go-ahead) tags first

## Session Continuity

Last session: 2026-12-21T02:09:29.758Z
Stopped at: 09.3-24 at Task 3 checkpoint (owner: push and tag 1.3.0)
Resume file: None
