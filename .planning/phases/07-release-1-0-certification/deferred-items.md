# Phase 7 deferred items

Items found during execution, dispositioned at the 07-23 gate.

- (07-10) Headless browser mode: `login_hint` prefill on API start not implemented.
- (07-10) No second-factor happy-path test through the headless API (wired through the same flow_driver call as ui::mfa, untested). 07-18 or the gate should add it.
- (07-10) `GET /api/flows/v1/{unknown}` returns 405 with empty body (router limitation); unknown kinds on other paths get JSON 404.
- (07-01) RESOLVED 2026-11-27: owner approved the scrypt/bcrypt crypto exception.
- (07-06) RESOLVED 2026-11-27: private vulnerability reporting enabled; GitHub only (placeholder removed).
- (07-15) `anvilid users export` without --out disables tracing so the stdout audit mirror doesn't corrupt the NDJSON; consider routing the CLI audit mirror to stderr instead.
- (07-13) docs/ARCHITECTURE.md ~L236 says authorization_request is "also used for PAR"; PAR has its own table since 07-08 (07-22 docs pass).
- (07-13) docs/SUMMARY.md needs entries for PAR.md, HEADLESS.md, IMPORT-EXPORT.md (07-22).
- (07-13) /par has only the per-IP Token rate class, no per-client limit.
- (07-13) id_token_hint refused at /par (documented in PAR.md).
- (07-13) Observed once mid-wave: export_redaction "admin email leaked" failures during a shared-tree run; passed in final runs. Watch for flakiness at the gate.
- (07-19) docs/SUMMARY.md needs CERTIFICATION.md; THREAT-MODEL.md and SECURITY-REVIEW-SCOPE.md link `../SECURITY.md` (fails docs-site link check if added to the site) — 07-22.
- (07-17) New import/export/profile named negatives must be registered in scripts/check-security-tests.sh (07-23 gate). futures-util added as direct dep (already in graph via axum).
- (07-18) Native headless completion still creates a server-side session row (its cookie is never sent): authorization_code.session_id is NOT NULL and create_code writes rp_session with an FK to browser_session. Owner decision at the gate: accept, or make code issuance session-less in a later release. Browser-mode second-factor happy path (07-10 item) is now covered by headless_native::browser_mode_second_factor_completes_the_sign_in.
- (07-18) New native named negatives (security_headless.rs `native_*`) may need registering in scripts/check-security-tests.sh (07-23 gate).
- (07-18) Orchestrator default (owner may override): native headless sign-in keeps the server-side browser_session row (authorization_code.session_id NOT NULL; rp_session FK) but never sends its cookie, proven by native_no_sso_session_created. Accepted for 1.0; sessionless code issuance is a 1.x candidate. 07-22 documents it in HEADLESS.md.
- (07-21) docs/SUMMARY.md needs COMPATIBILITY.md; ARCHITECTURE.md (~L1440, ~L1463) and OPERATIONS.md "Limitations in 1.0" still say tenant-restricted admins are "deferred to Phase 7" (now: later 1.x, Q8); COMPATIBILITY.md mentions a CHANGELOG that doesn't exist (07-22). UPGRADING.md anchors unverified until the docs CI build.
- (07-21) API baselines were captured at 0ab478f (pre-rc); 07-23 should re-confirm they equal the rc documents (additions since are allowed; anything else is a break).
- (07-20) Tenant switcher doesn't keep the Password hash profiles section (TENANT_PAGES in lib/tenant.ts not extended).
- (07-22 vendor guides) Product gap: no admin-triggered recovery/welcome email for imported users without a password (Cognito/Okta/Entra paths rely on users starting recovery themselves). 1.x candidate.
- (07-22 vendor guides) Keycloak pbkdf2-sha1 at its documented default (1.3M iterations, 64-byte key = 4 SHA-1 blocks = 5.2M work) exceeds AnvilID's 5,000,000 PBKDF2 work cap -> over_cap; the guide routes those users to a reset. Gate/owner: keep the cap, or raise it to admit this default.
- (07-23) Gate pushed (push-only, routine main push; no tag). gate commit: ab40031 (2dbbfe9 + ORGANIZATIONS.md one-line fix). CI on ab40031: fuzz=45953575106 (success) conformance=45950274035 (success) release-build=45950274006 (success) ci=45950273949 (success) e2e=45950273948 (success) deploy=45950273946 (success) docs=45950273934 (success) load=45950273932 (success) 
- (07-23) Owner decisions 2026-11-27 (verbatim): PBKDF2 work cap: "keep". Native headless server-side session row: "accept".
- (07-23) Owner authorization 2026-11-27, Q9 waiver: "skip" (in answer to: tag v0.3.0/v0.4.0/v1.0.0-beta.1 in order first, or skip the old tags and tag only v1.0.0-rc.1). Tag v1.0.0-rc.1 on gate commit ab40031.
- (quick 2026-11-27) Link confirmation for password-less accounts fixed (41fe08b tests, 805cb62 fix): confirm via an already-linked provider of the candidate, or an emailed code; guidance when no method exists; specific flow_expired message. No e2e spec (manual checklist §6).

## Owner decisions 2026-11-28 (after rc.4): ship 1.0.0 now

- On why certification/review/SAML gate 1.0: "maybe we release final and after taht we pursue the items, would that be ab prbolem?" — then, to "1.0.0 now with the docs fixes?": "yes".
- SAML identity provider (AnvilID issuing SAML): "if is planned for the future we do in thed future" — stays in 2.0 per PRD; no new phase now.
- Docs site: "Enable Pages now" (enabled 2026-11-28, build_type workflow, https://specianic.github.io/anvil-id/).
- Untagged 0.3.0 / 0.4.0 / 1.0.0-beta.1: "Skip them" (Q9 waiver extended to 1.0.0).
- Consequence: 07-24 (OpenID certification), 07-25 (external security review + gap plans) and 07-26 (SAML flag
  decision + real-IdP checklist) move to Phase 8 (post-1.0, 1.x). 1.0.0 ships with SAML sign-in experimental
  (outside the stability promise per docs/COMPATIBILITY.md); public docs say certification "planned" and the external
  review "planned" — no certification or review claim. OIDC-23 stays unticked; SEC-08 ticked for the published
  policy only if its wording does not require the review.
