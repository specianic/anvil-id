---
phase: 09-release-1-1-developer-experience
plan: 06
subsystem: web
tags: [dev-mailbox, dx, routes, templates]
requires:
  - "09-03 anvil_mail::DevMailbox / CapturedMail"
provides:
  - "AppConfig.dev_mailbox: Option<Arc<DevMailbox>> (None by default)"
  - "Tenant routes /dev/mailbox, /dev/mailbox/api/messages (GET, DELETE), /dev/mailbox/api/messages/latest"
  - "themes/default/templates/dev_mailbox.html, dev_mailbox.ftl (en, de)"
affects: [09-08]
tech-stack:
  added: []
  patterns: ["conditional route merge inside the tenant router (like /metrics on the outer router)"]
key-files:
  created:
    - crates/anvil-web/src/dev_mailbox.rs
    - crates/anvil-web/tests/dev_mailbox.rs
    - themes/default/templates/dev_mailbox.html
    - themes/default/locales/en/dev_mailbox.ftl
    - themes/default/locales/de/dev_mailbox.ftl
  modified:
    - crates/anvil-web/src/lib.rs
    - crates/anvil-web/src/config.rs
    - themes/default/templates/base.html
    - themes/default/static/anvil.css
    - themes/default/README.md
decisions:
  - "Routes merged into the inner tenant router only when config.dev_mailbox is Some, so tenant resolution, rate limiting and the 404 fallback apply; handlers still 404 defensively if None"
  - "latest without ?to= returns the tenant's newest message; with ?to= the case-insensitive bare-address match (DevMailbox::latest)"
  - "DELETE answers {\"deleted\": n}; no HTML form for it (API clients only)"
  - "404s on the JSON API reuse errors::problem_json(CoreError::NotFound); no second problem type"
  - "base.html gained an empty {% block head %} so the mailbox page can add <meta http-equiv=refresh content=5> (allowed under the CSP); custom operator base templates without the block simply do not auto-refresh"
metrics:
  duration: 11min
  completed: 2026-12-10
---

# Phase 9 Plan 06: Dev mailbox page and JSON API Summary

Tenant-scoped development mailbox page and JSON API over `anvil_mail::DevMailbox`, routed only when
`AppConfig.dev_mailbox` is set; absent (normal 404) otherwise.

## Routes (tenant-relative; `/t/{slug}/...` for path tenants)

| Method | Path | Answer |
| ------ | ---- | ------ |
| GET | `/dev/mailbox[?to=]` | HTML page: warning banner `#dev-mailbox-warning`, GET filter form `#dev-mailbox-filter`, messages newest first (time, to, subject, template, codes, http(s) links as escaped anchors, text part in `<pre>`), 5 s meta refresh |
| GET | `/dev/mailbox/api/messages[?to=]` | `{"messages":[{id, received_at, to, subject, template, text, links, codes}]}` newest first |
| GET | `/dev/mailbox/api/messages/latest[?to=]` | one message object, or 404 `application/problem+json` |
| DELETE | `/dev/mailbox/api/messages` | `{"deleted": n}` (this tenant only) |

`received_at` is RFC 3339; `to` filter is case-insensitive; every response is `Cache-Control: no-store`;
the page never renders the HTML part and keeps the standard CSP (no scripts, no inline styles).

## Tasks

| Task | Name | Commit |
| ---- | ---- | ------ |
| 1 | Mailbox routes, conditional merge and template | e032edf |
| 2 | Web tests: absence, capture of a real login code, latest, isolation | f603557 |

## Tests (for the 09-08 security map)

`crates/anvil-web/tests/dev_mailbox.rs`:
- `mailbox_absent_when_disabled`
- `mailbox_captures_login_code`
- `mailbox_is_tenant_isolated`
- `mailbox_page_escapes_and_keeps_csp`

Unit (`src/dev_mailbox.rs`): `only_http_links_become_anchors`, `empty_filter_is_no_filter`.

## Verification

- `cargo test -p anvil-web --lib` (301), `--test dev_mailbox --test security_csp --test i18n_catalogs --test i18n --test render --test theme --test error_pages --test shell --test flow_login` green
- `cargo clippy -p anvil-web --all-targets --locked -- -D warnings` green
- No pending `.snap.new`

## Deviations from Plan

**1. [Rule 3 - Blocking] `{% block head %}` added to base.html**
- base.html had no head block, so the page could not add its `<meta http-equiv="refresh">`. Added an empty
  block (renders nothing for every other page; snapshot tests unchanged). Commit e032edf.

**2. [Rule 2 - Missing] Small CSS rules for the page** (`.anvil-mail`, `.anvil-mail-links`, `.anvil-mail-text`
in anvil.css) so long text and links wrap without inline styles; README template table row for
`dev_mailbox.html`. Commit e032edf.

**3. Test adjustment:** in `mailbox_captures_login_code` the `?to=bob` filter returns Bob's registration
mail (the worker delivers everything in the outbox), so the test asserts Bob's results contain no
`login_code` rather than being empty.

## Self-Check: PASSED
