---
phase: 09-release-1-1-developer-experience
plan: 03
subsystem: mail
tags: [dev-mailbox, mail-transport, outbox, dx]
requires: []
provides:
  - "anvil_mail::DevMailbox (MailTransport + TransportFactory, bounded tenant-scoped ring buffer)"
  - "anvil_mail::CapturedMail"
  - "OutgoingMail.tenant/template/code/links filled by OutboxWorker"
affects: [09-06, 09-08]
tech-stack:
  added: []
  patterns: ["one transport abstraction: dev capture is just another MailTransport/TransportFactory"]
key-files:
  created:
    - crates/anvil-mail/src/mailbox.rs
  modified:
    - crates/anvil-mail/src/lib.rs
    - crates/anvil-mail/src/transport.rs
    - crates/anvil-mail/src/tester.rs
    - crates/anvil-mail/src/worker.rs
    - crates/anvil-mail/tests/worker.rs
decisions:
  - "DevMailbox refuses mail without a tenant (MailError::Message); only the SMTP tester sends tenant-less mail and it never uses the mailbox"
  - "DevMailbox is Clone over Arc<Shared> so TransportFactory::transport(&self) can return Arc::new(self.clone()) sharing one store"
  - "CapturedMail ids are a process-monotonic u64; get(tenant, id) is tenant-checked"
  - "Recipient filter compares the bare address (Name <addr> reduced) case-insensitively"
metrics:
  duration: 9min
  completed: 2026-12-10
---

# Phase 9 Plan 03: Dev mailbox capture Summary

Bounded, in-memory, tenant-scoped `DevMailbox` that implements both `MailTransport` and `TransportFactory`,
plus `OutgoingMail` metadata (tenant, template, code, links) filled by the outbox worker.

## Public API for 09-06 (routes) and 09-08 (wiring)

```rust
// crates/anvil-mail/src/mailbox.rs  (re-exported: anvil_mail::{DevMailbox, CapturedMail})
pub const DEFAULT_CAPACITY: usize = 500;

#[derive(Clone)] pub struct DevMailbox { /* Arc<Shared> */ }
impl DevMailbox {
    pub fn new(capacity: usize, clock: Arc<dyn Clock>) -> Self;   // capacity clamped to >= 1
    pub fn capacity(&self) -> usize;
    pub fn messages(&self, tenant: TenantId, to: Option<&str>) -> Vec<CapturedMail>; // newest first
    pub fn latest(&self, tenant: TenantId, to: &str) -> Option<CapturedMail>;
    pub fn get(&self, tenant: TenantId, id: u64) -> Option<CapturedMail>;
    pub fn clear(&self, tenant: TenantId) -> usize;                // removed count
}
impl MailTransport for DevMailbox      // refuses tenant: None
impl TransportFactory for DevMailbox   // same store for every tenant; evict no-op

#[derive(Clone, PartialEq, Eq)]
pub struct CapturedMail {
    pub id: u64, pub received_at: OffsetDateTime, pub tenant: TenantId,
    pub to: String, pub subject: String, pub template: Option<String>,
    pub text: String,            // text part only, no HTML (Pitfall 10)
    pub links: Vec<String>,      // payload link first, then http(s) URLs from text, deduped
    pub codes: Vec<String>,      // payload code when present
}
```

Wiring (09-08): build one `DevMailbox`, pass `Some(Arc::new(mb.clone()))` as `OutboxWorker.transport` and
`Arc::new(mb.clone())` as `OutboxWorker.transports`; keep another clone for the routes.

`OutgoingMail` gained `tenant: Option<TenantId>`, `template: Option<String>`, `code: Option<String>`,
`links: Vec<String>`. Debug still shows only recipient, subject (and template).

## Tasks

| Task | Name | Commit |
| ---- | ---- | ------ |
| 1 | DevMailbox ring buffer implementing MailTransport and TransportFactory | 9053ec9 |
| 2 (RED) | Failing worker tests for mailbox metadata | 7abe392 |
| 2 (GREEN) | Worker fills tenant, template, code and links | 2b0dc02 |

Tests: `mailbox_is_bounded`, `mailbox_is_tenant_scoped`, `links_and_codes_are_extracted`,
`mail_without_tenant_is_refused`, `factory_returns_the_shared_mailbox_for_every_tenant`,
`captured_mail_debug_redacts_bodies` (unit); `worker_fills_mailbox_metadata`,
`mailbox_factory_captures_tenant_smtp_mail` (tests/worker.rs).

## Verification

- `cargo test -p anvil-mail` green (27 + 5 + 23 + 18 tests)
- `cargo clippy -p anvil-mail --all-targets --locked -- -D warnings` green
- `scripts/check-release-graph.sh` green
- `cargo test -p anvil-web --no-run` compiles

## Deviations from Plan

None in substance. Task 1 put temporary `None`/empty values in the worker's `OutgoingMail` literal so the crate
compiled; Task 2 replaced them with the real values. The plan suggested `latest`/`messages`/`clear`; I added
`get(tenant, id)` and `capacity()` for the 09-06 detail view.

## Self-Check: PASSED
