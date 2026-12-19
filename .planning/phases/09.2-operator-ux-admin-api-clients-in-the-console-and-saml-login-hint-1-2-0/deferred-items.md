# Deferred items (phase 09.2)

## From 09.2-06 (real-IdP login hint runs)

- **An IdP error Response is audited as `structure`, not `status_not_success`.** Shibboleth IdP
  5.2.3 answered the hinted AuthnRequest with `Requester` / `UnknownPrincipal` (no assertion).
  AnvilID refused it correctly with the generic SAML error, but the audit reason was `structure`:
  the XML adapter (`crates/anvil-web/src/adapters/saml_xml.rs`, `assertion.ok_or(R::Structure)`)
  rejects a Response without an assertion before the status check in
  `crates/anvil-core/src/saml/validate.rs` runs. An operator reading the audit log cannot tell "the IdP
  refused" from "malformed response". Out of scope for 09.2-06 (product behaviour, not caused by
  this plan). It could be fixed by checking a non-success top-level StatusCode first and auditing
  `status_not_success` (the status could also be included as a detail). That change needs its own
  security test.
