---
created: 2026-12-19T01:20:00.000Z
title: Pass the entered email to the SAML IdP
area: auth
files:
  - crates/anvil-core/src/saml/request.rs
---

## Problem

During the Okta check (2026-12-19), the user typed their email on AnvilID's email-first page, was sent to
Okta, and had to type the username again. AnvilID's AuthnRequest carries no hint about the user (only
NameIDPolicy and, for prompt=login, ForceAuthn).
(The failed password logins in that run's audit log were not a routing bug: the tester typed the Okta
profile email on another domain, which is not routed, so the password step was correct.)

## Solution

TBD. Options to test per IdP (Okta, Entra ID, Keycloak, Shibboleth):
- a `<saml:Subject><saml:NameID>` in the AuthnRequest (SAML Core 3.4.1), carrying the entered email;
- IdP-specific query parameters, only behind a per-connection setting.
Verify the behaviour in the saml-interop CI suite before claiming support for any IdP.

## Resolved

Done in Phase 09.2, released as 1.2.0 (2026-12-19). See .planning/phases/09.2-*/09.2-08-SUMMARY.md.
