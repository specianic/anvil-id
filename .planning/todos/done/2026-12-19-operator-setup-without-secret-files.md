---
created: 2026-12-19T00:44:52.009Z
title: Operator setup without secret files
area: ui
files:
  - docs/OPERATIONS.md (Automation admin client)
  - docs/SAML.md (Setting up a connection)
  - tests/conformance/hosted.sh
---

## Problem

Preparing the Phase 8 hosted conformance run and the Okta SAML check (2026-12-19) needed too many
manual steps that pass secrets through files:

- An automation admin API client today means generating a secret, copying a file to the server,
  setting `ANVILID_ADMIN_CLIENT_ID` and `ANVILID_ADMIN_CLIENT_SECRET_FILE`, and restarting.
- SAML connections are set up with curl calls against the admin API (metadata import, connection,
  domain), not as a guided flow.
- The tooling asked for tokens saved in files.

The owner called this bad UI/UX and wants it fixed in the product, not worked around.

## Solution

TBD. Ideas:
- In the console, create an admin API client with one click: show the secret once with a copy button,
  and offer rotate and revoke. No restart, no file. The env client stays for unattended CI.
- A guided SAML connection flow in the console: paste or upload IdP metadata (URL or XML), show the
  SP entity ID and ACS URL to copy, verify the domain with the TXT value shown and a "check now"
  button.
- No documented operator step should require saving a secret to the filesystem, except for the
  `_FILE` variants for containers.

## Resolved

Done in Phase 09.2, released as 1.2.0 (2026-12-19). See .planning/phases/09.2-*/09.2-08-SUMMARY.md.
