# Introduction

AnvilID is an open-source identity and access platform built to be easy to self-host. It ships as a
single binary that starts with no configuration (SQLite by default, Postgres for several nodes) and
provides an OpenID Connect provider, sign-in with passwords, passkeys and TOTP, self-service account
pages, a management API and an admin console.

This documentation describes AnvilID 1.0. From 1.0.0 on, every public surface changes additively
only within 1.x ([Compatibility policy](COMPATIBILITY.md)). AnvilID passes the OpenID conformance
suite in CI for Basic OP, Config OP, Form Post, RP-Initiated Logout and Back-Channel Logout; formal
OpenID certification is planned ([OpenID certification runbook](CERTIFICATION.md)). An external
security review is planned ([Security review scope](SECURITY-REVIEW-SCOPE.md)). SAML 2.0 sign-in is
experimental in 1.0 and off by default ([SAML 2.0 connections](SAML.md)).

The source code, releases and issue tracker live at
[github.com/specianic/anvil-id](https://github.com/specianic/anvil-id).

## Where to start

- **Building an app on AnvilID:** [Test your app against AnvilID](guides/testing-your-app.md)
  (`anvilid dev`, seeding, sign-in in tests, CI) and the framework [quickstarts](quickstarts/README.md).
- **Running AnvilID:** [Operating AnvilID](OPERATIONS.md) covers deployment, configuration keys,
  backups, high availability and metrics. [Upgrading](UPGRADING.md) lists what changes between
  releases.
- **Managing tenants as code:** [Declarative tenant configuration](CONFIG-YAML.md).
- **Connecting applications and services:** [MCP servers](MCP.md), [Webhooks](WEBHOOKS.md),
  [Organizations and enterprise SSO](ORGANIZATIONS.md) and [SAML 2.0 connections](SAML.md).
- **How it is designed:** the [product requirements](PRD.md) and the [architecture](ARCHITECTURE.md).
- **Release artifacts and how to verify them:** [Releasing](RELEASING.md).
