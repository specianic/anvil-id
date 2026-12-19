# SAML 2.0 connections (experimental)

Added in 1.0, **experimental**. An organization can sign its users in through its own SAML 2.0
identity provider (IdP), with AnvilID acting as the service provider (SP). This guide states
exactly what is supported, what AnvilID checks, how the implementation is tested, and what still
has to happen before SAML loses the experimental label. Organizations, domains and routing are
described in [ORGANIZATIONS.md](ORGANIZATIONS.md).

## Status: experimental and off by default

SAML is behind the operator key **`saml_experimental`** (`ANVILID_SAML_EXPERIMENTAL`,
`--saml-experimental`), default **`false`**.

- **Off:** every SAML route (`/ui/login/saml/…`, `/saml/{slug}/metadata`) answers `404`. Creating
  a SAML connection, importing IdP metadata, enabling a stored SAML connection or changing one
  answers `403` (`feature_disabled`). Disabling and deleting still work, so a SAML connection can
  always be turned off. Domains routed to a SAML connection are not routed (their users get the
  password step), and the tenant view reports `features.saml: false`.
- **On:** the server logs a warning at start and `anvilid config validate` prints it. The console
  marks every SAML connection **Experimental**.

**Why it stays off by default through 1.0** (decision Q3): XML signature wrapping and parser
differentials are well-known attack classes against SAML service providers, and the risk sits in
exactly the code this feature adds: the XML parser, canonicalisation, the signature verifier
and the logic that decides which element was signed. AnvilID uses a pure-Rust stack for this
(below), and its own SAML layer is new. The attack corpus described below passes in CI, but a
passing corpus shows that the known attacks fail, not that no unknown one succeeds. SAML stays
experimental until the planned external security review (1.x) and a real-IdP interop run (the
[checklist](#real-idp-interop-checklist-template) at the end) are done. Turn it on only for
organizations that need it, and prefer OIDC when the IdP offers both.

## Supported profile

AnvilID implements one narrow profile and refuses everything else.

| Aspect | Supported | Not supported |
|---|---|---|
| Initiation | SP-initiated Web Browser SSO | **IdP-initiated SSO is refused** (decision Q4): an unsolicited response has no matching pending request and fails |
| Request binding | HTTP-Redirect `AuthnRequest`, **unsigned** (raw DEFLATE, base64, `SAMLRequest` + `RelayState`) | Signed AuthnRequests, POST binding for requests |
| Response binding | HTTP-POST to the ACS | Artifact binding, Redirect binding for responses |
| Signatures | The **Assertion must be signed**. The Response may be signed in addition; if it is, that signature must verify too. A response signed only at the Response level is refused | Unsigned assertions |
| Signature algorithms | RSA-SHA256/384/512, ECDSA-SHA256/384 | SHA-1, HMAC, any other method |
| Digests | SHA-256/384/512 | SHA-1 |
| Canonicalisation and transforms | Exclusive C14N (without comments), with exactly the enveloped-signature transform followed by exclusive C14N | Inclusive C14N, C14N with comments, XPath, XSLT, any other or extra transform |
| Keys | 1 to 3 pinned IdP signing certificates per connection (rollover); only their public keys are used | Keys or certificates from `KeyInfo`, `RetrievalMethod`, certificate chains or trust stores |
| Encryption | None | `EncryptedAssertion`, `EncryptedID`, `EncryptedAttribute` (refused) |
| Logout | None | Single Logout (SLO) |
| NameID | `persistent`, `emailAddress`, `unspecified` (requested format configurable) | `transient` (refused: it cannot identify a returning user) |
| Attributes | `email`, `given_name`, `family_name`, `name`, each mapped from an attribute `Name` or `FriendlyName`; the first value is used | Other attributes are ignored |
| SP metadata | Unsigned, served at `{issuer}/saml/{slug}/metadata` | Signed SP metadata |
| IdP metadata | Imported once from pasted XML or an https URL (fetched through the guarded outbound client, at most 1 MiB) to fill the fields | Automatic metadata refresh: re-import to pick up new certificates |

The SP values of a connection (also shown in the console with copy buttons, and in the API under
`sp`):

| Value | Form |
|---|---|
| SP entity ID (the IdP's audience) | `{issuer}/saml/{slug}` |
| ACS URL (the IdP's reply URL, also `Recipient` and `Destination`) | `{issuer}/ui/login/saml/{slug}/acs` |
| SP metadata | `{issuer}/saml/{slug}/metadata` |

`{issuer}` is the tenant's issuer (for example `https://id.example.net/t/acme`) and `{slug}` the
connection slug.

## Setting up a connection

With the flag on, an organization admin or a tenant admin (see
[ORGANIZATIONS.md](ORGANIZATIONS.md#organization-admins)):

```sh
# 1. Optional: let AnvilID read the IdP metadata (nothing is stored)
curl -sX POST "$ANVIL/api/admin/v1/tenants/acme/organizations/globex/connections/saml-metadata" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"url": "https://idp.example.com/saml/metadata"}'
# -> {"idp_entity_id": "...", "sso_url": "https://...", "signing_certs": ["-----BEGIN CERTIFICATE-----..."], "metadata_url": "..."}

# 2. Create the connection
curl -sX POST "$ANVIL/api/admin/v1/tenants/acme/organizations/globex/connections" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "globex-saml", "display_name": "Globex",
       "config": {"type": "saml",
                  "idp_entity_id": "https://idp.example.com/entity",
                  "sso_url": "https://idp.example.com/saml/sso",
                  "signing_certs": ["-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----"],
                  "name_id_format": "persistent",
                  "attributes": {"email": "email", "given_name": "given_name", "family_name": "family_name"}}}'
```

- `idp_entity_id`: 1 to 1024 bytes. `sso_url` and `metadata_url` must be `https`.
- `signing_certs`: 1 to 3 PEM blocks of one `CERTIFICATE` each, at most 16 KiB each. Expired
  certificates are accepted (the console warns), because only the pinned public key matters.
- IdP metadata must contain an IdP SSO descriptor with an HTTP-Redirect SSO endpoint over https
  and at least one signing certificate. Metadata URLs pass the outbound policy (no private,
  loopback or link-local destinations unless allow-listed by the operator).
- A SAML connection has no secret (`PUT …/secret` answers `422`). SAML connections exist only
  in organizations; the tenant-level connection API refuses them.
- `send_login_hint` (console: "Send the email entered at sign-in to the IdP"; the same key in
  the admin API and tenant YAML) is off by default. When it is on, the AuthnRequest carries a
  `<saml:Subject>` whose `<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">`
  is the email address the user typed on the email-first page, or the OIDC `login_hint` that
  domain discovery routed to this connection (normalized to lowercase). A sign-in that did not
  come through domain discovery (`organization=…`, or the connection's own sign-in button) sends
  no Subject. The `NameIDPolicy` is unchanged. The hint is
  advisory: an IdP may use it to prefill its login form, may ignore it, or, per SAML Profiles
  §4.1.4.1, may answer with an error status when the person who signs in is someone else. The
  identity always comes from the verified assertion, never from the hint. What the tested IdPs
  do with it is in [Automated interop (CI)](#automated-interop-ci).

Then configure the application at the IdP with the SP entity ID and ACS URL from the response,
verify a domain and route it to the connection (ORGANIZATIONS.md). Users on that domain are sent
to the IdP from the email-first page; a request with `organization=globex` goes straight to the
IdP when the connection is the organization's only enabled one.

## What AnvilID checks

### The browser binding

1. **Start** (`POST /ui/login/saml/{slug}/start?flow=`, CSRF-bound to the sign-in flow): AnvilID
   creates a request id (`_` + 32 hex characters), stores it in the flow with the hash of a
   59-byte `RelayState` (flow id plus a random nonce) and sets the same `SameSite=Lax` binding
   cookie as upstream OIDC sign-in. `ForceAuthn="true"` is sent when the authorization request has
   `prompt=login`. The pending request expires after 10 minutes.
2. **ACS** (`POST /ui/login/saml/{slug}/acs`): outside the cross-site form protection, because the
   IdP posts from its own origin. It reads and sets no cookie. The body limit is 256 KiB (`413`
   above). The `RelayState` must name a live flow and match the stored hash, the flow's pending
   request must exist and be for this connection, and it is consumed once by compare-and-swap. A
   valid response seals only the extracted identity into the flow.
3. **Continue** (`GET /ui/login/saml/{slug}/continue`): requires the binding cookie of the browser
   that started the sign-in, then completes like every upstream sign-in (account linking, MFA
   policy, session, `amr: ["fed"]`).

### The XML document

Before the signature library sees the document, AnvilID parses it once with DTDs forbidden
(no `DOCTYPE`, no entities, internal or external), a depth limit of 64 and a markup cap, and runs a
strict profile check on that one parsed document:

- exactly one `Response` root (SAML 2.0) with only the expected children; exactly one `Assertion`
  anywhere in the document, as a direct child of the `Response`; no `Advice`, no processing
  instructions, no duplicate attributes, no duplicate ids across every id attribute name;
- the Assertion signature sits at its schema position (right after the Assertion's `Issuer`), the
  optional Response signature right after the Response `Issuer`; no other signature anywhere;
- each signature has exactly one `Reference`, whose `URI` is `#` plus the id of its parent element
  (no empty, external, file or other-element reference), the allowed algorithms and transforms
  above, non-empty digest and signature values, no `Object` and no key retrieval;
- no encrypted elements; `NameID` and attribute values must be plain text (a comment or element
  inside them is refused).

The signature is then verified (bergshamra-dsig on aws-lc) against the configured certificates
only, the verified reference must resolve to the pinned Assertion node, and every claim is read
from that verified node and nowhere else.

### The assertion

After the signature, in this order (each failure has its own reason code in the audit event
`saml_login_failed`; the user always sees one generic error page):

| Check | Reason code |
|---|---|
| Response `Destination` equals the ACS URL | `destination_mismatch` |
| Response `InResponseTo` equals the pending request id | `in_response_to_mismatch` |
| Status is `Success` | `status_not_success` |
| Response `Issuer`, if present, equals the IdP entity ID | `response_issuer_mismatch` |
| `IssueInstant` present, not in the future beyond the skew, not older than 1 hour | `issue_instant_invalid` |
| Assertion id present (the replay guard needs it) | `missing_assertion_id` |
| Assertion `Issuer` equals the IdP entity ID | `assertion_issuer_mismatch` |
| `NameID` present and not blank; not `transient` | `empty_name_id`, `transient_name_id` |
| A bearer `SubjectConfirmation` exists | `no_bearer_confirmation` |
| Its `Recipient` equals the ACS URL | `recipient_mismatch` |
| Its `InResponseTo` equals the request id | `confirmation_in_response_to_mismatch` |
| Its `NotOnOrAfter` is present and not passed | `confirmation_missing_not_on_or_after`, `confirmation_expired` |
| `Conditions` present, with `NotOnOrAfter`; `NotBefore` reached; not expired | `missing_conditions`, `conditions_missing_not_on_or_after`, `not_yet_valid`, `conditions_expired` |
| An `AudienceRestriction` exists, and every one contains the SP entity ID | `missing_audience_restriction`, `audience_mismatch` |
| An `AuthnStatement` exists | `missing_authn_statement` |
| The assertion id was not seen before | `replay` |

The clock skew is 90 seconds. **Replay protection:** the assertion id is recorded in the database
replay guard (keyed by a hash of the IdP entity ID and the assertion id) until the assertion's
`NotOnOrAfter`, at most one hour. Because the guard is in the database, a response replayed to
another node of the same installation is refused as well.

XML-level reason codes: `size`, `parse`, `dtd`, `structure`, `duplicate_id`, `encrypted`,
`signature_profile`, `algorithm`, `signature`, `untrusted_key`. Flow-level codes: `relay_state`
(also covers unsolicited, IdP-initiated responses), `no_pending_request`, `expired`,
`connection_mismatch`, `connection_disabled`, `binding`, `state_invalid`, `encoding`.

### The account

A SAML sign-in completes through the same code as organization OIDC connections
([ORGANIZATIONS.md](ORGANIZATIONS.md#enterprise-oidc-connections)): the subject is the `NameID`;
the asserted email is trusted only when its domain is one of the organization's verified domains
(SAML has no `email_verified`, so the verified domain alone decides); just-in-time accounts get
the membership and default roles; another organization's domain never auto-links.

## Testing: the attack corpus is necessary, not sufficient

- **Attack corpus** (`crates/anvil-web/tests/security_saml.rs`, runs in CI): 67 cases, each
  asserting its exact reason code. They cover the eight classic XML signature wrapping shapes
  (XSW1-XSW8) and variants (signed assertion moved into `Extensions`, `Advice`,
  `SubjectConfirmationData`, a signature `Object`), signature exclusion, key injection through
  `KeyInfo`, comment and element injection in `NameID` and attributes, namespace and prefix
  tricks, parser differentials, void canonicalisation, algorithm downgrades (SHA-1, HMAC, other
  canonicalisations and transforms), external and file references, DTDs and entity expansion,
  duplicate ids, encrypted elements, oversized and deeply nested documents. Several cases are
  documents the signature library alone accepts; AnvilID's profile check refuses them.
- **Adapter and flow tests:** `saml_xml_adapter.rs` (every extracted field, certificate rollover,
  metadata import), `saml_login.rs` (start, ACS, continue, replay across instances, unsolicited
  responses, binding cookie, expiry, the flag), and unit tests for every assertion check.
- **Fuzzing:** `saml_response_parse` and `saml_metadata_parse` run in the nightly fuzz workflow.
- **Browser e2e:** `tests/e2e/specs/saml.spec.ts` signs in through a local mock IdP
  (`tests/e2e/lib/mock-saml-idp.ts`).
- **Real-IdP interop:** `tests/e2e/specs/saml-interop.spec.ts` signs in through Keycloak,
  SimpleSAMLphp and Shibboleth IdP containers in CI; see
  [Automated interop (CI)](#automated-interop-ci).

A green corpus proves that the attacks we know about fail. It does not prove that none we have not
thought of succeeds, and it says nothing about interoperability with real IdPs. Hence the
experimental flag, the external review and the checklist below.

## Automated interop (CI)

The `saml-interop` workflow runs on every pull request that touches code, on every push to `main`
and on release tags. It starts three SAML IdPs from pinned container images, provisions them
without interaction from the templates in `tests/saml-interop/` with keys and passwords generated
for that run, and has a real browser sign in to AnvilID through each IdP's own login page. Run it
locally with `just saml-interop` (Docker and Node.js needed), and free the disk afterwards with
`just saml-interop-clean images=1`. Each run uploads a results file listing every scenario per
IdP, with the observed signature algorithms and NameID format.

| IdP | Image | Version | Signing setups exercised | Checklist rows automated |
|---|---|---|---|---|
| Keycloak | `quay.io/keycloak/keycloak:26.8.2` | 26.8.2 | assertion signed; Response and assertion signed (accepted); Response only, nothing signed, RSA-SHA1, encrypted assertion (refused) | 1-10, 12-16 |
| SimpleSAMLphp | `cirrusid/simplesamlphp:v2.5.3.1.20261023T014150` | 2.5.3.1 | Response and assertion signed; assertion only (accepted); Response only, encrypted assertion (refused) | 1-10, 13, 14, 16 |
| Shibboleth IdP | `i2incommon/shib-idp:5.2.3_20261117_rocky9_multiarch` | 5.2.3 | Response and assertion signed (accepted); the default Response-only signing (refused) | 1-10, 14, 16 |

The images are pinned by digest in `tests/saml-interop/compose.yml`. For each IdP the tests
prove: metadata import by https URL (row 2); the AuthnRequest AnvilID sends (Issuer, ACS,
`persistent` NameID policy, `ForceAuthn` only with `prompt=login`); a just-in-time user with the
mapped email, given and family name, the email trusted on the organization's verified domain, the
membership with the organization's default role and the organization in the token (rows 1, 4-6);
the same link and `sub` on a second sign-in in a fresh browser (row 7); `prompt=login` makes the
IdP ask for credentials again (row 8); IdP-initiated sign-in from the IdP's own endpoint is refused
(row 9); the captured response replayed after the sign-in is refused (row 10; audited
`relay_state`, because that sign-in's flow is finished; the assertion-id replay guard itself is
covered by `saml_login.rs`); the assertion is signed with SHA-256 or stronger
(row 3); and every success and refusal is audited with its reason (row 16). For Keycloak only, they
also prove certificate rollover in the order above and the refusal of a connection pinned only to
the retired key (row 12), the organization's MFA policy after a SAML sign-in (row 15), and that an
asserted address outside the organization's verified domains gets no account in a tenant with
closed registration.

**Login hint (`send_login_hint`).** Scenario 1 proves that the default AuthnRequest has no
Subject. A further scenario turns the setting on for the main connection, starts from the
email-first page with the user's address, and checks that the AuthnRequest carries that address as
`<saml:NameID Format="…:emailAddress">` (with the `persistent` NameID policy unchanged). It then
records what the IdP did, and turns the setting off again. Observed results:

| IdP | Image | Observed behaviour | AnvilID | Date |
|---|---|---|---|---|
| Keycloak | `keycloak:26.8.2` | **Prefilled**: the login form's user name field held the address. After signing in (the test realm allows user names only, so the test replaced it with the user name), the response was `Success` and the user was the same as without the hint. | 1.2.0 pre-release (`main` at b51a127), local run | 2026-12-19 |
| SimpleSAMLphp | `simplesamlphp:v2.5.3.1.20261023T014150` | **Ignored**: the login form was empty, and the sign-in completed as without the hint. | 1.2.0 pre-release (`main` at b51a127), local run | 2026-12-19 |
| Shibboleth IdP | `shib-idp:5.2.3_20261117_rocky9_multiarch` | **Refused**: the IdP showed no login form and answered with status `Requester` / `UnknownPrincipal`. Its log reports that subject canonicalization of the requested `emailAddress` NameID failed. AnvilID showed its generic SAML error (audit `saml_login_failed`, reason `structure`). | 1.2.0 pre-release (`main` at b51a127), local run | 2026-12-19 |

Images are the pinned ones from the table above. With the configuration in `tests/saml-interop/`,
**leave `send_login_hint` off for Shibboleth IdP**: with it on, nobody can sign in through that
connection. A Shibboleth deployment configured to canonicalize an `emailAddress` subject might
behave differently, but this was not tested. No other IdP has been tested with the hint.

**IdP settings the tests use** (what each IdP needed to work with AnvilID's profile):

- **Keycloak:** in the SAML client, turn off "Client signature required" (AnvilID sends unsigned
  AuthnRequests), keep "Sign assertions" on, set the NameID format to `persistent` (with "Force
  name ID format"), and add user-property mappers for email, first and last name. Keycloak's
  `persistent` NameID stayed the same for one user across sign-ins.
- **SimpleSAMLphp:** add the `saml:PersistentNameID` authentication filter to the hosted IdP. Its
  default NameID is `transient`, which AnvilID refuses. Assertion signing is on by default.
- **Shibboleth IdP:** set `signAssertions="true"` on the `SAML2.SSO` profile for the AnvilID
  relying party. The default signs only the Response, which AnvilID refuses (`signature_profile`).
  Turn encryption off for AnvilID (it has no encryption key), enable the persistent NameID
  generator, and map the attributes by their `FriendlyName` (`mail`, `givenName`, `sn`).

**Not automated, and why:**

- Clock skew (row 11): none of the images can shift its clock.
- Wrong audience or recipient, expired assertions, XML signature wrapping and the other attack
  shapes: a correctly configured IdP cannot produce them. The attack corpus
  (`security_saml.rs`) and the mock-IdP browser tests cover them.
- Encryption, Single Logout, group mapping and automatic metadata refresh: AnvilID does not
  support them. The tests prove only the refusals listed above.
- Microsoft Entra ID, Okta and Google Workspace are cloud services and cannot run in CI; they stay
  on the manual checklist.

These automated runs complement the manual checklist below. They do not remove the experimental
label; that stays the owner's decision (Q3).

## Dependencies and the `chrono` exception

The SAML stack is `bergshamra-dsig` / `bergshamra-keys` / `bergshamra-xml` 0.12 for XML signatures
(built with `default-features = false, features = ["aws-lc"]`, so all signature cryptography runs on
aws-lc-rs, the project's single crypto backend), `uppsala` as the only XML parser, `flate2`
(pure-Rust backend) for the Redirect binding, and AnvilID's own SAML layer on top. No C XML
security library is used (`samael`/`xmlsec` stay banned).

`bergshamra-keys` depends on `tsp-ltv` (its X.509 trust facade), which depends on `chrono`.
`chrono` is otherwise banned (ARCHITECTURE §2: one time library, `time`). `deny.toml` has exactly
one exception for it, scoped with `wrappers = ["tsp-ltv"]`, so no other crate may pull it in and
AnvilID's own code stays on `time`. `cargo tree -i chrono` must show `tsp-ltv` as the only
parent. AnvilID pins the IdP keys and skips X.509 time and chain checks, so certificate
validity is never judged with `chrono` types. This exception is flagged for the owner's review
(ARCHITECTURE §20, D4).

## Decisions

- **Q3: experimental flag.** SAML stays behind `saml_experimental`, off by default, in 1.0, even
  with the corpus green, until the planned external security review and a real-IdP interop run. The
  flag is removed in a 1.x release only after both.
- **Q4: IdP-initiated SSO.** Refused in 1.0. Every response must answer a pending request of the
  same browser flow (`InResponseTo`, `RelayState`, binding cookie).
- Unsigned AuthnRequests: AnvilID holds no SP signing key; the response checks
  (`InResponseTo`, `Destination`, `Recipient`, audience) bind the response to the request.

## Real-IdP interop results

### Okta (2026-12-19, AnvilID 1.1.1)

Run by the project owner against Okta (Integrator Free plan, hosted service as of the date above),
with AnvilID 1.1.1 on a public deployment behind a TLS reverse proxy, in a dedicated test tenant and
organization with a verified test domain. SP-initiated sign-in started from the email-first page.

| # | Result | Notes |
|---|---|---|
| 1 | Pass | SAML 2.0 app with the SP entity ID and ACS URL |
| 2 | Pass | Imported from the IdP metadata URL; entity ID, SSO URL and one certificate filled in |
| 3 | Pass | Response and assertion signed, RSA-SHA256 |
| 4 | Pass | `persistent` |
| 5 | Pass | `email`, `given_name`, `family_name` (see note below) |
| 6 | Pass | Just-in-time user, link and organization membership created; email trusted on the verified domain |
| 7 | Pass | Second sign-in used the existing link; no new user |
| 8 | Pass (partly) | `prompt=login` sent `ForceAuthn`, and the IdP asked for the password again despite its session; the final sign-in of that attempt was not completed |
| 9 | Pass | Sign-in started from the IdP refused with the generic error (`relay_state`) |
| 10 | Not run manually | Covered by the attack corpus and the CI interop suite |
| 11 | Not run manually | Covered by the attack corpus |
| 12 | Not run | |
| 13 | Pass | Encrypted assertion refused (`encrypted`); sign-in worked again after encryption was turned off |
| 14 | Pass | Assertion unsigned, response signed: refused (`signature_profile`) |
| 15 | Not run | |
| 16 | Pass | `saml_login_succeeded` for every sign-in, and `saml_login_failed` with the reasons above |

Notes:

- The free plan only allows profile emails on the account owner's domain. The IdP therefore sent the
  username, which is on the verified test domain, as the `email` attribute.
- The IdP asks for the username again after the email-first page, because AnvilID's AuthnRequest
  carries no hint about the user. This is a usability gap, not a security one; passing the entered
  email is planned.
- A browser reload of the response page was refused (`no_pending_request`).

## Real-IdP interop checklist (template)

To be completed in Phase 7 for each IdP before the experimental label is removed. Record the IdP
version or service date, who ran it, and the result of every row. Use a fresh tenant, a verified
test domain and test accounts only; never paste production metadata or certificates into issues.

IdPs to cover: Microsoft Entra ID, Okta, Google Workspace, Keycloak.

| # | Step | Entra ID | Okta | Google Workspace | Keycloak |
|---|---|---|---|---|---|
| 1 | Create the SAML application at the IdP with the SP entity ID and ACS URL from AnvilID | | | | |
| 2 | Import the IdP metadata into AnvilID (URL or pasted XML); entity ID, SSO URL and certificate filled in | | | | |
| 3 | Assertion signing enabled at the IdP; algorithm used (must be SHA-256 or stronger) | | | | |
| 4 | NameID format sent; it is `persistent`, `emailAddress` or `unspecified` and stable for one user | | | | |
| 5 | Attribute names for email, given name and family name; mapping set in AnvilID | | | | |
| 6 | SP-initiated sign-in from the email-first page: just-in-time user, link and membership created; email trusted on the verified domain | | | | |
| 7 | Second sign-in of the same user signs in through the existing link | | | | |
| 8 | `prompt=login` sends `ForceAuthn`, and the IdP asks for credentials again | | | | |
| 9 | IdP-initiated sign-in (from the IdP's app portal) is refused with the generic error | | | | |
| 10 | Replaying a captured response is refused (`replay` or `relay_state`) | | | | |
| 11 | Clock skew within 90 seconds is accepted | | | | |
| 12 | Certificate rollover: add the new certificate as a second entry, switch the IdP, remove the old one; sign-in works throughout | | | | |
| 13 | Encrypted assertions turned on at the IdP are refused (`encrypted`), and work again when turned off | | | | |
| 14 | Response-only signing (assertion unsigned) is refused (`signature_profile`) | | | | |
| 15 | Organization MFA policy applies after a SAML sign-in | | | | |
| 16 | Audit shows `saml_login_succeeded` and, for every failure above, `saml_login_failed` with the expected reason | | | | |

Notes per IdP (settings that had to be changed, error messages seen):

- Entra ID:
- Okta: see [Real-IdP interop results](#real-idp-interop-results).
- Google Workspace:
- Keycloak:
