//! Account security page and AccountService (AUTH-04, AUTH-05, ADM-04) on the selected backend
//! (`ANVILID_TEST_DB`): passkey registration, TOTP enrolment with recovery codes, regeneration,
//! removal, and the rejections (no session, CSRF, cross-site, stale session, garbage ceremonies,
//! replayed challenges, other users' credentials).
//!
//! A positive passkey registration through the page needs a real authenticator (Playwright, plan
//! 03-26); here the ceremony port is replaced by a test double for the service-level tests.

mod support;
mod ui_helpers;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anvil_core::error::CoreError;
use anvil_core::model::{
    ActorKind, AuditAction, AuditQuery, BrowserSession, CounterOutcome, CredentialId,
    CredentialKind, FlowId, MfaPolicy, NewPasskey, RecoveryCodeHash, RequestContext, SecretHash,
    TOTP_SEED_PURPOSE, Tenant, TenantSettings, UserId, credential_aad,
};
use anvil_core::ports::{
    Challenge, Clock as _, PasskeyCeremonies, PasskeyError, PasskeyUser, RegisteredPasskey,
    RelyingParty,
};
use anvil_core::service::account::{
    AccountError, AccountFailure, AccountService, SettingsBinding, StartedSettings,
};
use anvil_jose::encoding::{b64url, secret_hash};
use anvil_jose::recovery_code::{normalize_recovery_code, recovery_code_hash};
use axum::body::Body;
use axum::http::{Method, Request, header};
use secrecy::ExposeSecret as _;
use support::{TestApp, TestResponse, csrf_from, location};
use ui_helpers::*;

const EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "correct horse battery";
const PAGE: &str = "/ui/account/security";

// ---------------------------------------------------------------------------------------------
// Helpers (test code only)
// ---------------------------------------------------------------------------------------------

/// An app with a registered user who is signed in (session cookie in the jar).
async fn signed_in() -> TestApp {
    let app = TestApp::new().await;
    register(&app, "", EMAIL, PASSWORD).await;
    let resp = login(&app, "", EMAIL, PASSWORD).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert!(session_cookie(&app).is_some());
    app
}

async fn user_id(app: &TestApp, email: &str) -> UserId {
    app.storage()
        .users()
        .get_by_email(default_tenant(app).id, email)
        .await
        .expect("lookup")
        .expect("user exists")
        .id
}

/// The session of the jar's session cookie.
async fn current_session(app: &TestApp) -> BrowserSession {
    let (_, token) = session_cookie(app).expect("session cookie");
    app.storage()
        .sessions()
        .get_active(
            default_tenant(app).id,
            &SecretHash(secret_hash(&token)),
            app.clock().now(),
        )
        .await
        .expect("session lookup")
        .expect("active session")
}

/// The `action` of the form with `id`, as a path.
fn action_of(app: &TestApp, html: &str, form_id: &str) -> String {
    let start = html
        .find(&format!("<form id=\"{form_id}\""))
        .unwrap_or_else(|| panic!("form #{form_id} in {html}"));
    let marker = "action=\"";
    let a = html[start..].find(marker).expect("action") + start + marker.len();
    let b = html[a..].find('"').expect("quoted") + a;
    to_path(app, &html[a..b].replace("&amp;", "&"))
}

fn flow_of(path: &str) -> FlowId {
    let id = path.split("flow=").nth(1).expect("flow parameter");
    FlowId(uuid::Uuid::parse_str(id).expect("flow id"))
}

async fn flow_state(app: &TestApp, flow: FlowId) -> Option<String> {
    app.storage()
        .flows()
        .get(default_tenant(app).id, flow, app.clock().now())
        .await
        .expect("flow lookup")
        .map(|f| f.state)
}

async fn open_page(app: &TestApp) -> String {
    let resp = app.get(PAGE).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    resp.html()
}

async fn post(app: &TestApp, path: &str, pairs: &[(&str, &str)]) -> TestResponse {
    app.post_form(path, pairs).await
}

fn element_attr_texts(html: &str, open: &str, close: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find(open) {
        rest = &rest[i + open.len()..];
        let end = rest.find(close).expect("element closes");
        out.push(rest[..end].to_owned());
        rest = &rest[end..];
    }
    out
}

fn recovery_codes_on(html: &str) -> Vec<String> {
    element_attr_texts(html, "<li><code>", "</code>")
}

/// RFC 4648 base32 (no padding) decoder.
fn base32_decode(s: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let v = ALPHABET.iter().position(|&a| a == c).expect("base32 char") as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s) for `step`.
fn totp_code(secret: &[u8], step: u64) -> String {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let h = tag.as_ref();
    let offset = usize::from(h[h.len() - 1] & 0x0f);
    let bin = (u32::from(h[offset]) & 0x7f) << 24
        | u32::from(h[offset + 1]) << 16
        | u32::from(h[offset + 2]) << 8
        | u32::from(h[offset + 3]);
    format!("{:06}", bin % 1_000_000)
}

fn current_step(app: &TestApp) -> u64 {
    u64::try_from(app.clock().now().unix_timestamp()).expect("positive") / 30
}

fn hash_of(app: &TestApp, code: &str) -> RecoveryCodeHash {
    let normalized = normalize_recovery_code(code).expect("valid code");
    RecoveryCodeHash(recovery_code_hash(app.kek(), &normalized))
}

async fn consume(app: &TestApp, user: UserId, code: &str) -> bool {
    app.storage()
        .users()
        .consume_recovery_code(
            default_tenant(app).id,
            user,
            &hash_of(app, code),
            app.clock().now(),
            None,
        )
        .await
        .expect("consume")
}

/// Events recorded by signing in (the `signed_in` helpers register and log in users). The account
/// tests assert their own events exactly and ignore only these.
/// Sign-in side effects of the helpers. `SessionRevoked` is one of them: signing a second user
/// in within the same browser revokes the first user's session (session switch, 04-16).
fn is_sign_in_event(action: AuditAction) -> bool {
    matches!(
        action,
        AuditAction::UserRegistered
            | AuditAction::LoginSucceeded
            | AuditAction::LoginFailed
            | AuditAction::SessionRevoked
    )
}

/// The audit log of the default tenant, newest first, without the sign-in events of the helpers.
async fn audit_actions(app: &TestApp) -> Vec<(AuditAction, ActorKind)> {
    app.storage()
        .audit()
        .query(
            default_tenant(app).id,
            &AuditQuery {
                limit: 100,
                ..AuditQuery::default()
            },
        )
        .await
        .expect("audit query")
        .items
        .into_iter()
        .filter(|e| !is_sign_in_event(e.action))
        .map(|e| (e.action, e.actor.kind))
        .collect()
}

fn assert_no_store(resp: &TestResponse) {
    assert_eq!(resp.header("cache-control"), Some("no-store"));
}

// ---------------------------------------------------------------------------------------------
// HTTP: access, page contract, CSRF, re-authentication
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn without_a_session_every_route_sends_the_user_to_sign_in() {
    let app = TestApp::new().await;
    let resp = app.get(PAGE).await;
    assert_eq!(resp.status, 303);
    assert_eq!(
        location(&resp),
        format!(
            "{}/ui/login?return_to=%2Fui%2Faccount%2Fsecurity",
            app.issuer(None)
        )
    );
    for path in [
        "/ui/account/security/totp",
        "/ui/account/security/passkey",
        "/ui/account/security/recovery-codes",
    ] {
        let resp = post(&app, path, &[("csrf_token", "x")]).await;
        assert_eq!(resp.status, 303, "{path}");
    }
    let resp = post(&app, "/ui/account/security/passkey/options", &[]).await;
    assert_eq!(resp.status, 401);
}

#[tokio::test]
async fn page_lists_credentials_and_loads_webauthn_js_without_inline_script() {
    let app = signed_in().await;
    let resp = app.get(PAGE).await;
    assert_eq!(resp.status, 200);
    assert_no_store(&resp);
    let csp = resp.header("content-security-policy").expect("csp");
    assert!(csp.contains("script-src 'self'") && csp.contains("default-src 'none'"));
    assert!(csp.contains("font-src 'self';"), "{csp}");
    assert!(!csp.contains("unsafe"), "{csp}");
    assert!(flow_cookie(&app).is_some(), "a settings flow is started");
    let html = resp.html();
    for id in [
        "id=\"passkey-register\"",
        "id=\"label\"",
        "id=\"response\"",
        "id=\"passkey-register-submit\"",
        "id=\"totp-begin\"",
        "id=\"totp-begin-submit\"",
        "id=\"passkeys-empty\"",
        "aria-current=\"page\"",
        "data-webauthn=\"register\"",
        "data-webauthn-status",
    ] {
        assert!(html.contains(id), "{id}");
    }
    assert!(
        html.contains(
            "data-options-url=\"https://op.test/ui/account/security/passkey/options?flow="
        )
    );
    // Exactly one script element: the self-hosted webauthn.js, no inline code or handlers.
    let scripts = element_attr_texts(&html, "<script", "</script>");
    assert_eq!(
        scripts,
        vec![" src=\"/assets/webauthn.js\" defer>".to_owned()]
    );
    assert!(!html.contains(" onclick=") && !html.contains(" style="));
    assert!(!html.contains("id=\"account-reauth\""), "fresh session");

    // A stored passkey is listed with its label, creation time and "never used".
    let tenant = default_tenant(&app);
    let user = user_id(&app, EMAIL).await;
    app.storage()
        .users()
        .create_passkey(
            tenant.id,
            user,
            &fake_passkey(b"listed-cred", "Work laptop"),
        )
        .await
        .expect("store passkey");
    let html = open_page(&app).await;
    assert!(html.contains("Work laptop"));
    assert!(html.contains("2026-11-25 12:00 UTC"));
    assert!(html.contains(">Never<"));
    assert!(!html.contains("id=\"passkeys-empty\""));
}

#[tokio::test]
async fn posts_without_csrf_with_a_wrong_token_or_cross_site_are_rejected() {
    let app = signed_in().await;
    let html = open_page(&app).await;
    let action = action_of(&app, &html, "totp-begin");
    let csrf = csrf_from(&html);
    let flow = flow_of(&action);
    let before = flow_state(&app, flow).await.expect("flow");

    for pairs in [vec![], vec![("csrf_token", "wrong")]] {
        let resp = post(&app, &action, &pairs).await;
        assert_eq!(resp.status, 403, "{pairs:?}");
        assert_eq!(error_key(&resp.html()).as_deref(), Some("csrf"));
    }
    // Missing flow parameter.
    let resp = post(&app, "/ui/account/security/totp", &[("csrf_token", &csrf)]).await;
    assert_eq!(resp.status, 403);

    // Cross-site browser submission with the right token: stopped by the Fetch-Metadata layer.
    let body = format!("csrf_token={csrf}");
    let resp = app
        .send(
            Request::builder()
                .method(Method::POST)
                .uri(&action)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("sec-fetch-site", "cross-site")
                .body(Body::from(body))
                .expect("request"),
        )
        .await;
    assert_eq!(resp.status, 403);
    assert_eq!(error_key(&resp.html()).as_deref(), Some("csrf"));

    // Without the flow cookie (another browser) the token alone is not enough.
    let mut jar_without_flow = app.cookies();
    jar_without_flow.retain(|k, _| !k.contains("anvil_flow_"));
    let cookie = jar_without_flow
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let resp = app
        .send(
            Request::builder()
                .method(Method::POST)
                .uri(&action)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie)
                .body(Body::from(format!("csrf_token={csrf}")))
                .expect("request"),
        )
        .await;
    assert_eq!(resp.status, 403);

    // The options endpoint checks the token too (form field or header).
    let options = to_path(&app, &attr(&html, "data-options-url"));
    let resp = post(&app, &options, &[("csrf_token", "wrong")]).await;
    assert_eq!(resp.status, 403);

    assert_eq!(
        flow_state(&app, flow).await.as_deref(),
        Some(before.as_str())
    );
    assert!(
        app.storage()
            .users()
            .totp(default_tenant(&app).id, user_id(&app, EMAIL).await)
            .await
            .expect("totp")
            .is_none()
    );
}

fn attr(html: &str, name: &str) -> String {
    let marker = format!("{name}=\"");
    let a = html.find(&marker).expect("attribute") + marker.len();
    let b = html[a..].find('"').expect("quoted") + a;
    html[a..b].replace("&amp;", "&")
}

#[tokio::test]
async fn a_stale_session_must_sign_in_again_and_changes_nothing() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    let user = user_id(&app, EMAIL).await;
    app.storage()
        .users()
        .create_passkey(tenant.id, user, &fake_passkey(b"stale-cred", "Phone"))
        .await
        .expect("store passkey");
    // Open the page 10 minutes after sign-in (the flow lives 15 minutes from here) …
    app.clock().advance(Duration::from_secs(10 * 60));
    let html = open_page(&app).await;
    let csrf = csrf_from(&html);
    let totp = action_of(&app, &html, "totp-begin");
    let flow = flow_of(&totp);
    let passkey_id = app
        .storage()
        .users()
        .passkeys(tenant.id, user)
        .await
        .expect("passkeys")[0]
        .id;
    let delete = action_of(&app, &html, &format!("credential-delete-{passkey_id}"));
    let options = to_path(&app, &attr(&html, "data-options-url"));
    let before = flow_state(&app, flow).await.expect("flow");

    // … and submit 16 minutes after sign-in.
    app.clock().advance(Duration::from_secs(6 * 60));
    for path in [&totp, &delete] {
        let resp = post(&app, path, &[("csrf_token", &csrf)]).await;
        assert_eq!(resp.status, 400, "{path}: {}", resp.text());
        let html = resp.html();
        assert_eq!(
            message_keys(&html),
            vec!["account.reauth_required".to_owned()]
        );
        assert!(html.contains("id=\"link-reauth\""));
        assert!(
            html.contains("href=\"https://op.test/ui/login?return_to=%2Fui%2Faccount%2Fsecurity\"")
        );
    }
    let resp = post(&app, &options, &[("csrf_token", &csrf)]).await;
    assert_eq!(resp.status, 400);
    assert_eq!(json_body(&resp)["error"], "account.reauth_required");

    assert_eq!(
        flow_state(&app, flow).await.as_deref(),
        Some(before.as_str())
    );
    assert_eq!(
        app.storage()
            .users()
            .passkeys(tenant.id, user)
            .await
            .expect("passkeys")
            .len(),
        1
    );
    assert!(
        app.storage()
            .users()
            .totp(tenant.id, user)
            .await
            .expect("totp")
            .is_none()
    );
    assert!(audit_actions(&app).await.is_empty());

    // Signing in again restores access. The stored passkey counts as a second factor, and this
    // fake one has no authenticator to answer it, so the tenant's MFA policy is turned off for
    // the password-only sign-in (the second-factor passkey is tested in `flow_mfa_policy.rs`).
    let tenant = default_tenant(&app);
    set_settings(
        &app,
        tenant.id,
        TenantSettings {
            mfa_policy: MfaPolicy::Off,
            ..tenant.settings.clone()
        },
    )
    .await;
    let resp = login(&app, "", EMAIL, PASSWORD).await;
    assert_eq!(
        message_keys(&resp.html()),
        vec!["login.signed_in".to_owned()],
        "signed in again"
    );
    let html = open_page(&app).await;
    assert!(!html.contains("id=\"account-reauth\""));
    let resp = post(
        &app,
        &action_of(&app, &html, "totp-begin"),
        &[("csrf_token", &csrf_from(&html))],
    )
    .await;
    assert_eq!(resp.status, 200);
}

fn json_body(resp: &TestResponse) -> serde_json::Value {
    support::json(resp)
}

#[tokio::test]
async fn an_expired_settings_flow_shows_a_fresh_page() {
    let app = signed_in().await;
    let html = open_page(&app).await;
    let action = action_of(&app, &html, "totp-begin");
    let csrf = csrf_from(&html);
    app.clock().advance(Duration::from_secs(15 * 60));
    let resp = post(&app, &action, &[("csrf_token", &csrf)]).await;
    // Expired flow and stale session coincide here; the flow is checked first.
    assert_eq!(resp.status, 400);
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.flow_expired".to_owned()]
    );
    assert_ne!(
        action_of(&app, &resp.html(), "totp-begin"),
        action,
        "new flow"
    );
}

// ---------------------------------------------------------------------------------------------
// HTTP: TOTP and recovery codes (no JavaScript)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn totp_enrolment_recovery_codes_regeneration_and_removal() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    let user = user_id(&app, EMAIL).await;
    let html = open_page(&app).await;
    let csrf = csrf_from(&html);
    let begin = action_of(&app, &html, "totp-begin");
    let flow = flow_of(&begin);

    // Begin: QR code (inline SVG) and the key grouped in fours.
    let resp = post(&app, &begin, &[("csrf_token", &csrf)]).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_no_store(&resp);
    let html = resp.html();
    assert!(html.contains("<svg") && html.contains("role=\"img\""));
    assert!(html.contains("autocomplete=\"one-time-code\""));
    assert!(html.contains("id=\"totp-confirm-submit\""));
    let grouped = element_text(&html, "totp-secret");
    assert!(grouped.split(' ').all(|g| g.len() <= 4), "{grouped}");
    let base32: String = grouped.split_whitespace().collect();
    let secret = base32_decode(&base32);
    assert_eq!(secret.len(), 20);

    // The flow holds only the sealed secret.
    let state = flow_state(&app, flow).await.expect("flow");
    assert!(state.contains("pending_totp"), "{state}");
    assert!(
        !state.contains(&base32) && !state.contains(&b64url(&secret)),
        "{state}"
    );
    assert!(
        app.storage()
            .users()
            .totp(tenant.id, user)
            .await
            .expect("totp")
            .is_none(),
        "nothing persisted yet"
    );

    // A wrong code keeps the pending secret and shows the same key again.
    let step = current_step(&app);
    let right = totp_code(&secret, step);
    let wrong = format!(
        "{:06}",
        (right.parse::<u32>().expect("digits") + 500_000) % 1_000_000
    );
    let confirm = action_of(&app, &html, "totp-confirm");
    let resp = post(&app, &confirm, &[("csrf_token", &csrf), ("code", &wrong)]).await;
    assert_eq!(resp.status, 400);
    let html = resp.html();
    assert_eq!(
        message_keys(&html),
        vec!["account.totp_invalid_code".to_owned()]
    );
    assert!(html.contains("aria-invalid=\"true\""));
    assert_eq!(element_text(&html, "totp-secret"), grouped);
    assert_eq!(
        flow_state(&app, flow).await.as_deref(),
        Some(state.as_str())
    );

    // The right code enrols and shows 10 recovery codes once.
    let resp = post(&app, &confirm, &[("csrf_token", &csrf), ("code", &right)]).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_no_store(&resp);
    let html = resp.html();
    assert_eq!(
        message_keys(&html),
        vec!["account.totp_enrolled".to_owned()]
    );
    assert!(html.contains("autocomplete=\"off\""));
    let codes = recovery_codes_on(&html);
    assert_eq!(codes.len(), 10);
    assert!(html.contains(&codes.join("\n")), "copyable block");

    // Stored: seed sealed under the credential AAD, 10 codes, the confirming step used.
    let totp = app
        .storage()
        .users()
        .totp(tenant.id, user)
        .await
        .expect("totp")
        .expect("enrolled");
    let opened = app
        .kek()
        .open(
            TOTP_SEED_PURPOSE,
            &credential_aad(totp.id),
            &totp.secret_enc,
        )
        .expect("seed opens under the credential AAD");
    assert_eq!(opened.as_slice(), secret.as_slice());
    assert_eq!(
        app.storage()
            .users()
            .recovery_codes_remaining(tenant.id, user)
            .await
            .expect("count"),
        10
    );
    let replay = app
        .storage()
        .users()
        .advance_totp_step(tenant.id, user, step, app.clock().now())
        .await
        .expect("advance");
    assert_eq!(
        replay,
        CounterOutcome::Stale,
        "the enrolment code cannot sign in again"
    );
    let state = flow_state(&app, flow).await.expect("flow");
    assert!(!state.contains("pending_totp"), "{state}");

    // Re-submitting (reload) does not show the codes again.
    let resp = post(&app, &confirm, &[("csrf_token", &csrf), ("code", &right)]).await;
    assert_eq!(resp.status, 400);
    let html = resp.html();
    assert_eq!(
        message_keys(&html),
        vec!["account.totp_not_pending".to_owned()]
    );
    assert!(recovery_codes_on(&html).is_empty());
    assert!(codes.iter().all(|c| !html.contains(c.as_str())));

    // The page shows TOTP status and remaining codes, never the codes; a second enrolment is
    // refused.
    let html = open_page(&app).await;
    assert_eq!(element_text(&html, "recovery-codes-count"), "10");
    assert!(codes.iter().all(|c| !html.contains(c.as_str())));
    assert!(!html.contains("id=\"totp-begin\""));
    let csrf = csrf_from(&html);

    assert!(consume(&app, user, &codes[0]).await);

    // Regenerate (confirmed): new set, old codes stop working.
    let resp = post(
        &app,
        &action_of(&app, &html, "recovery-codes-regenerate"),
        &[("csrf_token", &csrf), ("confirm", "yes")],
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.recovery_codes_regenerated".to_owned()]
    );
    let fresh = recovery_codes_on(&resp.html());
    assert_eq!(fresh.len(), 10);
    assert!(fresh.iter().all(|c| !codes.contains(c)));
    assert!(!consume(&app, user, &codes[1]).await, "old set invalidated");
    assert!(consume(&app, user, &fresh[0]).await);

    // Remove TOTP: recovery codes go with it.
    let delete = action_of(&app, &html, &format!("credential-delete-{}", totp.id));
    let resp = post(&app, &delete, &[("csrf_token", &csrf), ("confirm", "yes")]).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.totp_removed".to_owned()]
    );
    assert!(
        app.storage()
            .users()
            .totp(tenant.id, user)
            .await
            .expect("totp")
            .is_none()
    );
    assert_eq!(
        app.storage()
            .users()
            .recovery_codes_remaining(tenant.id, user)
            .await
            .expect("count"),
        0
    );
    assert!(!consume(&app, user, &fresh[1]).await);

    // Regenerating without TOTP is refused, with or without the confirmation (nobody is asked to
    // confirm what would fail).
    for pairs in [
        vec![("csrf_token", csrf.as_str())],
        vec![("csrf_token", csrf.as_str()), ("confirm", "yes")],
    ] {
        let resp = post(
            &app,
            &action_of(&app, &html, "recovery-codes-regenerate"),
            &pairs,
        )
        .await;
        assert_eq!(resp.status, 400);
        assert_eq!(
            message_keys(&resp.html()),
            vec!["account.totp_required".to_owned()]
        );
    }

    let actions: Vec<AuditAction> = audit_actions(&app)
        .await
        .into_iter()
        .map(|(a, k)| {
            assert_eq!(k, ActorKind::User);
            a
        })
        .collect();
    assert_eq!(
        actions,
        vec![
            AuditAction::TotpRemoved,
            AuditAction::RecoveryCodesRegenerated,
            AuditAction::TotpEnrolled
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// HTTP: passkeys
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn passkey_options_require_discoverable_credentials_and_exclude_existing_ones() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    let user = user_id(&app, EMAIL).await;
    app.storage()
        .users()
        .create_passkey(tenant.id, user, &fake_passkey(b"existing-cred", "Old key"))
        .await
        .expect("store passkey");
    let html = open_page(&app).await;
    let csrf = csrf_from(&html);
    let options = to_path(&app, &attr(&html, "data-options-url"));
    let flow = flow_of(&options);

    let resp = post(&app, &options, &[("csrf_token", &csrf)]).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(resp.header("content-type"), Some("application/json"));
    assert_no_store(&resp);
    let body = json_body(&resp);
    let pk = &body["publicKey"];
    assert_eq!(pk["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(pk["authenticatorSelection"]["userVerification"], "required");
    assert_eq!(pk["rp"]["id"], "op.test");
    assert_eq!(pk["user"]["name"], EMAIL);
    let excluded: Vec<&str> = pk["excludeCredentials"]
        .as_array()
        .expect("exclude list")
        .iter()
        .map(|c| c["id"].as_str().expect("id"))
        .collect();
    assert_eq!(excluded, vec![b64url(b"existing-cred").as_str()]);
    assert!(
        flow_state(&app, flow)
            .await
            .expect("flow")
            .contains("pending_passkey")
    );

    // The header form of the CSRF token works as well.
    let resp = app
        .send(
            Request::builder()
                .method(Method::POST)
                .uri(&options)
                .header("sec-fetch-site", "same-origin")
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .expect("request"),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
}

#[tokio::test]
async fn garbage_or_unrequested_passkey_responses_store_nothing() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    let user = user_id(&app, EMAIL).await;
    let html = open_page(&app).await;
    let csrf = csrf_from(&html);
    let finish = action_of(&app, &html, "passkey-register");
    let options = to_path(&app, &attr(&html, "data-options-url"));
    let flow = flow_of(&finish);

    // No challenge was requested.
    let resp = post(
        &app,
        &finish,
        &[("csrf_token", &csrf), ("response", "{}"), ("label", "x")],
    )
    .await;
    assert_eq!(resp.status, 400);
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.passkey_failed".to_owned()]
    );

    // A challenge, then garbage: rejected, and the challenge is used up.
    assert_eq!(
        post(&app, &options, &[("csrf_token", &csrf)]).await.status,
        200
    );
    for response in ["garbage", "{\"id\":\"AAAA\",\"type\":\"public-key\"}"] {
        let resp = post(
            &app,
            &finish,
            &[
                ("csrf_token", &csrf),
                ("response", response),
                ("label", "Key"),
            ],
        )
        .await;
        assert_eq!(resp.status, 400, "{}", resp.text());
        assert_eq!(
            message_keys(&resp.html()),
            vec!["account.passkey_failed".to_owned()]
        );
        assert!(
            !flow_state(&app, flow)
                .await
                .expect("flow")
                .contains("pending_passkey")
        );
    }

    // An over-long label is refused before the challenge is touched.
    assert_eq!(
        post(&app, &options, &[("csrf_token", &csrf)]).await.status,
        200
    );
    let long = "x".repeat(65);
    let resp = post(
        &app,
        &finish,
        &[
            ("csrf_token", &csrf),
            ("response", "garbage"),
            ("label", &long),
        ],
    )
    .await;
    assert_eq!(resp.status, 400);
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.invalid_label".to_owned()]
    );
    assert!(
        flow_state(&app, flow)
            .await
            .expect("flow")
            .contains("pending_passkey")
    );

    assert!(
        app.storage()
            .users()
            .passkeys(tenant.id, user)
            .await
            .expect("passkeys")
            .is_empty()
    );
    assert!(audit_actions(&app).await.is_empty());
}

#[tokio::test]
async fn removing_a_passkey_works_without_javascript_and_only_for_its_owner() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    let user = user_id(&app, EMAIL).await;
    register(&app, "", "bob@example.com", PASSWORD).await;
    login(&app, "", EMAIL, PASSWORD).await;
    let bob = user_id(&app, "bob@example.com").await;
    let mine = fake_passkey(b"alice-cred", "Mine");
    let his = fake_passkey(b"bob-cred", "His");
    app.storage()
        .users()
        .create_passkey(tenant.id, user, &mine)
        .await
        .expect("store");
    app.storage()
        .users()
        .create_passkey(tenant.id, bob, &his)
        .await
        .expect("store");

    let html = open_page(&app).await;
    let csrf = csrf_from(&html);
    let mine_action = action_of(&app, &html, &format!("credential-delete-{}", mine.id));
    assert!(
        !html.contains(&his.id.to_string()),
        "other users' passkeys are not listed"
    );

    // Bob's credential id in Alice's form: not found, nothing deleted.
    let his_action = mine_action.replace(&mine.id.to_string(), &his.id.to_string());
    let bad = mine_action.replace(&mine.id.to_string(), "not-a-uuid");
    for pairs in [
        vec![("csrf_token", csrf.as_str())],
        vec![("csrf_token", csrf.as_str()), ("confirm", "yes")],
    ] {
        let resp = post(&app, &his_action, &pairs).await;
        assert_eq!(resp.status, 400);
        assert_eq!(
            message_keys(&resp.html()),
            vec!["account.credential_not_found".to_owned()]
        );
        assert!(!resp.html().contains("id=\"form-confirm\""));
        assert_eq!(post(&app, &bad, &pairs).await.status, 400);
    }
    assert_eq!(
        app.storage()
            .users()
            .passkeys(tenant.id, bob)
            .await
            .expect("passkeys")
            .len(),
        1
    );

    let resp = post(
        &app,
        &mine_action,
        &[("csrf_token", &csrf), ("confirm", "yes")],
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.passkey_removed".to_owned()]
    );
    assert!(resp.html().contains("id=\"passkeys-empty\""));
    assert!(
        app.storage()
            .users()
            .passkeys(tenant.id, user)
            .await
            .expect("passkeys")
            .is_empty()
    );
    assert_eq!(
        audit_actions(&app).await,
        vec![(AuditAction::PasskeyRemoved, ActorKind::User)]
    );
}

/// 07.1-21 (U-M13): the account TOTP enrolment offers the QR code's otpauth:// URI as a link
/// (#link-otpauth) for a phone that cannot scan its own screen. The link is auto-escaped, only on
/// the no-store enrolment page (with a wrong code too), never on the overview.
#[tokio::test]
async fn otpauth_link_only_on_no_store_enrolment_pages() {
    let app = signed_in().await;
    let html = open_page(&app).await;
    assert!(!html.contains("link-otpauth"), "not on the overview");
    assert!(!html.contains("otpauth:"), "not on the overview");
    let csrf = csrf_from(&html);
    let resp = post(
        &app,
        &action_of(&app, &html, "totp-begin"),
        &[("csrf_token", &csrf)],
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_no_store(&resp);
    let page = resp.html();
    let href = |page: &str| {
        let marker = "id=\"link-otpauth\" href=\"";
        let a = page.find(marker).expect("#link-otpauth") + marker.len();
        let b = page[a..].find('"').expect("quoted") + a;
        page[a..b].to_owned()
    };
    let raw = href(&page);
    // Auto-escaped attribute: no raw '&' or '<' can break out of it.
    assert!(!raw.contains('<') && !raw.contains('"'), "{raw}");
    assert!(
        !raw.replace("&amp;", "").replace("&#x2f;", "").contains('&'),
        "{raw}"
    );
    let decoded = raw.replace("&amp;", "&").replace("&#x2f;", "/");
    assert!(decoded.starts_with("otpauth://totp/"), "{decoded}");
    let base32: String = element_text(&page, "totp-secret")
        .split_whitespace()
        .collect();
    assert!(decoded.contains(&format!("secret={base32}")), "{decoded}");

    // A wrong code shows the same link again (still no-store).
    let resp = post(
        &app,
        &action_of(&app, &page, "totp-confirm"),
        &[("csrf_token", &csrf), ("code", "000000")],
    )
    .await;
    assert_eq!(resp.status, 400);
    assert_no_store(&resp);
    assert_eq!(href(&resp.html()), raw);
}

/// Enrols TOTP through the page (no JavaScript); returns the recovery codes shown.
async fn enrol_totp(app: &TestApp) -> Vec<String> {
    let html = open_page(app).await;
    let csrf = csrf_from(&html);
    let resp = post(
        app,
        &action_of(app, &html, "totp-begin"),
        &[("csrf_token", &csrf)],
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let page = resp.html();
    let base32: String = element_text(&page, "totp-secret")
        .split_whitespace()
        .collect();
    let code = totp_code(&base32_decode(&base32), current_step(app));
    let resp = post(
        app,
        &action_of(app, &page, "totp-confirm"),
        &[("csrf_token", &csrf), ("code", &code)],
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    recovery_codes_on(&resp.html())
}

/// The passkey, the TOTP and all 10 recovery codes of `user` are still there.
async fn assert_unchanged(app: &TestApp, user: UserId) {
    let tenant = default_tenant(app).id;
    let users = app.storage().users();
    assert_eq!(
        users.passkeys(tenant, user).await.expect("passkeys").len(),
        1,
        "passkey kept"
    );
    assert!(
        users.totp(tenant, user).await.expect("totp").is_some(),
        "TOTP kept"
    );
    assert_eq!(
        users
            .recovery_codes_remaining(tenant, user)
            .await
            .expect("count"),
        10,
        "codes kept"
    );
}

/// The `action` of the confirmation form (`#form-confirm`), as a path.
fn confirm_action(app: &TestApp, html: &str) -> String {
    action_of(app, html, "form-confirm")
}

/// The confirmation step (07.1-21, U-M12) of every destructive action on the security page:
/// removing a passkey, removing the authenticator app and new recovery codes. Without
/// `confirm=yes` the POST answers the question (same action, same CSRF token, no-store) and
/// changes nothing; a confirmed POST without a valid binding is refused (403) and changes
/// nothing; the confirmed POST with the page's binding performs it.
#[tokio::test]
async fn destructive_post_without_confirm_changes_nothing() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    let user = user_id(&app, EMAIL).await;
    let key = fake_passkey(b"confirm-cred", "Work <laptop>");
    app.storage()
        .users()
        .create_passkey(tenant.id, user, &key)
        .await
        .expect("store passkey");
    let codes = enrol_totp(&app).await;
    assert_eq!(codes.len(), 10);
    let totp_id = app
        .storage()
        .users()
        .totp(tenant.id, user)
        .await
        .expect("totp")
        .expect("enrolled")
        .id;

    let html = open_page(&app).await;
    let csrf = csrf_from(&html);
    let actions = [
        (
            action_of(&app, &html, &format!("credential-delete-{}", key.id)),
            "remove-passkey",
        ),
        (
            action_of(&app, &html, &format!("credential-delete-{totp_id}")),
            "remove-totp",
        ),
        (
            action_of(&app, &html, "recovery-codes-regenerate"),
            "regenerate-recovery-codes",
        ),
    ];
    for (action, id) in &actions {
        for confirm in [None, Some(""), Some("no")] {
            let mut pairs = vec![("csrf_token", csrf.as_str())];
            if let Some(c) = confirm {
                pairs.push(("confirm", c));
            }
            let resp = post(&app, action, &pairs).await;
            assert_eq!(resp.status, 200, "{id} {confirm:?}: {}", resp.text());
            assert_no_store(&resp);
            let page = resp.html();
            assert!(page.contains(&format!("data-action=\"{id}\"")), "{page}");
            assert!(page.contains("name=\"confirm\" value=\"yes\""), "{page}");
            assert!(page.contains("id=\"link-confirm-cancel\""), "{page}");
            assert_eq!(csrf_from(&page), csrf, "same binding");
            assert_eq!(&confirm_action(&app, &page), action, "same action and flow");
            assert!(
                !page.contains("<li><code>"),
                "no codes before the confirmation"
            );
            if *id == "remove-passkey" {
                assert!(page.contains("Work &lt;laptop&gt;"), "{page}");
                assert!(!page.contains("Work <laptop>"), "escaped");
            }
            assert_unchanged(&app, user).await;
        }
        // Confirmed, but with a wrong or missing token: the csrf page, nothing changed.
        for pairs in [
            vec![("csrf_token", "wrong"), ("confirm", "yes")],
            vec![("confirm", "yes")],
        ] {
            let resp = post(&app, action, &pairs).await;
            assert_eq!(resp.status, 403, "{id} {pairs:?}");
            assert_eq!(error_key(&resp.html()).as_deref(), Some("csrf"));
            assert_unchanged(&app, user).await;
        }
        // Confirmed, the right token, but without the flow cookie (another browser).
        let mut jar = app.cookies();
        jar.retain(|k, _| !k.contains("anvil_flow_"));
        let cookie = jar
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let resp = app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri(action.as_str())
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, cookie)
                    .body(Body::from(format!("csrf_token={csrf}&confirm=yes")))
                    .expect("request"),
            )
            .await;
        assert_eq!(resp.status, 403, "{id}");
        assert_unchanged(&app, user).await;
    }
    assert!(
        audit_actions(&app)
            .await
            .iter()
            .all(|(a, _)| *a == AuditAction::TotpEnrolled),
        "nothing but the enrolment was audited"
    );

    // Confirmed with the page's binding: performed.
    let resp = post(
        &app,
        &actions[2].0,
        &[("csrf_token", &csrf), ("confirm", "yes")],
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(recovery_codes_on(&resp.html()).len(), 10);
    let resp = post(
        &app,
        &actions[0].0,
        &[("csrf_token", &csrf), ("confirm", "yes")],
    )
    .await;
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.passkey_removed".to_owned()]
    );
    let resp = post(
        &app,
        &actions[1].0,
        &[("csrf_token", &csrf), ("confirm", "yes")],
    )
    .await;
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.totp_removed".to_owned()]
    );
    assert!(
        app.storage()
            .users()
            .totp(tenant.id, user)
            .await
            .expect("totp")
            .is_none()
    );
}

// ---------------------------------------------------------------------------------------------
// AccountService with a test double for the WebAuthn ceremonies
// ---------------------------------------------------------------------------------------------

fn fake_passkey(credential_id: &[u8], label: &str) -> NewPasskey {
    NewPasskey {
        id: anvil_core::model::CredentialId::new_v7(),
        credential_id: credential_id.to_vec(),
        passkey_json: "{}".into(),
        counter: 0,
        backup_eligible: false,
        label: label.into(),
        created_at: support::start_time(),
    }
}

/// Accepts any response whose text is the credential id; records the exclude lists.
#[derive(Default)]
struct FakeCeremonies {
    excluded: Mutex<Vec<Vec<Vec<u8>>>>,
}

impl PasskeyCeremonies for FakeCeremonies {
    fn start_registration(
        &self,
        _rp: &RelyingParty,
        _user: &PasskeyUser,
        exclude: &[Vec<u8>],
    ) -> Result<Challenge, CoreError> {
        self.excluded.lock().expect("lock").push(exclude.to_vec());
        Ok(Challenge {
            options_json: "{\"publicKey\":{}}".into(),
            state_json: format!(
                "{{\"challenge\":\"{}\"}}",
                anvil_jose::encoding::random_token()
            ),
        })
    }

    fn finish_registration(
        &self,
        _rp: &RelyingParty,
        response_json: &str,
        state_json: &str,
    ) -> Result<RegisteredPasskey, PasskeyError> {
        if response_json.is_empty() || !state_json.contains("challenge") {
            return Err(PasskeyError::Invalid);
        }
        Ok(RegisteredPasskey {
            credential_id: response_json.as_bytes().to_vec(),
            passkey_json: "{}".into(),
            counter: 0,
            backup_eligible: true,
        })
    }

    fn start_discoverable(&self, _rp: &RelyingParty) -> Result<Challenge, CoreError> {
        Err(CoreError::Internal("not used".into()))
    }

    fn identify(&self, _: &str) -> Result<anvil_core::ports::AssertionIdentity, PasskeyError> {
        Err(PasskeyError::Invalid)
    }

    fn finish_discoverable(
        &self,
        _: &RelyingParty,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<anvil_core::ports::VerifiedAssertion, PasskeyError> {
        Err(PasskeyError::Invalid)
    }
}

struct Fixture {
    app: TestApp,
    service: AccountService,
    fake: Arc<FakeCeremonies>,
    tenant: Tenant,
    session: BrowserSession,
    rp: RelyingParty,
}

async fn fixture() -> Fixture {
    let app = signed_in().await;
    let fake = Arc::new(FakeCeremonies::default());
    let service = AccountService {
        storage: app.storage_arc(),
        clock: Arc::new(SharedClock(app.clock().now())),
        kek: app.kek_arc(),
        passkeys: fake.clone(),
    };
    let tenant = default_tenant(&app);
    let session = current_session(&app).await;
    let rp = RelyingParty {
        rp_id: "op.test".into(),
        origin: "https://op.test".into(),
        name: "Default".into(),
    };
    Fixture {
        app,
        service,
        fake,
        tenant,
        session,
        rp,
    }
}

/// A fixed clock at the harness time (the service runs inside the sign-in window).
struct SharedClock(time::OffsetDateTime);

impl anvil_core::ports::Clock for SharedClock {
    fn now(&self) -> time::OffsetDateTime {
        self.0
    }
}

fn binding(s: &StartedSettings) -> SettingsBinding<'_> {
    SettingsBinding {
        flow_id: s.flow_id,
        cookie_token: Some(s.cookie_token.expose_secret()),
        csrf_token: s.csrf_token.expose_secret(),
    }
}

fn failure<T: std::fmt::Debug>(r: Result<T, AccountError>) -> AccountFailure {
    match r {
        Err(AccountError::Failure(f)) => f,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn passkey_challenge_is_single_use_even_concurrently_and_duplicates_conflict() {
    let f = fixture().await;
    let ctx = RequestContext::system();
    let started = f
        .service
        .start(f.tenant.id, &f.session)
        .await
        .expect("start");
    let b = binding(&started);

    // Registration with a trimmed label; the challenge cannot be reused.
    f.service
        .begin_passkey(&f.tenant, &f.session, &b, &f.rp)
        .await
        .expect("begin");
    let id = f
        .service
        .finish_passkey(
            &f.tenant,
            &f.session,
            &b,
            &f.rp,
            "cred-1",
            "  Laptop  ",
            &ctx,
        )
        .await
        .expect("finish");
    let stored = f
        .app
        .storage()
        .users()
        .passkeys(f.tenant.id, f.session.user_id)
        .await
        .expect("passkeys");
    assert_eq!(stored.len(), 1);
    assert_eq!((stored[0].id, stored[0].label.as_str()), (id, "Laptop"));
    assert_eq!(stored[0].credential_id, b"cred-1");
    assert_eq!(
        failure(
            f.service
                .finish_passkey(&f.tenant, &f.session, &b, &f.rp, "cred-2", "", &ctx)
                .await
        ),
        AccountFailure::PasskeyFailed
    );

    // The next options exclude the registered credential.
    f.service
        .begin_passkey(&f.tenant, &f.session, &b, &f.rp)
        .await
        .expect("begin");
    assert_eq!(
        f.fake.excluded.lock().expect("lock").last().cloned(),
        Some(vec![b"cred-1".to_vec()])
    );

    // Two concurrent finishes of one challenge: exactly one registers.
    let (r1, r2) = tokio::join!(
        f.service
            .finish_passkey(&f.tenant, &f.session, &b, &f.rp, "cred-a", "", &ctx),
        f.service
            .finish_passkey(&f.tenant, &f.session, &b, &f.rp, "cred-b", "", &ctx),
    );
    assert_eq!(
        usize::from(r1.is_ok()) + usize::from(r2.is_ok()),
        1,
        "{r1:?} {r2:?}"
    );
    let loser = if r1.is_ok() { r2 } else { r1 };
    assert_eq!(failure(loser), AccountFailure::PasskeyFailed);

    // A credential id already registered in the tenant (here: another user's) is rejected.
    let bob = {
        register(&f.app, "", "bob@example.com", PASSWORD).await;
        user_id(&f.app, "bob@example.com").await
    };
    f.app
        .storage()
        .users()
        .create_passkey(f.tenant.id, bob, &fake_passkey(b"bob-cred", "Bob"))
        .await
        .expect("store");
    f.service
        .begin_passkey(&f.tenant, &f.session, &b, &f.rp)
        .await
        .expect("begin");
    assert_eq!(
        failure(
            f.service
                .finish_passkey(&f.tenant, &f.session, &b, &f.rp, "bob-cred", "", &ctx)
                .await
        ),
        AccountFailure::PasskeyExists
    );
    assert_eq!(
        f.app
            .storage()
            .users()
            .passkeys(f.tenant.id, f.session.user_id)
            .await
            .expect("passkeys")
            .len(),
        2
    );
    let registered = audit_actions(&f.app)
        .await
        .into_iter()
        .filter(|(a, _)| *a == AuditAction::PasskeyRegistered)
        .count();
    assert_eq!(registered, 2);
}

#[tokio::test]
async fn binding_owner_and_kind_are_enforced() {
    let f = fixture().await;
    let started = f
        .service
        .start(f.tenant.id, &f.session)
        .await
        .expect("start");
    let ctx = RequestContext::system();

    // Wrong cookie or CSRF token: Forbidden.
    let wrong_csrf = SettingsBinding {
        csrf_token: "nope",
        ..binding(&started)
    };
    let no_cookie = SettingsBinding {
        cookie_token: None,
        ..binding(&started)
    };
    for b in [wrong_csrf, no_cookie] {
        let r = f.service.begin_totp(&f.tenant, &f.session, &b).await;
        assert!(
            matches!(r, Err(AccountError::Core(CoreError::Forbidden))),
            "{r:?}"
        );
    }

    // Another user's session cannot use this flow.
    let mut other = f.session.clone();
    other.user_id = UserId::new_v7();
    let r = f
        .service
        .begin_totp(&f.tenant, &other, &binding(&started))
        .await;
    assert!(
        matches!(r, Err(AccountError::Core(CoreError::Forbidden))),
        "{r:?}"
    );

    // A stale session is refused before anything changes.
    let mut stale = f.session.clone();
    stale.auth_time -= time::Duration::minutes(16);
    assert_eq!(
        failure(
            f.service
                .begin_passkey(&f.tenant, &stale, &binding(&started), &f.rp)
                .await
        ),
        AccountFailure::ReauthRequired
    );
    assert_eq!(
        failure(
            f.service
                .regenerate_recovery_codes(&f.tenant, &stale, &binding(&started), &ctx)
                .await
        ),
        AccountFailure::ReauthRequired
    );

    // Unknown flow: expired.
    let unknown = SettingsBinding {
        flow_id: FlowId::new_v7(),
        ..binding(&started)
    };
    assert_eq!(
        failure(f.service.begin_totp(&f.tenant, &f.session, &unknown).await),
        AccountFailure::FlowExpired
    );

    // A TOTP confirmation without a pending enrolment.
    assert_eq!(
        failure(
            f.service
                .confirm_totp(&f.tenant, &f.session, &binding(&started), "123456", &ctx)
                .await
        ),
        AccountFailure::TotpNotPending
    );

    // With the right binding the enrolment starts and is held sealed in the flow.
    f.service
        .begin_totp(&f.tenant, &f.session, &binding(&started))
        .await
        .expect("begin");
    let state = flow_state(&f.app, started.flow_id).await.expect("flow");
    assert!(state.contains("pending_totp"));
}

#[tokio::test]
async fn admin_list_and_remove_audit_with_an_admin_actor() {
    let f = fixture().await;
    let user = f.session.user_id;
    let ctx = RequestContext::system();
    let pk = fake_passkey(b"admin-cred", "Key");
    f.app
        .storage()
        .users()
        .create_passkey(f.tenant.id, user, &pk)
        .await
        .expect("store");

    let listed = f.service.admin_list(f.tenant.id, user).await.expect("list");
    let kinds: Vec<CredentialKind> = listed.iter().map(|c| c.kind).collect();
    assert!(kinds.contains(&CredentialKind::Password) && kinds.contains(&CredentialKind::Webauthn));
    assert!(matches!(
        f.service.admin_list(f.tenant.id, UserId::new_v7()).await,
        Err(CoreError::NotFound)
    ));

    // Wrong user, unknown id and the password are not removable.
    let password = listed
        .iter()
        .find(|c| c.kind == CredentialKind::Password)
        .expect("password")
        .id;
    for (u, id) in [
        (UserId::new_v7(), pk.id),
        (user, anvil_core::model::CredentialId::new_v7()),
        (user, password),
    ] {
        assert!(matches!(
            f.service
                .admin_remove(f.tenant.id, u, id, "admin-1", &ctx)
                .await,
            Err(CoreError::NotFound)
        ));
    }
    let kind = f
        .service
        .admin_remove(f.tenant.id, user, pk.id, "admin-1", &ctx)
        .await
        .expect("remove");
    assert_eq!(kind, CredentialKind::Webauthn);
    assert!(
        f.app
            .storage()
            .users()
            .passkeys(f.tenant.id, user)
            .await
            .expect("passkeys")
            .is_empty()
    );
    let events = f
        .app
        .storage()
        .audit()
        .query(
            f.tenant.id,
            &AuditQuery {
                limit: 10,
                ..AuditQuery::default()
            },
        )
        .await
        .expect("audit")
        .items
        .into_iter()
        .filter(|e| !is_sign_in_event(e.action))
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, AuditAction::PasskeyRemoved);
    assert_eq!(events[0].actor.kind, ActorKind::Admin);
    assert_eq!(events[0].actor.id.as_deref(), Some("admin-1"));
    assert_eq!(events[0].target, Some(pk.id.to_string()));
    assert!(password != pk.id);
}

/// The section of `html` from the element with `id` to the end of its `</div>` (method rows).
fn method_row<'a>(html: &'a str, id: &str) -> &'a str {
    let start = html
        .find(&format!("<div class=\"anvil-method-row\" id=\"{id}\">"))
        .unwrap_or_else(|| panic!("method row {id}: {html}"));
    let end = html[start..].find("</div>").expect("row end") + start;
    &html[start..end]
}

/// 09.3: the page is a list of method rows (title, description, status, action) under a 2-step
/// verification status line; passkeys are explained in one sentence; the passkey name field
/// belongs to the JavaScript-only Add form and is hidden with it (no orphan field without JS).
#[tokio::test]
async fn security_page_shows_method_rows_and_the_two_step_status() {
    let app = signed_in().await;
    let html = open_page(&app).await;
    assert!(
        html.contains("<p class=\"anvil-status-line\" id=\"two-step-status\" data-state=\"off\">2-step verification: <span class=\"anvil-status-off\">Off</span> <a id=\"two-step-cta\" href=\"#totp\">Set up 2-step verification</a></p>"),
        "{html}"
    );
    let passkeys = method_row(&html, "method-passkeys");
    assert!(
        passkeys.contains("<h2 class=\"anvil-method-title\" id=\"passkeys-heading\">Passkeys</h2>"),
        "{passkeys}"
    );
    assert!(passkeys.contains("id=\"passkeys-intro\""), "{passkeys}");
    assert!(passkeys.contains("instead of a password"), "{passkeys}");
    assert!(passkeys.contains("anvil-status-off"), "{passkeys}");
    let totp = method_row(&html, "method-totp");
    assert!(totp.contains("id=\"totp-status\""), "{totp}");
    assert!(
        totp.contains("<span class=\"anvil-status-off\">Not set up</span>"),
        "{totp}"
    );
    assert!(totp.contains("<form id=\"totp-begin\""), "{totp}");
    assert!(
        !html.contains("id=\"method-recovery-codes\""),
        "no codes without TOTP"
    );
    // The name field sits in the Add form, marked for the CSS that hides it with its button.
    let form = &html[html.find("<form id=\"passkey-register\"").expect("form")..];
    let form = &form[..form.find("</form>").expect("form end")];
    assert!(
        form.contains("<div class=\"anvil-field anvil-passkey-name\">"),
        "{form}"
    );
    assert!(form.contains("data-webauthn-trigger hidden"), "{form}");
    let css = app.get("/assets/anvil.css").await.text();
    assert!(
        css.contains(
            "form[data-webauthn]:has([data-webauthn-trigger][hidden]) .anvil-passkey-name"
        ),
        "the name field is hidden while the Add button is"
    );

    // With a passkey and the authenticator app: on, each row with its status and action.
    let tenant = default_tenant(&app);
    let user = user_id(&app, EMAIL).await;
    app.storage()
        .users()
        .create_passkey(tenant.id, user, &fake_passkey(b"rows-cred", "Phone"))
        .await
        .expect("store passkey");
    enrol_totp(&app).await;
    let html = open_page(&app).await;
    assert!(
        html.contains("id=\"two-step-status\" data-state=\"on\">2-step verification: <span class=\"anvil-status-ok\">On</span>"),
        "{html}"
    );
    let passkeys = method_row(&html, "method-passkeys");
    assert!(
        passkeys.contains("<span class=\"anvil-status-ok\">1 passkey</span>"),
        "{passkeys}"
    );
    let totp = method_row(&html, "method-totp");
    assert!(
        totp.contains("<span class=\"anvil-status-ok\">On</span>"),
        "{totp}"
    );
    assert!(totp.contains("class=\"anvil-button-danger\""), "{totp}");
    let codes = method_row(&html, "method-recovery-codes");
    assert!(
        codes.contains(
            "<h3 class=\"anvil-method-title\" id=\"recovery-codes-heading\">Recovery codes</h3>"
        ),
        "{codes}"
    );
    assert!(
        codes.contains("<strong id=\"recovery-codes-count\">10</strong>"),
        "{codes}"
    );
    assert!(
        codes.contains("<form id=\"recovery-codes-regenerate\""),
        "{codes}"
    );
    assert!(
        !html.contains("id=\"passkey-added-name\""),
        "only right after adding"
    );
}

/// A system-tenant user (a console administrator) signed in at `/t/system`.
async fn system_admin_signed_in() -> (TestApp, Tenant, UserId) {
    let app = TestApp::new().await;
    let tenant = system_tenant(&app);
    let mut settings = tenant.settings.clone();
    settings.registration = anvil_core::model::RegistrationMode::Open;
    set_settings(&app, tenant.id, settings).await;
    register(&app, "/t/system", EMAIL, PASSWORD).await;
    let resp = login(&app, "/t/system", EMAIL, PASSWORD).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let user = app
        .storage()
        .users()
        .get_by_email(tenant.id, EMAIL)
        .await
        .expect("lookup")
        .expect("admin")
        .id;
    (app, tenant, user)
}

/// The opening tag of the element with `id`.
fn open_tag<'a>(html: &'a str, id: &str) -> &'a str {
    let at = html
        .find(&format!("id=\"{id}\""))
        .unwrap_or_else(|| panic!("#{id} in {html}"));
    let start = html[..at].rfind('<').expect("tag start");
    let end = html[at..].find('>').expect("tag end") + at;
    &html[start..=end]
}

/// The `<p id="two-step-status">` line.
fn two_step_line(html: &str) -> &str {
    let start = html.find("id=\"two-step-status\"").expect("status line");
    &html[start..start + html[start..].find("</p>").expect("end")]
}

const WARNING: &str = "Console administrators should turn on 2-step verification.";

#[tokio::test]
async fn system_admin_without_two_step_gets_a_warning_and_the_set_up_action() {
    // 09.3-18 (N5): in the system tenant a user without passkey or TOTP sees the 2-step status
    // in the warning tone, a warning callout and the set-up action, on security and overview.
    let (app, tenant, user) = system_admin_signed_in().await;
    let html = app.get("/t/system/ui/account/security").await.html();
    let line = two_step_line(&html);
    assert!(
        line.contains("<span class=\"anvil-status-warn\">Off</span>"),
        "{line}"
    );
    assert!(
        line.contains("<a id=\"two-step-cta\" href=\"#totp\">"),
        "{line}"
    );
    assert_eq!(
        open_tag(&html, "two-step-warning"),
        "<p class=\"anvil-callout anvil-callout-warning\" id=\"two-step-warning\">"
    );
    assert!(
        html.contains(&format!("id=\"two-step-warning\">{WARNING}</p>")),
        "{html}"
    );

    let html = app.get("/t/system/ui/account/").await.html();
    assert!(
        open_tag(&html, "overview-two-step").contains("class=\"anvil-status-warn\""),
        "{html}"
    );
    assert!(
        html.contains(&format!("id=\"two-step-warning\">{WARNING}</p>")),
        "{html}"
    );
    let cta = open_tag(&html, "two-step-cta").replace("&#x2f;", "/");
    assert!(
        cta.contains("href=\"/t/system/ui/account/security#totp\""),
        "{cta}"
    );

    // With a passkey: no warning, the status is on.
    app.storage()
        .users()
        .create_passkey(tenant.id, user, &fake_passkey(b"admin-cred", "Admin key"))
        .await
        .expect("store passkey");
    for page in ["/t/system/ui/account/security", "/t/system/ui/account/"] {
        let html = app.get(page).await.html();
        assert!(!html.contains("id=\"two-step-warning\""), "{page}: {html}");
        assert!(!html.contains("id=\"two-step-cta\""), "{page}: {html}");
        assert!(!html.contains("anvil-status-warn\">Off"), "{page}");
    }
}

#[tokio::test]
async fn system_admin_with_totp_gets_no_warning() {
    let (app, _tenant, _user) = system_admin_signed_in().await;
    let html = app.get("/t/system/ui/account/security").await.html();
    let csrf = csrf_from(&html);
    let resp = post(
        &app,
        &action_of(&app, &html, "totp-begin"),
        &[("csrf_token", &csrf)],
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let page = resp.html();
    let base32: String = element_text(&page, "totp-secret")
        .split_whitespace()
        .collect();
    let code = totp_code(&base32_decode(&base32), current_step(&app));
    let resp = post(
        &app,
        &action_of(&app, &page, "totp-confirm"),
        &[("csrf_token", &csrf), ("code", &code)],
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    for page in ["/t/system/ui/account/security", "/t/system/ui/account/"] {
        let html = app.get(page).await.html();
        assert!(!html.contains("id=\"two-step-warning\""), "{page}: {html}");
    }
}

#[tokio::test]
async fn app_tenant_user_without_two_step_keeps_the_neutral_status() {
    let app = signed_in().await;
    let html = open_page(&app).await;
    assert!(!html.contains("id=\"two-step-warning\""), "{html}");
    let line = two_step_line(&html);
    assert!(
        line.contains("<span class=\"anvil-status-off\">Off</span>"),
        "{line}"
    );
    // "Off" always has its action (anchor to the authenticator app row, no JavaScript).
    assert!(
        line.contains("<a id=\"two-step-cta\" href=\"#totp\">"),
        "{line}"
    );
    let html = app.get("/ui/account/").await.html();
    assert!(!html.contains("id=\"two-step-warning\""), "{html}");
    assert!(
        open_tag(&html, "overview-two-step").contains("class=\"anvil-status-off\""),
        "{html}"
    );
}

/// The parts of the method row `id` (one macro: title, description, status, action).
fn row_parts(html: &str, id: &str) -> String {
    let start = html
        .find(&format!("<div class=\"anvil-method-row\" id=\"{id}\">"))
        .unwrap_or_else(|| panic!("method row {id}: {html}"));
    let action = html[start..]
        .find("class=\"anvil-method-action")
        .expect("action slot")
        + start;
    let end = html[action..].find("</div>\n</div>").expect("row end") + action;
    html[start..end].to_owned()
}

#[tokio::test]
async fn security_methods_share_one_row_structure() {
    // 09.3-18 (N4): passkeys, the authenticator app and recovery codes come from one macro with
    // the same parts; "Not set up" appears at most once per row.
    let app = signed_in().await;
    let html = open_page(&app).await;
    for id in ["method-passkeys", "method-totp"] {
        let row = row_parts(&html, id);
        for part in [
            "class=\"anvil-method-title\"",
            "class=\"anvil-method-desc anvil-muted\"",
            "class=\"anvil-method-status\"",
            // One action slot (the passkeys row's is also `--block`, 09.3-22).
            "class=\"anvil-method-action",
        ] {
            assert_eq!(row.matches(part).count(), 1, "{id}: {part}: {row}");
        }
        assert!(row.matches("Not set up").count() <= 1, "{id}: {row}");
    }
    assert!(
        html.contains("<span class=\"anvil-status-off\" id=\"passkeys-empty\">Not set up</span>"),
        "{html}"
    );
    assert!(!html.contains("You have no passkeys yet."), "{html}");
    // The passkey name field explains itself.
    assert!(
        html.contains("aria-describedby=\"passkey-name-hint\""),
        "{html}"
    );
    assert!(
        html.contains(
            "id=\"passkey-name-hint\">Helps you tell your passkeys apart, e.g. Work laptop.</p>"
        ),
        "{html}"
    );
    enrol_totp(&app).await;
    let html = open_page(&app).await;
    let row = row_parts(&html, "method-recovery-codes");
    for part in [
        "<h3 class=\"anvil-method-title\" id=\"recovery-codes-heading\">",
        "class=\"anvil-method-desc anvil-muted\" id=\"recovery-codes-intro\"",
        "class=\"anvil-method-status\" id=\"recovery-codes-remaining\"",
        "class=\"anvil-method-action\"",
    ] {
        assert!(row.contains(part), "{part}: {row}");
    }
    let css = app.get("/assets/anvil.css").await.text();
    for rule in [
        ".anvil-method-title",
        ".anvil-method-desc",
        ".anvil-method-status",
        ".anvil-method-action",
    ] {
        assert!(css.contains(rule), "{rule}");
    }
}

/// 09.3-22 (R1): the passkey action (name field, hint, button, status) is a block action under
/// the row's text, so it never sets the row's height; the one-button rows keep their action at
/// the end. The stylesheet gives the text lines their own height.
#[tokio::test]
async fn passkey_row_puts_its_multi_field_action_under_the_text() {
    let app = signed_in().await;
    let html = open_page(&app).await;
    let passkeys = method_row(&html, "method-passkeys");
    assert!(
        passkeys
            .contains("<div class=\"anvil-method-action anvil-method-action--block\">\n<form id=\"passkey-register\""),
        "{passkeys}"
    );
    let totp = method_row(&html, "method-totp");
    assert!(
        totp.contains("<div class=\"anvil-method-action\">\n<form id=\"totp-begin\""),
        "{totp}"
    );
    assert_eq!(
        html.matches("anvil-method-action--block").count(),
        1,
        "{html}"
    );
    let css = app.get("/assets/anvil.css").await.text();
    let rule = css
        .split("\n.anvil-method-row {")
        .nth(1)
        .expect("method row rule");
    let rule = &rule[..rule.find('}').expect("rule end")];
    assert!(
        rule.contains("grid-template-rows: auto auto 1fr;"),
        "{rule}"
    );
    assert!(rule.contains("align-content: start;"), "{rule}");
    let block = css
        .split(".anvil-method-action--block {")
        .nth(1)
        .expect("block action rule");
    let block = &block[..block.find('}').expect("rule end")];
    assert!(block.contains("grid-column: 1 / -1;"), "{block}");
    assert!(block.contains("grid-row: auto;"), "{block}");
    // R7: an empty WebAuthn status line takes no space on any page (not only the sign-in form).
    assert!(
        css.contains("[data-webauthn-status]:empty {\n  display: none;\n}"),
        "{css}"
    );
    assert!(
        !css.contains(".anvil-passkey p:empty"),
        "one rule for the empty status"
    );
}

/// 09.3-22: for a console administrator without 2-step verification the passkeys "Not set up"
/// takes the same warning tone as the authenticator app's; an app tenant keeps both neutral.
#[tokio::test]
async fn passkey_not_set_up_shares_the_warning_tone_with_the_authenticator_app() {
    let (app, _tenant, _user) = system_admin_signed_in().await;
    let html = app.get("/t/system/ui/account/security").await.html();
    assert_eq!(
        open_tag(&html, "passkeys-empty"),
        "<span class=\"anvil-status-warn\" id=\"passkeys-empty\">"
    );
    assert!(
        method_row(&html, "method-totp")
            .contains("<span class=\"anvil-status-warn\">Not set up</span>"),
        "{html}"
    );

    let app = signed_in().await;
    let html = open_page(&app).await;
    assert_eq!(
        open_tag(&html, "passkeys-empty"),
        "<span class=\"anvil-status-off\" id=\"passkeys-empty\">"
    );
    assert!(
        method_row(&html, "method-totp")
            .contains("<span class=\"anvil-status-off\">Not set up</span>"),
        "{html}"
    );
}

/// 1.3.1: a passkey can be renamed from its row without JavaScript. Only the owner's passkeys,
/// never the TOTP credential; the label rules of adding apply; no fresh sign-in is needed (a
/// display name only); the CSRF binding is enforced; the rename is audited.
#[tokio::test]
async fn renaming_a_passkey_works_without_javascript_and_only_for_its_owner() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    let user = user_id(&app, EMAIL).await;
    register(&app, "", "bob@example.com", PASSWORD).await;
    login(&app, "", EMAIL, PASSWORD).await;
    let bob = user_id(&app, "bob@example.com").await;
    let mine = fake_passkey(b"alice-rename", "Passkey");
    let his = fake_passkey(b"bob-rename", "His");
    for (owner, key) in [(user, &mine), (bob, &his)] {
        app.storage()
            .users()
            .create_passkey(tenant.id, owner, key)
            .await
            .expect("store");
    }
    let label_of = |owner: UserId, id: anvil_core::model::CredentialId| {
        let app = &app;
        async move {
            app.storage()
                .users()
                .passkeys(tenant.id, owner)
                .await
                .expect("passkeys")
                .into_iter()
                .find(|p| p.id == id)
                .map(|p| p.label)
        }
    };
    enrol_totp(&app).await;

    // Twenty minutes after sign-in: renaming needs no fresh sign-in.
    app.clock().advance(Duration::from_secs(20 * 60));
    let html = open_page(&app).await;
    let csrf = csrf_from(&html);
    assert!(
        html.contains(&format!(
            "<details class=\"anvil-rename\" id=\"passkey-rename-{}\"",
            mine.id
        )),
        "every passkey row has a rename disclosure"
    );
    assert!(
        html.contains(&format!("id=\"label-{}\" name=\"label\"", mine.id))
            && html.contains("value=\"Passkey\""),
        "the field is prefilled with the current name"
    );
    let action = action_of(&app, &html, &format!("credential-rename-{}", mine.id));

    // A missing or wrong CSRF token: the csrf page, nothing renamed.
    for pairs in [
        vec![("label", "Work laptop")],
        vec![("csrf_token", "wrong"), ("label", "Work laptop")],
    ] {
        let resp = post(&app, &action, &pairs).await;
        assert_eq!(resp.status, 403, "{}", resp.text());
    }
    assert_eq!(label_of(user, mine.id).await.as_deref(), Some("Passkey"));

    // Bob's passkey, the TOTP credential or garbage in Alice's form: not found.
    let totp_id = app
        .storage()
        .users()
        .totp(tenant.id, user)
        .await
        .expect("totp")
        .expect("enrolled")
        .id;
    for other in [
        his.id.to_string(),
        totp_id.to_string(),
        "not-a-uuid".to_owned(),
    ] {
        let path = action.replace(&mine.id.to_string(), &other);
        let resp = post(&app, &path, &[("csrf_token", &csrf), ("label", "Stolen")]).await;
        assert_eq!(resp.status, 400, "{other}: {}", resp.text());
        assert_eq!(
            message_keys(&resp.html()),
            vec!["account.credential_not_found".to_owned()]
        );
    }
    assert_eq!(label_of(bob, his.id).await.as_deref(), Some("His"));

    // Too long or with control characters: refused, nothing renamed.
    let long = "x".repeat(65);
    for bad in [long.as_str(), "bad\u{7}name"] {
        let resp = post(&app, &action, &[("csrf_token", &csrf), ("label", bad)]).await;
        assert_eq!(resp.status, 400, "{}", resp.text());
        assert_eq!(
            message_keys(&resp.html()),
            vec!["account.invalid_label".to_owned()]
        );
    }
    assert_eq!(label_of(user, mine.id).await.as_deref(), Some("Passkey"));

    let resp = post(
        &app,
        &action,
        &[("csrf_token", &csrf), ("label", "  Work laptop  ")],
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.passkey_renamed".to_owned()]
    );
    assert!(resp.html().contains("<bdi>Work laptop</bdi>"));
    assert_eq!(
        label_of(user, mine.id).await.as_deref(),
        Some("Work laptop")
    );
    assert_eq!(
        audit_actions(&app)
            .await
            .into_iter()
            .filter(|(a, _)| *a == AuditAction::PasskeyRenamed)
            .collect::<Vec<_>>(),
        vec![(AuditAction::PasskeyRenamed, ActorKind::User)]
    );
}

// ---------------------------------------------------------------------------------------------
// Last sign-in method guard on self-service passkey removal
// ---------------------------------------------------------------------------------------------

/// A user without a password (verified email) who is signed in through a session row created in
/// storage. Returns the user and the session cookie as `name=value`; requests for this user go
/// through [`as_carol`] (the jar keeps the flow cookie, the session cookie is sent explicitly).
async fn passwordless_signed_in(app: &TestApp) -> (UserId, String) {
    // The session cookie's name, from an ordinary sign-in that is then dropped.
    let (name, _) = session_cookie(app).expect("session cookie");
    app.clear_cookies();
    let tenant = default_tenant(app);
    let now = app.clock().now();
    let user = app
        .storage()
        .users()
        .create(
            tenant.id,
            &anvil_core::model::NewUser {
                id: UserId::new_v7(),
                email: "carol@example.com".into(),
                email_verified: true,
                username: None,
                claims: anvil_core::model::StandardClaims::default(),
                status: anvil_core::model::UserStatus::Active,
                created_at: now,
            },
            None,
            None,
            None,
        )
        .await
        .expect("create user");
    let token = anvil_jose::encoding::random_token();
    app.storage()
        .sessions()
        .create(
            tenant.id,
            &anvil_core::model::NewBrowserSession {
                id: anvil_core::model::SessionId::new_v7(),
                user_id: user.id,
                token_hash: SecretHash(secret_hash(&token)),
                auth_time: now,
                acr: "0".into(),
                amr: vec!["hwk".into()],
                created_at: now,
                expires_at: now + time::Duration::hours(8),
                idle_expires_at: now + time::Duration::hours(1),
                ip: None,
                user_agent: None,
            },
        )
        .await
        .expect("create session");
    (user.id, format!("{name}={token}"))
}

/// Sends `req` with the jar's cookies (minus any session cookie) and Carol's session cookie.
async fn as_carol(app: &TestApp, cookie: &str, mut req: Request<Body>) -> TestResponse {
    let mut cookies: Vec<String> = app
        .cookies()
        .into_iter()
        .filter(|(k, _)| !k.contains("anvil_session_"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    cookies.push(cookie.to_owned());
    req.headers_mut().insert(
        header::COOKIE,
        cookies.join("; ").parse().expect("cookie header"),
    );
    app.send(req).await
}

async fn carol_page(app: &TestApp, cookie: &str) -> String {
    let resp = as_carol(
        app,
        cookie,
        Request::get(PAGE).body(Body::empty()).expect("request"),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    resp.html()
}

/// Confirms the removal of credential `id` from the security page as Carol.
async fn carol_removes(app: &TestApp, cookie: &str, id: CredentialId) -> TestResponse {
    let html = carol_page(app, cookie).await;
    let csrf = csrf_from(&html);
    let action = action_of(app, &html, &format!("credential-delete-{id}"));
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("csrf_token", csrf.as_str()), ("confirm", "yes")])
        .finish();
    as_carol(
        app,
        cookie,
        Request::builder()
            .method(Method::POST)
            .uri(action)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(body))
            .expect("request"),
    )
    .await
}

async fn passkey_ids(app: &TestApp, user: UserId) -> Vec<CredentialId> {
    app.storage()
        .users()
        .passkeys(default_tenant(app).id, user)
        .await
        .expect("passkeys")
        .into_iter()
        .map(|p| p.id)
        .collect()
}

async fn removals(app: &TestApp) -> usize {
    audit_actions(app)
        .await
        .iter()
        .filter(|(a, _)| *a == AuditAction::PasskeyRemoved)
        .count()
}

async fn email_sign_in(app: &TestApp, on: bool) {
    let tenant = default_tenant(app);
    set_settings(
        app,
        tenant.id,
        TenantSettings {
            email_otp: on,
            magic_link: false,
            ..tenant.settings.clone()
        },
    )
    .await;
}

#[tokio::test]
async fn the_last_passkey_of_a_passwordless_account_cannot_be_removed() {
    let app = signed_in().await;
    email_sign_in(&app, false).await;
    // Authenticator-app sign-in off: TOTP is a second factor only (with it on, the app is a way
    // in, `authenticator_sign_in.rs`).
    let tenant = default_tenant(&app);
    set_settings(
        &app,
        tenant.id,
        TenantSettings {
            authenticator_sign_in: false,
            ..tenant.settings.clone()
        },
    )
    .await;
    let (carol, cookie) = passwordless_signed_in(&app).await;
    let tenant = default_tenant(&app).id;
    let first = fake_passkey(b"carol-1", "Laptop");
    let second = fake_passkey(b"carol-2", "Phone");
    for pk in [&first, &second] {
        app.storage()
            .users()
            .create_passkey(tenant, carol, pk)
            .await
            .expect("store");
    }
    // A TOTP credential does not count as a way to sign in while the switch is off.
    let totp_id = CredentialId::new_v7();
    app.storage()
        .users()
        .create_totp(
            tenant,
            carol,
            &anvil_core::model::NewTotp {
                id: totp_id,
                secret_enc: vec![0x5A; 48],
                created_at: app.clock().now(),
            },
            &[],
            app.clock().now(),
        )
        .await
        .expect("store totp");

    // With another passkey left, one may go.
    let resp = carol_removes(&app, &cookie, first.id).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.passkey_removed".to_owned()]
    );
    assert_eq!(passkey_ids(&app, carol).await, vec![second.id]);
    assert_eq!(removals(&app).await, 1);

    // The last one is refused (TOTP is a second factor, no email sign-in): nothing deleted.
    let resp = carol_removes(&app, &cookie, second.id).await;
    assert_eq!(resp.status, 409, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.last_sign_in_method".to_owned()]
    );
    assert_eq!(passkey_ids(&app, carol).await, vec![second.id]);
    assert!(
        app.storage()
            .users()
            .totp(tenant, carol)
            .await
            .expect("totp")
            .is_some()
    );
    assert_eq!(removals(&app).await, 1, "a refusal is not audited");

    // Removing the TOTP credential is not a sign-in method removal: allowed.
    let resp = carol_removes(&app, &cookie, totp_id).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.totp_removed".to_owned()]
    );
    let resp = carol_removes(&app, &cookie, second.id).await;
    assert_eq!(resp.status, 409, "{}", resp.text());
    assert_eq!(passkey_ids(&app, carol).await, vec![second.id]);

    // Once the tenant offers email sign-in (her email is verified), the passkey may go.
    email_sign_in(&app, true).await;
    let resp = carol_removes(&app, &cookie, second.id).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert!(passkey_ids(&app, carol).await.is_empty());
    assert_eq!(removals(&app).await, 2);
}

#[tokio::test]
async fn an_unverified_email_does_not_keep_the_last_passkey_removable() {
    let app = signed_in().await;
    let (carol, cookie) = passwordless_signed_in(&app).await;
    let tenant = default_tenant(&app).id;
    app.storage()
        .users()
        .update(
            tenant,
            carol,
            &anvil_core::model::UserUpdate {
                email_verified: Some(false),
                ..anvil_core::model::UserUpdate::default()
            },
            app.clock().now(),
        )
        .await
        .expect("update")
        .expect("user");
    email_sign_in(&app, true).await;
    let pk = fake_passkey(b"carol-only", "Only");
    app.storage()
        .users()
        .create_passkey(tenant, carol, &pk)
        .await
        .expect("store");
    let resp = carol_removes(&app, &cookie, pk.id).await;
    assert_eq!(resp.status, 409, "{}", resp.text());
    assert_eq!(passkey_ids(&app, carol).await, vec![pk.id]);
    assert_eq!(removals(&app).await, 0);
}

#[tokio::test]
async fn an_administrator_may_remove_the_last_passkey() {
    let app = signed_in().await;
    email_sign_in(&app, false).await;
    let (carol, _) = passwordless_signed_in(&app).await;
    let tenant = default_tenant(&app).id;
    let pk = fake_passkey(b"carol-admin", "Only");
    app.storage()
        .users()
        .create_passkey(tenant, carol, &pk)
        .await
        .expect("store");
    let service = AccountService {
        storage: app.storage_arc(),
        clock: Arc::new(SharedClock(app.clock().now())),
        kek: app.kek_arc(),
        passkeys: Arc::new(FakeCeremonies::default()),
    };
    let kind = service
        .admin_remove(tenant, carol, pk.id, "admin-1", &RequestContext::system())
        .await
        .expect("admin removal is not guarded");
    assert_eq!(kind, CredentialKind::Webauthn);
    assert!(passkey_ids(&app, carol).await.is_empty());
}
