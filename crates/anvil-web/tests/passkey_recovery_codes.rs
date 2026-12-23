//! Recovery codes for users who sign in with passkeys only (`anvil_core::policy::recovery_codes`)
//! on the selected backend (`ANVILID_TEST_DB`): creating codes on the account security page
//! without an authenticator app, the "Lost your passkey?" sign-in (single use, single factor,
//! one brute-force budget with passwords, no account enumeration, CSRF), the tenant switch that
//! turns both off, the `acr`/`amr` of the session and the authorization endpoint's answer to it,
//! and the headless twin.
//!
//! Passkeys are stored through the storage port (a sign-in with them needs a real authenticator,
//! `flow_passkey.rs`); nothing here signs in with the passkey itself.

mod headless_support;
mod support;
mod token_support;
mod ui_helpers;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anvil_cache::limiter::RateQuota;
use anvil_core::model::{
    ACR_PWD, AMR_OTP, AuditAction, AuditQuery, BrowserSession, ClientUpdate, ConsentMode,
    CredentialId, MfaPolicy, NewBrowserSession, NewPasskey, NewUser, SecretHash, SessionId,
    StandardClaims, TenantSettings, UserId, UserStatus,
};
use anvil_core::ports::Clock as _;
use anvil_core::service::account::new_recovery_codes;
use anvil_jose::encoding::{random_token, secret_hash};
use axum::body::Body;
use axum::http::{Method, Request, header};
use secrecy::ExposeSecret as _;
use serde_json::json;
use support::{TestApp, TestResponse, csrf_from, json, location};
use token_support::{CHALLENGE, REDIRECT, Rp, exchange, jwt_claims, web_input};
use ui_helpers::*;

const CAROL: &str = "carol@example.com";
const PASSWORD: &str = "correct horse battery";
const PAGE: &str = "/ui/account/security";
const ESSENTIAL_MFA: &str =
    r#"{"id_token":{"acr":{"essential":true,"values":["urn:anvilid:acr:mfa"]}}}"#;

// ---------------------------------------------------------------------------------------------
// Helpers (test code only)
// ---------------------------------------------------------------------------------------------

/// An installed app whose route-class limit does not mask the brute-force limits under test.
async fn app() -> TestApp {
    TestApp::with(|c| c.rate_limits.auth = RateQuota::per_minute(6000, 1000)).await
}

async fn update_settings(app: &TestApp, f: impl FnOnce(&mut TenantSettings)) {
    let t = default_tenant(app);
    let mut settings = t.settings.clone();
    f(&mut settings);
    set_settings(app, t.id, settings).await;
}

/// A user without a password (verified email) and with one stored passkey.
async fn passkey_only(app: &TestApp, email: &str) -> UserId {
    let tenant = default_tenant(app).id;
    let now = app.clock().now();
    let user = app
        .storage()
        .users()
        .create(
            tenant,
            &NewUser {
                id: UserId::new_v7(),
                email: email.into(),
                email_verified: true,
                username: None,
                claims: StandardClaims::default(),
                status: UserStatus::Active,
                created_at: now,
            },
            None,
            None,
            None,
        )
        .await
        .expect("create user");
    add_passkey(app, user.id).await;
    user.id
}

async fn add_passkey(app: &TestApp, user: UserId) -> CredentialId {
    let id = CredentialId::new_v7();
    app.storage()
        .users()
        .create_passkey(
            default_tenant(app).id,
            user,
            &NewPasskey {
                id,
                credential_id: uuid::Uuid::new_v4().as_bytes().to_vec(),
                passkey_json: "{}".into(),
                counter: 0,
                backup_eligible: false,
                label: "Laptop".into(),
                created_at: support::start_time(),
            },
        )
        .await
        .expect("create passkey");
    id
}

/// A fresh recovery-code set for `user` (the production generator), stored through the port.
async fn seed_codes(app: &TestApp, user: UserId) -> Vec<String> {
    let (codes, hashes) = new_recovery_codes(app.kek()).expect("codes");
    app.storage()
        .users()
        .replace_recovery_codes(default_tenant(app).id, user, &hashes, app.clock().now())
        .await
        .expect("store codes");
    codes.iter().map(|c| c.expose_secret().to_owned()).collect()
}

async fn remaining(app: &TestApp, user: UserId) -> u32 {
    app.storage()
        .users()
        .recovery_codes_remaining(default_tenant(app).id, user)
        .await
        .expect("remaining")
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

/// The `action` of the form with `id`, as a path.
fn action_of(app: &TestApp, html: &str, form_id: &str) -> String {
    let start = html
        .find(&format!("<form id=\"{form_id}\""))
        .unwrap_or_else(|| panic!("form #{form_id} in {html}"));
    let marker = "action=\"";
    let a = html[start..].find(marker).expect("action") + start + marker.len();
    let b = html[a..].find('"').expect("quoted") + a;
    to_path(
        app,
        &html[a..b].replace("&#x2f;", "/").replace("&amp;", "&"),
    )
}

/// Opens `login` (a sign-in page path), presses "Lost your passkey?" and, when the tenant offers
/// the authenticator app first (1.6, the default), "Use a recovery code instead". Returns the
/// recovery-code form: its action and CSRF token.
async fn open_recovery(app: &TestApp, login: &str) -> (String, String) {
    let page = app.get(login).await;
    assert_eq!(page.status, 200, "{}", page.text());
    let html = page.html();
    let start = action_of(app, &html, "login-recovery-code-start");
    let resp = app
        .post_form(&start, &[("csrf_token", &csrf_from(&html))])
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let mut html = resp.html();
    if start.starts_with("/ui/login/authenticator-code/start?flow=") {
        assert!(html.contains("id=\"login-authenticator-code\""), "{html}");
        let switch = action_of(app, &html, "login-fallback-recovery_code");
        assert!(
            switch.starts_with("/ui/login/recovery-code/start?flow="),
            "{switch}"
        );
        let resp = app
            .post_form(&switch, &[("csrf_token", &csrf_from(&html))])
            .await;
        assert_eq!(resp.status, 200, "{}", resp.text());
        html = resp.html();
    } else {
        assert!(
            start.starts_with("/ui/login/recovery-code/start?flow="),
            "{start}"
        );
    }
    assert!(html.contains("id=\"login-recovery-code\""), "{html}");
    (
        action_of(app, &html, "login-recovery-code"),
        csrf_from(&html),
    )
}

/// A same-origin form POST from `peer` (not following any redirect).
async fn post_from(
    app: &TestApp,
    peer: SocketAddr,
    path: &str,
    pairs: &[(&str, &str)],
) -> TestResponse {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    app.send_from(
        peer,
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(body))
            .expect("request"),
    )
    .await
}

fn peer(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, n)), 40000)
}

/// The recovery-code sign-in from the plain sign-in page: the POST's own answer.
async fn sign_in_raw(app: &TestApp, email: &str, code: &str) -> TestResponse {
    let (action, csrf) = open_recovery(app, "/ui/login").await;
    post_from(
        app,
        peer(1),
        &action,
        &[
            ("csrf_token", &csrf),
            ("identifier", email),
            ("recovery_code", code),
        ],
    )
    .await
}

/// [`sign_in_raw`], following a refusal's Post/Redirect/Get like a browser.
async fn sign_in(app: &TestApp, email: &str, code: &str) -> TestResponse {
    let resp = sign_in_raw(app, email, code).await;
    follow_prg(app, resp).await
}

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

async fn audit_count(app: &TestApp, action: AuditAction) -> usize {
    app.storage()
        .audit()
        .query(
            default_tenant(app).id,
            &AuditQuery {
                action: Some(action),
                limit: 500,
                ..AuditQuery::default()
            },
        )
        .await
        .expect("audit")
        .items
        .len()
}

/// Signs `user` in through a session row created in storage (a passkey sign-in needs a real
/// authenticator). The session cookie goes into the harness jar.
async fn sign_in_as(app: &TestApp, user: UserId) {
    // The session cookie's name, from an ordinary sign-in that is then dropped.
    register(app, "", "probe@example.com", PASSWORD).await;
    login(app, "", "probe@example.com", PASSWORD).await;
    let (name, _) = session_cookie(app).expect("session cookie");
    app.clear_cookies();
    let now = app.clock().now();
    let token = random_token();
    app.storage()
        .sessions()
        .create(
            default_tenant(app).id,
            &NewBrowserSession {
                id: SessionId::new_v7(),
                user_id: user,
                token_hash: SecretHash(secret_hash(&token)),
                auth_time: now,
                acr: "urn:anvilid:acr:mfa".into(),
                amr: vec!["hwk".into(), "user".into(), "mfa".into()],
                created_at: now,
                expires_at: now + time::Duration::hours(8),
                idle_expires_at: now + time::Duration::hours(1),
                ip: None,
                user_agent: None,
            },
        )
        .await
        .expect("create session");
    app.set_cookie(&name, &token);
}

fn recovery_codes_on(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find("<li><code>") {
        rest = &rest[i + "<li><code>".len()..];
        let end = rest.find("</code>").expect("code closes");
        out.push(rest[..end].to_owned());
        rest = &rest[end..];
    }
    out
}

/// Presses the recovery-codes button of the security page (`confirm=yes` when given).
async fn press_codes(app: &TestApp, confirm: bool) -> TestResponse {
    let page = app.get(PAGE).await;
    assert_eq!(page.status, 200, "{}", page.text());
    let html = page.html();
    let action = action_of(app, &html, "recovery-codes-regenerate");
    let csrf = csrf_from(&html);
    let mut pairs = vec![("csrf_token", csrf.as_str())];
    if confirm {
        pairs.push(("confirm", "yes"));
    }
    app.post_form(&action, &pairs).await
}

// ---------------------------------------------------------------------------------------------
// The account security page
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_passkey_only_user_creates_recovery_codes_without_an_authenticator_app() {
    let app = app().await;
    let carol = passkey_only(&app, CAROL).await;
    sign_in_as(&app, carol).await;

    let html = app.get(PAGE).await.html();
    assert!(html.contains("id=\"method-recovery-codes\""), "{html}");
    assert!(html.contains("id=\"recovery-codes-regenerate\""), "{html}");
    assert!(html.contains("Create recovery codes"), "{html}");
    assert!(html.contains("if you lose your passkey"), "{html}");

    // The first set invalidates nothing: no confirmation step.
    let resp = press_codes(&app, false).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let html = resp.html();
    assert_eq!(
        message_keys(&html),
        vec!["account.recovery_codes_created".to_owned()]
    );
    assert!(html.contains("If you lose your passkey"), "{html}");
    let codes = recovery_codes_on(&html);
    assert_eq!(codes.len(), 10);
    assert_eq!(remaining(&app, carol).await, 10);
    assert_eq!(
        audit_count(&app, AuditAction::RecoveryCodesRegenerated).await,
        1
    );

    // A set exists now: replacing it asks first, then the old codes stop working.
    let html = app.get(PAGE).await.html();
    assert!(html.contains("id=\"recovery-codes-count\">10<"), "{html}");
    let resp = press_codes(&app, false).await;
    assert_eq!(resp.status, 200);
    assert!(
        resp.html()
            .contains("data-action=\"regenerate-recovery-codes\""),
        "confirmation step: {}",
        resp.text()
    );
    assert_eq!(remaining(&app, carol).await, 10, "nothing changed yet");
    let resp = press_codes(&app, true).await;
    let fresh = recovery_codes_on(&resp.html());
    assert_eq!(fresh.len(), 10);
    assert!(codes.iter().all(|c| !fresh.contains(c)));

    // A code from the page signs Carol in (another browser).
    app.clear_cookies();
    let resp = sign_in_raw(&app, CAROL, &fresh[0]).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    let resp = sign_in(&app, CAROL, &codes[0]).await;
    assert_eq!(resp.status, 400, "the replaced set is gone");
}

#[tokio::test]
async fn users_whose_codes_would_back_up_nothing_cannot_create_them() {
    let app = app().await;
    // A password and a passkey, no authenticator app: the password is the way back in.
    register(&app, "", "dave@example.com", PASSWORD).await;
    let dave = user_id(&app, "dave@example.com").await;
    add_passkey(&app, dave).await;
    sign_in_as(&app, dave).await;
    let html = app.get(PAGE).await.html();
    assert!(!html.contains("id=\"recovery-codes-regenerate\""), "{html}");

    // The POST is refused even when built by hand.
    let csrf = csrf_from(&html);
    let action = action_of(&app, &html, "totp-begin").replace("/totp?", "/recovery-codes?");
    for pairs in [
        vec![("csrf_token", csrf.as_str())],
        vec![("csrf_token", csrf.as_str()), ("confirm", "yes")],
    ] {
        let resp = app.post_form(&action, &pairs).await;
        assert_eq!(resp.status, 400, "{}", resp.text());
        assert!(
            message_keys(&resp.html()).contains(&"account.totp_required".to_owned()),
            "{}",
            resp.text()
        );
    }
    assert_eq!(remaining(&app, dave).await, 0);
}

#[tokio::test]
async fn the_last_passkey_takes_its_recovery_codes_with_it() {
    let app = app().await;
    let carol = passkey_only(&app, CAROL).await;
    let second = add_passkey(&app, carol).await;
    seed_codes(&app, carol).await;
    let tenant = default_tenant(&app).id;
    let users = app.storage().users();
    let first = users
        .passkeys(tenant, carol)
        .await
        .expect("passkeys")
        .into_iter()
        .find(|p| p.id != second)
        .expect("first passkey")
        .id;
    // Administrators remove passkeys without the last-method guard.
    assert!(users.delete_credential(tenant, carol, first).await.unwrap());
    assert_eq!(remaining(&app, carol).await, 10, "another passkey is left");
    assert!(
        users
            .delete_credential(tenant, carol, second)
            .await
            .unwrap()
    );
    assert_eq!(remaining(&app, carol).await, 0, "nothing left to back up");
}

// ---------------------------------------------------------------------------------------------
// "Lost your passkey?" sign-in
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_sign_in_page_offers_the_recovery_code_form_without_javascript() {
    let app = app().await;
    let html = app.get("/ui/login").await.html();
    let start = html
        .find("id=\"login-recovery-code-start\"")
        .expect("start form");
    let form = &html[start..html[start..].find("</form>").unwrap() + start];
    let button = &form[form.find("<button").expect("button")..];
    assert!(button.contains("Lost your passkey? Sign in with a code"));
    assert!(
        !button[..button.find('>').unwrap()].contains("hidden"),
        "visible without JavaScript: {button}"
    );

    let (action, _) = open_recovery(&app, "/ui/login").await;
    assert!(
        action.starts_with("/ui/login/recovery-code?flow="),
        "{action}"
    );
    // Reload after a refused code: the same form through Post/Redirect/Get.
    let resp = sign_in_raw(&app, CAROL, "ABCD-EFGH-IJKL-MNOP").await;
    assert!(support::is_prg(&resp), "{}", resp.status);
    let loc = to_path(&app, &location(&resp));
    assert!(loc.starts_with("/ui/login/recovery-code?flow="), "{loc}");
    let shown = app.get(&loc).await;
    assert_eq!(shown.status, 400);
    let html = shown.html();
    assert!(html.contains("id=\"login-recovery-code\""), "{html}");
    assert!(html.contains(&format!("value=\"{CAROL}\"")), "email kept");
    assert!(!html.contains("ABCD-EFGH"), "the code is never echoed");
    // Without the flow cookie the GET goes back to the sign-in page.
    app.clear_cookies();
    let resp = app.get(&loc).await;
    assert_eq!(resp.status, 303);
    assert!(
        location(&resp).ends_with("/ui/login"),
        "{}",
        location(&resp)
    );
}

#[tokio::test]
async fn a_recovery_code_signs_a_passkey_only_user_in_once() {
    let app = app().await;
    let carol = passkey_only(&app, CAROL).await;
    let codes = seed_codes(&app, carol).await;
    take_emails(&app).await;

    // Typed loosely: case, spacing and the separator do not matter.
    let typed = codes[0].to_lowercase().replace('-', " ");
    let resp = sign_in_raw(&app, CAROL, &typed).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    let to = to_path(&app, &location(&resp));
    assert_eq!(to, "/ui/account/security?notice=recovery_code_sign_in");
    let session = current_session(&app).await;
    assert_eq!(session.user_id, carol);
    assert_eq!(session.acr, ACR_PWD, "single factor");
    assert_eq!(session.amr, vec![AMR_OTP.to_owned()], "never mfa");
    assert!(flow_cookie(&app).is_none(), "the flow cookie is cleared");
    assert_eq!(remaining(&app, carol).await, 9);
    assert_eq!(audit_count(&app, AuditAction::RecoveryCodeUsed).await, 1);
    let emails = take_emails(&app).await;
    let notice: Vec<_> = emails
        .iter()
        .filter(|e| e.template == "recovery_code_used" && e.to == CAROL)
        .collect();
    assert_eq!(notice.len(), 1, "{emails:?}");
    assert_eq!(notice[0].payload["remaining"], "9");

    // The security page asks for a new passkey.
    let page = app.get(&to).await;
    assert_eq!(page.status, 200, "{}", page.text());
    let html = page.html();
    assert!(
        message_keys(&html).contains(&"account.signed_in_with_recovery_code".to_owned()),
        "{html}"
    );
    assert!(html.contains("id=\"passkey-register\""), "{html}");
    assert!(html.contains("id=\"recovery-codes-count\">9<"), "{html}");

    // The same code a second time (another browser): refused, nothing consumed.
    app.clear_cookies();
    let resp = sign_in(&app, CAROL, &codes[0]).await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["login.recovery_code_invalid".to_owned()]
    );
    assert!(session_cookie(&app).is_none());
    assert_eq!(remaining(&app, carol).await, 9);
    assert_eq!(audit_count(&app, AuditAction::RecoveryCodeUsed).await, 1);
    assert!(audit_count(&app, AuditAction::LoginFailed).await >= 1);
    // The next one still works.
    let resp = sign_in_raw(&app, CAROL, &codes[1]).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
}

/// (status, Retry-After, page with per-flow values and the identifier normalised).
type Observed = (u16, Option<String>, String);

fn observe(resp: &TestResponse, identifier: &str) -> Observed {
    (
        resp.status.as_u16(),
        resp.header("retry-after").map(str::to_owned),
        normalize(&resp.html()).replace(identifier, "IDENT"),
    )
}

#[tokio::test]
async fn refusals_do_not_reveal_accounts_or_their_methods() {
    let app = app().await;
    // A passkey-only user with a wrong code.
    let carol = passkey_only(&app, CAROL).await;
    seed_codes(&app, carol).await;
    // A password user with a passkey and stored codes: a code never bypasses the password.
    register(&app, "", "dave@example.com", PASSWORD).await;
    let dave = user_id(&app, "dave@example.com").await;
    add_passkey(&app, dave).await;
    let dave_codes = seed_codes(&app, dave).await;
    // A blocked passkey-only user with a right code.
    let erin = passkey_only(&app, "erin@example.com").await;
    let erin_codes = seed_codes(&app, erin).await;
    block_user(&app, default_tenant(&app).id, "erin@example.com").await;
    // A passkey-only user without codes.
    passkey_only(&app, "frank@example.com").await;

    let cases = [
        ("nobody@example.com", "ABCD-EFGH-IJKL-MNOP".to_owned()),
        (CAROL, "ABCD-EFGH-IJKL-MNOP".to_owned()),
        ("dave@example.com", dave_codes[0].clone()),
        ("erin@example.com", erin_codes[0].clone()),
        ("frank@example.com", "ABCD-EFGH-IJKL-MNOP".to_owned()),
    ];
    let mut seen = Vec::new();
    for (email, code) in &cases {
        app.clear_cookies();
        let raw = sign_in_raw(&app, email, code).await;
        assert!(support::is_prg(&raw), "{email}: {}", raw.status);
        let resp = follow_prg(&app, raw).await;
        assert_eq!(
            message_keys(&resp.html()),
            vec!["login.recovery_code_invalid".to_owned()],
            "{email}"
        );
        assert!(session_cookie(&app).is_none(), "{email}");
        seen.push(observe(&resp, email));
    }
    for (i, o) in seen.iter().enumerate().skip(1) {
        assert_eq!(
            o, &seen[0],
            "{} differs from an unknown address",
            cases[i].0
        );
    }
    assert_eq!(remaining(&app, dave).await, 10, "nothing consumed");
    assert_eq!(remaining(&app, erin).await, 10, "nothing consumed");
    assert_eq!(audit_count(&app, AuditAction::RecoveryCodeUsed).await, 0);
}

#[tokio::test]
async fn wrong_codes_share_the_brute_force_budget_of_passwords() {
    let app = app().await;
    let carol = passkey_only(&app, CAROL).await;
    let codes = seed_codes(&app, carol).await;
    for _ in 0..5 {
        let resp = sign_in(&app, CAROL, "ABCD-EFGH-IJKL-MNOP").await;
        assert_eq!(resp.status, 400, "{}", resp.text());
    }
    let resp = sign_in(&app, CAROL, "ABCD-EFGH-IJKL-MNOP").await;
    assert_eq!(resp.status, 429, "{}", resp.text());
    assert_eq!(resp.header("retry-after"), Some("1"));
    let html = resp.html();
    assert!(
        html.contains("id=\"login-recovery-code\""),
        "the recovery-code form stays: {html}"
    );
    assert_eq!(
        message_keys(&html),
        vec!["login.too_many_attempts".to_owned()]
    );
    // Locked: even a right code is not looked at.
    let resp = sign_in(&app, CAROL, &codes[0]).await;
    assert_eq!(resp.status, 429);
    assert!(session_cookie(&app).is_none());
    assert_eq!(remaining(&app, carol).await, 10);
    // The same lock answers a password for the address from the same client.
    let (action, csrf) = open_form(&app, "/ui/login").await;
    let resp = post_from(
        &app,
        peer(1),
        &action,
        &[
            ("csrf_token", &csrf),
            ("identifier", CAROL),
            ("password", "some password 123"),
        ],
    )
    .await;
    assert_eq!(resp.status, 429, "{}", resp.text());
    assert!(audit_count(&app, AuditAction::RateLimitLockout).await >= 1);

    app.clock().advance(Duration::from_secs(2));
    let resp = sign_in_raw(&app, CAROL, &codes[0]).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    assert_eq!(remaining(&app, carol).await, 9);
}

#[tokio::test]
async fn the_tenant_switch_turns_codes_off_for_passkey_only_users() {
    let app = app().await;
    let carol = passkey_only(&app, CAROL).await;
    let codes = seed_codes(&app, carol).await;
    update_settings(&app, |s| s.passkey_recovery_codes = false).await;

    // Sign-in: the "Lost your passkey?" button leads to the authenticator app only, and every
    // recovery-code route is 404 (with a valid flow and CSRF token).
    let page = app.get("/ui/login").await;
    let html = page.html();
    let start = action_of(&app, &html, "login-recovery-code-start");
    assert!(
        start.starts_with("/ui/login/authenticator-code/start?flow="),
        "{start}"
    );
    let resp = app
        .post_form(&start, &[("csrf_token", csrf_from(&html).as_str())])
        .await;
    assert!(
        !resp.html().contains("login-fallback-recovery_code"),
        "no switch to the recovery code"
    );
    let flow_action = action_of(&app, &html, "login");
    let flow = flow_action.split("flow=").nth(1).expect("flow").to_owned();
    let csrf = csrf_from(&html);
    for path in [
        format!("/ui/login/recovery-code/start?flow={flow}"),
        format!("/ui/login/recovery-code?flow={flow}"),
    ] {
        let resp = app
            .post_form(
                &path,
                &[
                    ("csrf_token", csrf.as_str()),
                    ("identifier", CAROL),
                    ("recovery_code", codes[0].as_str()),
                ],
            )
            .await;
        assert_eq!(resp.status, 404, "{path}: {}", resp.text());
    }
    let resp = app
        .get(&format!("/ui/login/recovery-code?flow={flow}"))
        .await;
    assert_eq!(resp.status, 404);
    assert!(session_cookie(&app).is_none());
    assert_eq!(remaining(&app, carol).await, 10, "stored codes are kept");

    // The security page: no recovery-codes row, and creating them is refused.
    sign_in_as(&app, carol).await;
    let html = app.get(PAGE).await.html();
    assert!(!html.contains("id=\"method-recovery-codes\""), "{html}");
    let action = action_of(&app, &html, "totp-begin").replace("/totp?", "/recovery-codes?");
    let csrf = csrf_from(&html);
    let resp = app
        .post_form(
            &action,
            &[("csrf_token", csrf.as_str()), ("confirm", "yes")],
        )
        .await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    assert!(message_keys(&resp.html()).contains(&"account.totp_required".to_owned()));
    assert_eq!(remaining(&app, carol).await, 10, "the set is unchanged");

    // Back on: the stored codes work again.
    update_settings(&app, |s| s.passkey_recovery_codes = true).await;
    app.clear_cookies();
    let resp = sign_in_raw(&app, CAROL, &codes[0]).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
}

#[tokio::test]
async fn the_recovery_code_routes_need_the_flow_binding() {
    let app = app().await;
    let carol = passkey_only(&app, CAROL).await;
    let codes = seed_codes(&app, carol).await;
    let page = app.get("/ui/login").await.html();
    let start = action_of(&app, &page, "login-recovery-code-start");
    // The start button without a CSRF token, and with a forged one.
    let resp = app.post_form(&start, &[]).await;
    assert_eq!(resp.status, 403, "{}", resp.text());
    let resp = app.post_form(&start, &[("csrf_token", "forged")]).await;
    assert_eq!(resp.status, 403, "{}", resp.text());

    let (action, csrf) = open_recovery(&app, "/ui/login").await;
    let with = |csrf: String| {
        vec![
            ("csrf_token".to_owned(), csrf),
            ("identifier".to_owned(), CAROL.to_owned()),
            ("recovery_code".to_owned(), codes[0].clone()),
        ]
    };
    let post = |pairs: Vec<(String, String)>, site: &'static str| {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        Request::builder()
            .method(Method::POST)
            .uri(&action)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", site)
            .body(Body::from(body))
            .expect("request")
    };
    // A forged CSRF token.
    let resp = app.send(post(with("forged".into()), "same-origin")).await;
    assert_eq!(resp.status, 403, "{}", resp.text());
    // Cross-site: refused by the Fetch-Metadata layer before the flow runs.
    let resp = app.send(post(with(csrf.clone()), "cross-site")).await;
    assert_eq!(resp.status, 403, "{}", resp.text());
    // The right token without the flow cookie.
    let cookies = app.cookies();
    app.clear_cookies();
    let resp = app.send(post(with(csrf.clone()), "same-origin")).await;
    assert_eq!(resp.status, 403, "{}", resp.text());
    assert!(session_cookie(&app).is_none());
    assert_eq!(remaining(&app, carol).await, 10, "nothing consumed");
    // The binding intact: signed in.
    for (k, v) in &cookies {
        app.set_cookie(k, v);
    }
    let resp = app.send(post(with(csrf), "same-origin")).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
}

// ---------------------------------------------------------------------------------------------
// acr / amr and the authorization endpoint
// ---------------------------------------------------------------------------------------------

struct Fx {
    app: TestApp,
    rp: Rp,
}

async fn fixture(policy: MfaPolicy) -> Fx {
    let app = app().await;
    let t = default_tenant(&app);
    set_settings(
        &app,
        t.id,
        TenantSettings {
            mfa_policy: policy,
            ..t.settings.clone()
        },
    )
    .await;
    let rp = token_support::register(
        &app,
        t.id,
        web_input(anvil_core::model::ClientAuthMethod::ClientSecretBasic),
    )
    .await;
    let client = app
        .storage()
        .clients()
        .update(
            t.id,
            rp.id(),
            &ClientUpdate {
                consent_mode: Some(ConsentMode::SkipFirstParty),
                ..ClientUpdate::default()
            },
            app.clock().now(),
        )
        .await
        .expect("client update")
        .expect("client exists");
    Fx {
        app,
        rp: Rp {
            client,
            secret: rp.secret,
        },
    }
}

impl Fx {
    async fn authorize(&self, extra: &[(&str, &str)]) -> TestResponse {
        let mut pairs = vec![
            ("response_type", "code"),
            ("client_id", self.rp.id()),
            ("redirect_uri", REDIRECT),
            ("scope", "openid"),
            ("state", "st-1"),
            ("nonce", "n-1"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
        ];
        pairs.extend_from_slice(extra);
        let q = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        self.app.get(&format!("/authorize?{q}")).await
    }

    /// Signs Carol in with a recovery code from the sign-in page of a fresh authorization
    /// request; returns where the sign-in answered.
    async fn recovery_sign_in(&self, code: &str) -> String {
        let resp = self.authorize(&[]).await;
        assert_eq!(resp.status, 303, "{}", resp.text());
        let login = to_path(&self.app, &location(&resp));
        assert!(login.starts_with("/ui/login?request="), "{login}");
        let (action, csrf) = open_recovery(&self.app, &login).await;
        let resp = self
            .app
            .post_form(
                &action,
                &[
                    ("csrf_token", &csrf),
                    ("identifier", CAROL),
                    ("recovery_code", code),
                ],
            )
            .await;
        assert_eq!(resp.status, 303, "{}", resp.text());
        to_path(&self.app, &location(&resp))
    }
}

fn param(resp: &TestResponse, name: &str) -> Option<String> {
    let loc = location(resp);
    url::Url::parse(&loc)
        .ok()?
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn the_session_stays_single_factor_and_never_meets_a_step_up() {
    let fx = fixture(MfaPolicy::Optional).await;
    let carol = passkey_only(&fx.app, CAROL).await;
    let codes = seed_codes(&fx.app, carol).await;

    // Signed in from an app's request: the security page, with the app's client_id.
    let to = fx.recovery_sign_in(&codes[0]).await;
    let client: String = url::form_urlencoded::byte_serialize(fx.rp.id().as_bytes()).collect();
    assert_eq!(
        to,
        format!("/ui/account/security?notice=recovery_code_sign_in&client_id={client}")
    );
    let session = current_session(&fx.app).await;
    assert_eq!(session.acr, ACR_PWD);
    assert_eq!(session.amr, vec![AMR_OTP.to_owned()]);

    // An app that needs multi-factor authentication asks for the passkey, never a code.
    let resp = fx.authorize(&[("claims", ESSENTIAL_MFA)]).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    let step_up = to_path(&fx.app, &location(&resp));
    assert!(step_up.starts_with("/ui/login?request="), "{step_up}");
    let html = fx.app.get(&step_up).await.html();
    // The passkey is the only way offered: no code field, no "lost your passkey" way.
    assert!(html.contains("id=\"second-factor-passkey-form\""), "{html}");
    assert!(!html.contains("name=\"recovery_code\""), "{html}");
    assert!(!html.contains("name=\"code\""), "{html}");
    assert!(!html.contains("login-recovery-code-start"), "{html}");

    // An app without such a requirement gets a single-factor ID token.
    let resp = fx.authorize(&[]).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    let code = param(&resp, "code").unwrap_or_else(|| panic!("code in {}", location(&resp)));
    let token = exchange(&fx.app, &fx.rp, &code).await;
    assert_eq!(token.status, 200, "{}", token.text());
    let claims = jwt_claims(json(&token)["id_token"].as_str().expect("id_token"));
    assert_eq!(claims["acr"], ACR_PWD);
    assert_eq!(claims["amr"], json!([AMR_OTP]));
}

#[tokio::test]
async fn a_tenant_that_requires_mfa_still_gets_a_single_factor_session() {
    let fx = fixture(MfaPolicy::Required).await;
    let carol = passkey_only(&fx.app, CAROL).await;
    let codes = seed_codes(&fx.app, carol).await;
    let to = fx.recovery_sign_in(&codes[0]).await;
    assert!(to.starts_with("/ui/account/security?notice="), "{to}");
    let session = current_session(&fx.app).await;
    assert_eq!(
        session.amr,
        vec![AMR_OTP.to_owned()],
        "no second factor was asked"
    );
    assert_eq!(session.acr, ACR_PWD);
    // The app is not given a code for it: the policy asks for the (new) passkey first.
    let resp = fx.authorize(&[]).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    assert!(param(&resp, "code").is_none(), "{}", location(&resp));
    // Adding a passkey needs only the recent sign-in, which the code gave.
    let html = fx.app.get(PAGE).await.html();
    assert!(!html.contains("id=\"account-reauth\""), "{html}");
}

// ---------------------------------------------------------------------------------------------
// Headless flow API
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_headless_login_offers_and_runs_the_recovery_code_sign_in() {
    use headless_support::{method_kinds, start};
    let app = headless_support::app().await;
    let carol = passkey_only(&app, CAROL).await;
    let codes = seed_codes(&app, carol).await;

    let (flow, v) = start(&app, "login", &json!({})).await;
    assert!(
        method_kinds(&v).contains(&"recovery_code".to_owned()),
        "{v}"
    );
    // A wrong code: the recovery-code form with the one message.
    let resp = flow
        .submit(
            &app,
            &json!({"method": "recovery_code_sign_in",
                    "values": {"identifier": CAROL, "recovery_code": "ABCD-EFGH-IJKL-MNOP"}}),
        )
        .await;
    let v = headless_support::body(&resp);
    assert_eq!(v["step"], "form", "{v}");
    assert_eq!(v["form"]["id"], "login-recovery-code");
    assert_eq!(
        headless_support::message_keys(&v),
        vec!["login.recovery_code_invalid".to_owned()]
    );
    // The right code completes the sign-in, single factor.
    let resp = flow
        .submit(
            &app,
            &json!({"method": "recovery_code_sign_in",
                    "values": {"identifier": CAROL, "recovery_code": codes[0]}}),
        )
        .await;
    let v = headless_support::body(&resp);
    assert_eq!(v["step"], "completed", "{v}");
    let session = current_session(&app).await;
    assert_eq!(session.amr, vec![AMR_OTP.to_owned()]);
    assert_eq!(remaining(&app, carol).await, 9);

    // Switched off: not offered, and refused.
    let t = default_tenant(&app);
    headless_support::allow_origins(
        &app,
        &[headless_support::SPA],
        TenantSettings {
            passkey_recovery_codes: false,
            ..t.settings.clone()
        },
    )
    .await;
    app.clear_cookies();
    let (flow, v) = start(&app, "login", &json!({})).await;
    assert!(
        !method_kinds(&v).contains(&"recovery_code".to_owned()),
        "{v}"
    );
    let resp = flow
        .submit(
            &app,
            &json!({"method": "recovery_code_sign_in",
                    "values": {"identifier": CAROL, "recovery_code": codes[1]}}),
        )
        .await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    assert_eq!(remaining(&app, carol).await, 9);
}
