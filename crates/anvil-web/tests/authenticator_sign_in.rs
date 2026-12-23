//! Authenticator-app sign-in for users without a password (`anvil_core::policy::authenticator_sign_in`)
//! on the selected backend (`ANVILID_TEST_DB`): "Lost your passkey?" with a code from the app
//! (a normal single-factor sign-in that resumes the app), replay of a code, a password user
//! refused (TOTP stays their second factor), the tenant switch, no account enumeration, one
//! brute-force budget with passwords, CSRF, the `acr`/`amr` of the session and the MFA policy
//! (a step-up never takes a TOTP code for such a session), the headless twin, the
//! last-sign-in-method guard and the security page's "Ways to sign in".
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
    CredentialId, MfaPolicy, NewBrowserSession, NewPasskey, NewTotp, NewUser, PublicUrl,
    SecretHash, SessionId, StandardClaims, TOTP_SEED_PURPOSE, TenantSettings, UserId, UserStatus,
    credential_aad,
};
use anvil_core::ports::Clock as _;
use anvil_core::service::account::new_recovery_codes;
use anvil_jose::encoding::{random_token, secret_hash};
use anvil_jose::otp::TotpSecret;
use aws_lc_rs::hmac;
use axum::body::Body;
use axum::http::{Method, Request, header};
use serde_json::{Value, json};
use support::{TestApp, TestResponse, csrf_from, json, location};
use token_support::{CHALLENGE, REDIRECT, Rp, exchange, jwt_claims, web_input};
use ui_helpers::*;

const CAROL: &str = "carol@example.com";
const PASSWORD: &str = "correct horse battery";
const PAGE: &str = "/ui/account/security";
const ESSENTIAL_MFA: &str =
    r#"{"id_token":{"acr":{"essential":true,"values":["urn:anvilid:acr:mfa"]}}}"#;
const WRONG: &str = "000000";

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
async fn passwordless(app: &TestApp, email: &str) -> UserId {
    let user = passwordless_without_passkey(app, email).await;
    add_passkey(app, user).await;
    user
}

/// A user without a password (verified email) and without a passkey.
async fn passwordless_without_passkey(app: &TestApp, email: &str) -> UserId {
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

/// Enrols an authenticator app for `user` through the port (with its recovery-code set);
/// returns the credential id and the seed.
async fn enrol_totp(app: &TestApp, user: UserId) -> (CredentialId, Vec<u8>) {
    let id = CredentialId::new_v7();
    let seed = TotpSecret::generate();
    let secret_enc = app
        .kek()
        .seal(TOTP_SEED_PURPOSE, &credential_aad(id), seed.as_bytes())
        .expect("seal");
    let (_, hashes) = new_recovery_codes(app.kek()).expect("codes");
    let now = app.clock().now();
    app.storage()
        .users()
        .create_totp(
            default_tenant(app).id,
            user,
            &NewTotp {
                id,
                secret_enc,
                created_at: now,
            },
            &hashes,
            now,
        )
        .await
        .expect("totp");
    (id, seed.as_bytes().to_vec())
}

/// RFC 6238 code of `seed` at the app clock's current time.
fn code_now(app: &TestApp, seed: &[u8]) -> String {
    let unix = app.clock().now().unix_timestamp();
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, seed);
    let counter = u64::try_from(unix / 30).expect("positive time");
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let h = tag.as_ref();
    let off = usize::from(h[h.len() - 1] & 0x0f);
    let bin = (u32::from(h[off]) & 0x7f) << 24
        | u32::from(h[off + 1]) << 16
        | u32::from(h[off + 2]) << 8
        | u32::from(h[off + 3]);
    format!("{:06}", bin % 1_000_000)
}

/// The next TOTP time step.
fn next_step(app: &TestApp) {
    app.clock().advance(Duration::from_secs(30));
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

/// Opens `login` (a sign-in page path) and presses "Lost your passkey?", which opens the
/// authenticator-app form first. Returns its action and CSRF token.
async fn open_app_form(app: &TestApp, login: &str) -> (String, String) {
    let page = app.get(login).await;
    assert_eq!(page.status, 200, "{}", page.text());
    let html = page.html();
    let start = action_of(app, &html, "login-recovery-code-start");
    assert!(
        start.starts_with("/ui/login/authenticator-code/start?flow="),
        "{start}"
    );
    let resp = app
        .post_form(&start, &[("csrf_token", &csrf_from(&html))])
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    assert!(html.contains("id=\"login-authenticator-code\""), "{html}");
    (
        action_of(app, &html, "login-authenticator-code"),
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

/// The authenticator-app sign-in from the plain sign-in page: the POST's own answer.
async fn sign_in_raw(app: &TestApp, email: &str, code: &str) -> TestResponse {
    let (action, csrf) = open_app_form(app, "/ui/login").await;
    post_from(
        app,
        peer(1),
        &action,
        &[("csrf_token", &csrf), ("identifier", email), ("code", code)],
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

async fn audit_methods(app: &TestApp, action: AuditAction) -> Vec<String> {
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
        .into_iter()
        .map(|e| {
            e.details
                .as_map()
                .get("method")
                .and_then(|m| m.as_str())
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

/// Signs `user` in through a session row created in storage (a passkey sign-in needs a real
/// authenticator). The session cookie goes into the harness jar.
async fn sign_in_as(app: &TestApp, user: UserId) {
    sign_in_with(app, user, "urn:anvilid:acr:mfa", &["hwk", "user", "mfa"]).await;
}

/// Stores a browser session of `user` with `acr` and `amr` and puts its cookie in the jar.
async fn sign_in_with(app: &TestApp, user: UserId, acr: &str, amr: &[&str]) {
    // The session cookie's name, from an ordinary sign-in that is then dropped.
    let probe = format!("probe-{}@example.com", uuid::Uuid::new_v4().simple());
    register(app, "", &probe, PASSWORD).await;
    login(app, "", &probe, PASSWORD).await;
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
                acr: acr.into(),
                amr: amr.iter().map(|m| (*m).to_owned()).collect(),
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

/// Removes the credential `id` from the security page (with the confirmation).
async fn remove(app: &TestApp, id: CredentialId) -> TestResponse {
    let html = app.get(PAGE).await.html();
    let action = action_of(app, &html, &format!("credential-delete-{id}"));
    app.post_form(
        &action,
        &[
            ("csrf_token", csrf_from(&html).as_str()),
            ("confirm", "yes"),
        ],
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// The sign-in
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_lost_passkey_page_offers_the_app_first_and_switches_without_javascript() {
    let app = app().await;
    let html = app.get("/ui/login").await.html();
    let start = html
        .find("id=\"login-recovery-code-start\"")
        .expect("start form");
    let form = &html[start..html[start..].find("</form>").unwrap() + start];
    assert!(
        form.contains("Lost your passkey? Sign in with a code"),
        "{form}"
    );
    let (action, csrf) = open_app_form(&app, "/ui/login").await;
    assert!(
        action.starts_with("/ui/login/authenticator-code?flow="),
        "{action}"
    );
    // A reload shows the same step; the page offers the recovery code too, and the switch keeps
    // the flow.
    let flow = action.split("flow=").nth(1).expect("flow").to_owned();
    let page = app
        .get(&format!("/ui/login/authenticator-code?flow={flow}"))
        .await;
    assert_eq!(page.status, 200, "{}", page.text());
    assert!(page.html().contains("id=\"login-authenticator-code\""));
    let resp = post_from(
        &app,
        peer(1),
        &action,
        &[
            ("csrf_token", &csrf),
            ("identifier", CAROL),
            ("code", WRONG),
        ],
    )
    .await;
    assert!(support::is_prg(&resp), "{}", resp.status);
    let shown = follow_prg(&app, resp).await;
    assert_eq!(shown.status, 400);
    let html = shown.html();
    assert!(html.contains("inputmode=\"numeric\""), "{html}");
    assert!(html.contains(&format!("value=\"{CAROL}\"")), "email kept");
    let switch = action_of(&app, &html, "login-fallback-recovery_code");
    assert_eq!(switch, format!("/ui/login/recovery-code/start?flow={flow}"));
    let resp = app
        .post_form(&switch, &[("csrf_token", csrf_from(&html).as_str())])
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    assert!(html.contains("id=\"login-recovery-code\""), "{html}");
    assert!(html.contains(&format!("value=\"{CAROL}\"")), "email kept");
    let back = action_of(&app, &html, "login-fallback-authenticator_code");
    assert_eq!(
        back,
        format!("/ui/login/authenticator-code/start?flow={flow}")
    );
}

#[tokio::test]
async fn a_passwordless_user_signs_in_with_the_app_and_a_code_works_once() {
    let app = app().await;
    let carol = passwordless(&app, CAROL).await;
    let (_, seed) = enrol_totp(&app, carol).await;
    let code = code_now(&app, &seed);

    // Typed with spaces: whitespace does not matter.
    let typed = format!("{} {}", &code[..3], &code[3..]);
    let resp = sign_in_raw(&app, CAROL, &typed).await;
    // A normal sign-in: no request, so the signed-in page (no recovery-code notice).
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert!(
        !resp.text().contains("signed_in_with_recovery_code"),
        "not the recovery-code emergency"
    );
    let session = current_session(&app).await;
    assert_eq!(session.user_id, carol);
    assert_eq!(session.acr, ACR_PWD, "single factor");
    assert_eq!(session.amr, vec![AMR_OTP.to_owned()], "never mfa");
    assert!(flow_cookie(&app).is_none(), "the flow cookie is cleared");
    assert_eq!(
        audit_methods(&app, AuditAction::LoginSucceeded).await,
        vec!["authenticator_code".to_owned()]
    );

    // The same code again (another browser, same time step): refused, no session.
    app.clear_cookies();
    let resp = sign_in(&app, CAROL, &code).await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["login.authenticator_code_invalid".to_owned()]
    );
    assert!(session_cookie(&app).is_none());
    assert!(
        audit_methods(&app, AuditAction::LoginFailed)
            .await
            .contains(&"authenticator_code".to_owned())
    );
    // The next time step's code works.
    next_step(&app);
    app.clear_cookies();
    let resp = sign_in_raw(&app, CAROL, &code_now(&app, &seed)).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
}

#[tokio::test]
async fn a_code_of_an_older_time_step_is_refused_after_a_newer_one() {
    // The replay protection of the second-factor step: the last accepted time step is stored,
    // and no code of that step or an earlier one is accepted again.
    let app = app().await;
    let carol = passwordless(&app, CAROL).await;
    let (_, seed) = enrol_totp(&app, carol).await;
    let code = code_now(&app, &seed);
    let resp = sign_in_raw(&app, CAROL, &code).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    // A code of an earlier step than the accepted one is refused as well.
    app.clear_cookies();
    next_step(&app);
    let fresh = code_now(&app, &seed);
    let resp = sign_in(&app, CAROL, &code).await;
    assert_eq!(resp.status, 400, "the older step: {}", resp.text());
    let resp = sign_in_raw(&app, CAROL, &fresh).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
}

#[tokio::test]
async fn a_code_never_stands_in_for_a_password() {
    let app = app().await;
    register(&app, "", "dave@example.com", PASSWORD).await;
    let dave = user_id(&app, "dave@example.com").await;
    add_passkey(&app, dave).await;
    let (_, seed) = enrol_totp(&app, dave).await;
    app.clear_cookies();

    let resp = sign_in(&app, "dave@example.com", &code_now(&app, &seed)).await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["login.authenticator_code_invalid".to_owned()]
    );
    assert!(session_cookie(&app).is_none());

    // The same code is still good as his second factor after the password (it was not used).
    app.clear_cookies();
    let page = login(&app, "", "dave@example.com", PASSWORD).await;
    let html = page.html();
    assert!(html.contains("id=\"second-factor\""), "{html}");
    assert!(session_cookie(&app).is_none(), "no session before the code");
    let token = hidden_inputs(&html)
        .into_iter()
        .find(|(n, _)| n == "factor_token")
        .map(|(_, v)| v)
        .expect("factor_token");
    let resp = app
        .post_form(
            &form_action(&app, &html),
            &[
                ("csrf_token", csrf_from(&html).as_str()),
                ("factor_token", token.as_str()),
                ("code", code_now(&app, &seed).as_str()),
            ],
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let session = current_session(&app).await;
    assert!(session.amr.contains(&"mfa".to_owned()), "{:?}", session.amr);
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
    // A passwordless user with the app and a wrong code.
    let carol = passwordless(&app, CAROL).await;
    enrol_totp(&app, carol).await;
    // A password user with the app and its right code.
    register(&app, "", "dave@example.com", PASSWORD).await;
    let dave = user_id(&app, "dave@example.com").await;
    let (_, dave_seed) = enrol_totp(&app, dave).await;
    // A blocked passwordless user with the app and its right code.
    let erin = passwordless(&app, "erin@example.com").await;
    let (_, erin_seed) = enrol_totp(&app, erin).await;
    block_user(&app, default_tenant(&app).id, "erin@example.com").await;
    // A passwordless user without the app (passkey only).
    passwordless(&app, "frank@example.com").await;
    app.clear_cookies();

    let cases = [
        ("nobody@example.com", WRONG.to_owned()),
        (CAROL, WRONG.to_owned()),
        ("dave@example.com", code_now(&app, &dave_seed)),
        ("erin@example.com", code_now(&app, &erin_seed)),
        ("frank@example.com", WRONG.to_owned()),
        // Not a code at all.
        (CAROL, "abc".to_owned()),
    ];
    let mut seen = Vec::new();
    for (email, code) in &cases {
        app.clear_cookies();
        let raw = sign_in_raw(&app, email, code).await;
        assert!(support::is_prg(&raw), "{email}: {}", raw.status);
        let resp = follow_prg(&app, raw).await;
        assert_eq!(
            message_keys(&resp.html()),
            vec!["login.authenticator_code_invalid".to_owned()],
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
    assert!(
        audit_methods(&app, AuditAction::LoginSucceeded)
            .await
            .iter()
            .all(|m| m != "authenticator_code")
    );
    // Dave's and Erin's codes were not spent: Dave's still works after his password.
    let page = login(&app, "", "dave@example.com", PASSWORD).await;
    assert!(page.html().contains("id=\"second-factor\""));
}

#[tokio::test]
async fn wrong_codes_share_the_brute_force_budget_of_passwords() {
    let app = app().await;
    let carol = passwordless(&app, CAROL).await;
    let (_, seed) = enrol_totp(&app, carol).await;
    for _ in 0..5 {
        let resp = sign_in(&app, CAROL, WRONG).await;
        assert_eq!(resp.status, 400, "{}", resp.text());
    }
    let resp = sign_in(&app, CAROL, WRONG).await;
    assert_eq!(resp.status, 429, "{}", resp.text());
    let html = resp.html();
    assert!(
        html.contains("id=\"login-authenticator-code\""),
        "the authenticator-app form stays: {html}"
    );
    assert_eq!(
        message_keys(&html),
        vec!["login.too_many_attempts".to_owned()]
    );
    // Locked: even a right code is not looked at.
    let resp = sign_in(&app, CAROL, &code_now(&app, &seed)).await;
    assert_eq!(resp.status, 429);
    assert!(session_cookie(&app).is_none());
    // The same lock answers a password for the address from the same client.
    let (action, csrf) = open_form(&app, "/ui/login").await;
    let resp = post_from(
        &app,
        peer(1),
        &action,
        &[
            ("csrf_token", &csrf),
            ("identifier", CAROL),
            ("password", "wrong password"),
        ],
    )
    .await;
    assert_eq!(resp.status, 429, "{}", resp.text());
}

#[tokio::test]
async fn password_failures_count_against_the_app_sign_in() {
    let app = app().await;
    let carol = passwordless(&app, CAROL).await;
    let (_, seed) = enrol_totp(&app, carol).await;
    // Five wrong passwords and then one wrong code reach the lock together (the lock is short,
    // so the right code follows the last failure directly).
    for _ in 0..5 {
        let (action, csrf) = open_form(&app, "/ui/login").await;
        let resp = post_from(
            &app,
            peer(1),
            &action,
            &[
                ("csrf_token", &csrf),
                ("identifier", CAROL),
                ("password", "wrong password"),
            ],
        )
        .await;
        assert!(
            resp.status == 400 || support::is_prg(&resp),
            "{}",
            resp.status
        );
    }
    let (action, csrf) = open_app_form(&app, "/ui/login").await;
    let resp = post_from(
        &app,
        peer(1),
        &action,
        &[
            ("csrf_token", &csrf),
            ("identifier", CAROL),
            ("code", WRONG),
        ],
    )
    .await;
    assert_eq!(resp.status, 429, "{}", resp.text());
    assert!(resp.html().contains("id=\"login-authenticator-code\""));
    let resp = post_from(
        &app,
        peer(1),
        &action,
        &[
            ("csrf_token", &csrf),
            ("identifier", CAROL),
            ("code", code_now(&app, &seed).as_str()),
        ],
    )
    .await;
    assert_eq!(resp.status, 429, "{}", resp.text());
    assert!(session_cookie(&app).is_none());
}

#[tokio::test]
async fn the_app_sign_in_routes_need_the_flow_binding() {
    let app = app().await;
    let carol = passwordless(&app, CAROL).await;
    let (_, seed) = enrol_totp(&app, carol).await;
    let page = app.get("/ui/login").await.html();
    let start = action_of(&app, &page, "login-recovery-code-start");
    let resp = app.post_form(&start, &[]).await;
    assert_eq!(resp.status, 403, "{}", resp.text());
    let resp = app.post_form(&start, &[("csrf_token", "forged")]).await;
    assert_eq!(resp.status, 403, "{}", resp.text());

    let (action, csrf) = open_app_form(&app, "/ui/login").await;
    let code = code_now(&app, &seed);
    let with = |csrf: String| {
        vec![
            ("csrf_token".to_owned(), csrf),
            ("identifier".to_owned(), CAROL.to_owned()),
            ("code".to_owned(), code.clone()),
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
    // No token, a forged token, cross-site, no flow cookie: refused and nothing spent.
    let resp = app.send(post(with(String::new()), "same-origin")).await;
    assert_eq!(resp.status, 403, "{}", resp.text());
    let resp = app.send(post(with("forged".into()), "same-origin")).await;
    assert_eq!(resp.status, 403, "{}", resp.text());
    let resp = app.send(post(with(csrf.clone()), "cross-site")).await;
    assert_eq!(resp.status, 403, "{}", resp.text());
    let cookies = app.cookies();
    app.clear_cookies();
    let resp = app.send(post(with(csrf.clone()), "same-origin")).await;
    assert_eq!(resp.status, 403, "{}", resp.text());
    assert!(session_cookie(&app).is_none());
    // The binding intact: signed in with the same code (it was never checked before).
    for (k, v) in &cookies {
        app.set_cookie(k, v);
    }
    let resp = app.send(post(with(csrf), "same-origin")).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(current_session(&app).await.user_id, carol);
}

#[tokio::test]
async fn the_tenant_switch_turns_the_app_sign_in_off_everywhere() {
    let app = app().await;
    let carol = passwordless(&app, CAROL).await;
    let (_, seed) = enrol_totp(&app, carol).await;
    update_settings(&app, |s| s.authenticator_sign_in = false).await;

    // The button leads to the recovery code only, and every app route is 404.
    let html = app.get("/ui/login").await.html();
    let start = action_of(&app, &html, "login-recovery-code-start");
    assert!(
        start.starts_with("/ui/login/recovery-code/start?flow="),
        "{start}"
    );
    let resp = app
        .post_form(&start, &[("csrf_token", csrf_from(&html).as_str())])
        .await;
    let page = resp.html();
    assert!(page.contains("id=\"login-recovery-code\""), "{page}");
    assert!(
        !page.contains("login-fallback-authenticator_code"),
        "no switch to the app"
    );
    let flow = start.split("flow=").nth(1).expect("flow").to_owned();
    let csrf = csrf_from(&html);
    for path in [
        format!("/ui/login/authenticator-code/start?flow={flow}"),
        format!("/ui/login/authenticator-code?flow={flow}"),
    ] {
        let resp = app
            .post_form(
                &path,
                &[
                    ("csrf_token", csrf.as_str()),
                    ("identifier", CAROL),
                    ("code", code_now(&app, &seed).as_str()),
                ],
            )
            .await;
        assert_eq!(resp.status, 404, "{path}: {}", resp.text());
    }
    let resp = app
        .get(&format!("/ui/login/authenticator-code?flow={flow}"))
        .await;
    assert_eq!(resp.status, 404);
    assert!(session_cookie(&app).is_none());

    // Both fallbacks off: no "Lost your passkey?" button at all.
    update_settings(&app, |s| {
        s.authenticator_sign_in = false;
        s.passkey_recovery_codes = false;
    })
    .await;
    let html = app.get("/ui/login").await.html();
    assert!(!html.contains("login-recovery-code-start"), "{html}");

    // Back on: the app signs her in again.
    update_settings(&app, |s| s.authenticator_sign_in = true).await;
    app.clear_cookies();
    let resp = sign_in_raw(&app, CAROL, &code_now(&app, &seed)).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
}

// ---------------------------------------------------------------------------------------------
// acr / amr, the authorization request and the MFA policy
// ---------------------------------------------------------------------------------------------

struct Fx {
    app: TestApp,
    rp: Rp,
}

async fn fixture(policy: MfaPolicy) -> Fx {
    fixture_on(app().await, policy).await
}

async fn fixture_on(app: TestApp, policy: MfaPolicy) -> Fx {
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

    /// Signs Carol in with a code from her app on the sign-in page of a fresh authorization
    /// request (with `extra` parameters); returns where the sign-in answered.
    async fn app_sign_in(&self, extra: &[(&str, &str)], code: &str) -> String {
        let resp = self.authorize(extra).await;
        assert_eq!(resp.status, 303, "{}", resp.text());
        let login = to_path(&self.app, &location(&resp));
        assert!(login.starts_with("/ui/login?request="), "{login}");
        let (action, csrf) = open_app_form(&self.app, &login).await;
        let resp = self
            .app
            .post_form(
                &action,
                &[("csrf_token", &csrf), ("identifier", CAROL), ("code", code)],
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
async fn the_app_sign_in_resumes_the_application_single_factor() {
    let fx = fixture(MfaPolicy::Optional).await;
    let carol = passwordless(&fx.app, CAROL).await;
    let (_, seed) = enrol_totp(&fx.app, carol).await;
    let to = fx.app_sign_in(&[], &code_now(&fx.app, &seed)).await;
    // Unlike the recovery code, a normal sign-in: back to the authorization request.
    assert!(to.starts_with("/authorize/continue?request="), "{to}");
    let resp = fx.app.get(&to).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    assert!(location(&resp).starts_with(REDIRECT), "{}", location(&resp));
    let code = param(&resp, "code").expect("code");
    let token = exchange(&fx.app, &fx.rp, &code).await;
    assert_eq!(token.status, 200, "{}", token.text());
    let claims = jwt_claims(json(&token)["id_token"].as_str().expect("id_token"));
    assert_eq!(claims["acr"], ACR_PWD);
    assert_eq!(claims["amr"], json!([AMR_OTP]));
}

#[tokio::test]
async fn multi_factor_requirements_are_never_met_with_the_app_alone() {
    for (policy, extra) in [
        (MfaPolicy::Required, &[][..]),
        (MfaPolicy::Optional, &[("claims", ESSENTIAL_MFA)][..]),
    ] {
        let fx = fixture(policy).await;
        let carol = passwordless(&fx.app, CAROL).await;
        let (_, seed) = enrol_totp(&fx.app, carol).await;
        let to = fx.app_sign_in(extra, &code_now(&fx.app, &seed)).await;
        let session = current_session(&fx.app).await;
        assert_eq!(session.amr, vec![AMR_OTP.to_owned()], "{policy:?}");
        assert_eq!(session.acr, ACR_PWD);
        // The request continues to a step-up that asks for the passkey, never a code.
        let resp = fx.app.get(&to).await;
        assert_eq!(resp.status, 303, "{}", resp.text());
        assert!(param(&resp, "code").is_none(), "{}", location(&resp));
        let step_up = to_path(&fx.app, &location(&resp));
        assert!(step_up.starts_with("/ui/login?request="), "{step_up}");
        let page = fx.app.get(&step_up).await;
        let html = page.html();
        assert!(html.contains("id=\"second-factor-passkey-form\""), "{html}");
        assert!(!html.contains("name=\"code\""), "no TOTP field: {html}");
        assert!(!html.contains("name=\"recovery_code\""), "{html}");
        assert!(!html.contains("login-recovery-code-start"), "{html}");
        // A TOTP code posted to the step-up anyway (next step, a fresh code) is refused.
        next_step(&fx.app);
        let marker = "name=\"factor_token\" value=\"";
        let at = html.find(marker).expect("factor_token") + marker.len();
        let token = html[at..at + html[at..].find('"').expect("quoted")].to_owned();
        let passkey_form = action_of(&fx.app, &html, "second-factor-passkey-form");
        let flow = passkey_form.split("flow=").nth(1).expect("flow");
        let flow = &flow[..36];
        let resp = fx
            .app
            .post_form(
                &format!("/ui/login/second-factor?flow={flow}"),
                &[
                    ("csrf_token", csrf_from(&html).as_str()),
                    ("factor_token", token.as_str()),
                    ("code", code_now(&fx.app, &seed).as_str()),
                ],
            )
            .await;
        assert!(
            !location(&resp).contains("/authorize/continue"),
            "{}",
            location(&resp)
        );
        let resp = follow_prg(&fx.app, resp).await;
        assert_eq!(resp.status, 400, "{}", resp.text());
        assert_eq!(
            message_keys(&resp.html()),
            vec!["flow.invalid_input".to_owned()]
        );
        let session = current_session(&fx.app).await;
        assert!(!session.amr.contains(&"mfa".to_owned()), "{policy:?}");
    }
}

/// Signs Carol (no password, an authenticator app, no passkey) in with the app under the MFA
/// policy `required` and follows the authorization request to the step-up; returns the step-up
/// page's path (`/ui/login?request=`) and the seed of her app.
async fn app_only_step_up(fx: &Fx) -> (String, Vec<u8>) {
    let carol = passwordless_without_passkey(&fx.app, CAROL).await;
    let (_, seed) = enrol_totp(&fx.app, carol).await;
    let to = fx.app_sign_in(&[], &code_now(&fx.app, &seed)).await;
    assert_eq!(current_session(&fx.app).await.amr, vec![AMR_OTP.to_owned()]);
    let resp = fx.app.get(&to).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    assert!(param(&resp, "code").is_none(), "{}", location(&resp));
    let step_up = to_path(&fx.app, &location(&resp));
    assert!(step_up.starts_with("/ui/login?request="), "{step_up}");
    (step_up, seed)
}

/// The `value` of the hidden input `name` of `html`.
fn hidden_value(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let at = html
        .find(&marker)
        .unwrap_or_else(|| panic!("{name} in {html}"))
        + marker.len();
    html[at..at + html[at..].find('"').expect("quoted")].to_owned()
}

/// Posts a code from Carol's app (the next time step) to the enrolment step of the page `html`
/// (flow `flow`) and returns the answer after the redirect.
async fn post_app_code(fx: &Fx, html: &str, flow: &str, seed: &[u8]) -> TestResponse {
    next_step(&fx.app);
    let resp = fx
        .app
        .post_form(
            &format!("/ui/login/second-factor?flow={flow}"),
            &[
                ("csrf_token", csrf_from(html).as_str()),
                ("factor_token", hidden_value(html, "factor_token").as_str()),
                ("code", code_now(&fx.app, seed).as_str()),
            ],
        )
        .await;
    assert!(
        !location(&resp).contains("/authorize/continue"),
        "{}",
        location(&resp)
    );
    follow_prg(&fx.app, resp).await
}

/// A headless `totp` submission of `code` to the form of `v`, with its hidden fields
/// (`factor_token`) submitted back.
fn headless_code(v: &Value, code: &str) -> Value {
    let mut values = serde_json::Map::new();
    for f in v["form"]["fields"].as_array().expect("fields") {
        if let (Some(name), Some(value)) = (f["name"].as_str(), f["value"].as_str()) {
            values.insert(name.to_owned(), json!(value));
        }
    }
    values.insert("code".into(), json!(code));
    json!({"method": "totp", "values": values})
}

/// No authenticator-app choice on an enrolment page: no section, no secret, no code field.
fn assert_no_app_choice(html: &str) {
    for needle in [
        "id=\"mfa-enroll-totp\"",
        "id=\"totp-secret\"",
        "id=\"totp-qr\"",
        "otpauth://",
        "name=\"code\"",
        "id=\"mfa-enroll-submit\"",
    ] {
        assert!(!html.contains(needle), "{needle} in {html}");
    }
}

#[tokio::test]
async fn after_the_app_sign_in_enrolment_offers_only_a_passkey() {
    let fx = fixture(MfaPolicy::Required).await;
    let (step_up, seed) = app_only_step_up(&fx).await;
    let page = fx.app.get(&step_up).await;
    assert_eq!(page.status, 200, "{}", page.text());
    let html = page.html();
    // The enrolment page, passkey only, saying why.
    assert!(html.contains("id=\"mfa-enroll-passkey-form\""), "{html}");
    assert!(html.contains("id=\"mfa-enroll-msg-1\""), "{html}");
    assert_eq!(
        message_keys(&html),
        vec!["mfa_enroll.passkey_only".to_owned()]
    );
    assert!(
        html.contains("so your authenticator app can&#x27;t also be your second step"),
        "{html}"
    );
    assert!(!html.contains("id=\"mfa-enroll-required\""), "{html}");
    assert!(!html.contains("or use an authenticator app"), "{html}");
    assert_no_app_choice(&html);
    // A code from the app posted anyway is refused (invalid input, not an error page), and the
    // page stays passkey only.
    let options = action_of(&fx.app, &html, "mfa-enroll-passkey-form");
    let flow = &options.split("flow=").nth(1).expect("flow")[..36];
    let resp = post_app_code(&fx, &html, flow, &seed).await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    let html = resp.html();
    assert_eq!(
        message_keys(&html),
        vec![
            "mfa_enroll.passkey_only".to_owned(),
            "flow.invalid_input".to_owned()
        ]
    );
    assert_no_app_choice(&html);
    assert!(html.contains("id=\"mfa-enroll-passkey-form\""), "{html}");
    let session = current_session(&fx.app).await;
    assert!(
        !session.amr.contains(&"mfa".to_owned()),
        "{:?}",
        session.amr
    );
    // The passkey registration options are still offered for the step's user.
    let resp = fx
        .app
        .post_form(
            &format!("/ui/login/enroll/passkey/start?flow={flow}"),
            &[("csrf_token", &csrf_from(&html))],
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());

    // The headless twin: the enrolment form has no `code` field and no secret.
    let t = default_tenant(&fx.app);
    headless_support::allow_origins(
        &fx.app,
        &[headless_support::SPA],
        TenantSettings {
            mfa_policy: MfaPolicy::Required,
            ..t.settings.clone()
        },
    )
    .await;
    let request = step_up.split("request=").nth(1).expect("request");
    let (flow, v) = headless_support::start(&fx.app, "login", &json!({ "request": request })).await;
    assert_eq!(v["step"], "form", "{v}");
    assert_eq!(v["form"]["id"], "mfa-enroll", "{v}");
    assert!(v["form"].get("totp").is_none(), "{v}");
    let fields: Vec<&str> = v["form"]["fields"]
        .as_array()
        .expect("fields")
        .iter()
        .filter_map(|f| f["name"].as_str())
        .collect();
    assert!(!fields.contains(&"code"), "{v}");
    assert_eq!(
        headless_support::message_keys(&v),
        vec!["mfa_enroll.passkey_only".to_owned()]
    );
    // A code submitted anyway is refused.
    next_step(&fx.app);
    let resp = flow
        .submit(&fx.app, &headless_code(&v, &code_now(&fx.app, &seed)))
        .await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    let v = headless_support::body(&resp);
    assert_eq!(
        headless_support::message_keys(&v),
        vec![
            "mfa_enroll.passkey_only".to_owned(),
            "flow.invalid_input".to_owned()
        ]
    );
    let session = current_session(&fx.app).await;
    assert!(
        !session.amr.contains(&"mfa".to_owned()),
        "{:?}",
        session.amr
    );
}

#[tokio::test]
async fn without_passkeys_either_the_enrolment_says_nothing_can_be_added() {
    // An issuer with an IP-literal host cannot be a WebAuthn relying party.
    let app = TestApp::with(|c| {
        c.rate_limits.auth = RateQuota::per_minute(6000, 1000);
        c.public_url = PublicUrl::parse("https://192.0.2.10").expect("public url");
    })
    .await;
    // Such a tenant shows no "Lost your passkey?": the one-time-code session comes from
    // elsewhere (an email code signs in the same way, `amr = [otp]`).
    let carol = passwordless_without_passkey(&app, CAROL).await;
    let (_, seed) = enrol_totp(&app, carol).await;
    sign_in_with(&app, carol, ACR_PWD, &[AMR_OTP]).await;
    let fx = fixture_on(app, MfaPolicy::Required).await;
    let resp = fx.authorize(&[]).await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    let step_up = to_path(&fx.app, &location(&resp));
    assert!(step_up.starts_with("/ui/login?request="), "{step_up}");
    let page = fx.app.get(&step_up).await;
    let html = page.html();
    assert!(html.contains("id=\"mfa-enroll-msg-1\""), "{html}");
    assert_eq!(
        message_keys(&html),
        vec!["mfa_enroll.unavailable".to_owned()]
    );
    assert!(
        html.contains("passkeys can&#x27;t be added on this site"),
        "{html}"
    );
    assert!(!html.contains("id=\"mfa-enroll-passkey"), "{html}");
    assert!(!html.contains("webauthn.js"), "{html}");
    assert_no_app_choice(&html);
    // No form at all, only the way out.
    assert!(!html.contains("<form"), "{html}");
    assert!(html.contains("id=\"link-login\""), "{html}");

    // The headless twin: no fields, the same message; neither a code nor a passkey is accepted.
    let t = default_tenant(&fx.app);
    headless_support::allow_origins(
        &fx.app,
        &[headless_support::SPA],
        TenantSettings {
            mfa_policy: MfaPolicy::Required,
            ..t.settings.clone()
        },
    )
    .await;
    let request = step_up.split("request=").nth(1).expect("request");
    let (flow, v) = headless_support::start(&fx.app, "login", &json!({ "request": request })).await;
    assert_eq!(v["form"]["id"], "mfa-enroll", "{v}");
    assert!(v["form"].get("totp").is_none(), "{v}");
    let visible: Vec<&Value> = v["form"]["fields"]
        .as_array()
        .expect("fields")
        .iter()
        .filter(|f| f["kind"] != "hidden")
        .collect();
    assert!(visible.is_empty(), "{v}");
    assert_eq!(
        headless_support::message_keys(&v),
        vec!["mfa_enroll.unavailable".to_owned()]
    );
    let resp = flow
        .submit(&fx.app, &headless_code(&v, &code_now(&fx.app, &seed)))
        .await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    assert_eq!(
        headless_support::message_keys(&headless_support::body(&resp)),
        vec![
            "mfa_enroll.unavailable".to_owned(),
            "flow.invalid_input".to_owned()
        ]
    );
    let resp =
        headless_support::Call::post(&format!("{}/enroll/passkey/start", flow.path()), &json!({}))
            .csrf(&flow.csrf)
            .send(&fx.app)
            .await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    let session = current_session(&fx.app).await;
    assert!(
        !session.amr.contains(&"mfa".to_owned()),
        "{:?}",
        session.amr
    );
}

// ---------------------------------------------------------------------------------------------
// Headless flow API
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_headless_login_offers_and_runs_the_app_sign_in() {
    use headless_support::{method_kinds, start};
    let app = headless_support::app().await;
    let carol = passwordless(&app, CAROL).await;
    let (_, seed) = enrol_totp(&app, carol).await;

    let (flow, v) = start(&app, "login", &json!({})).await;
    assert!(
        method_kinds(&v).contains(&"authenticator_code".to_owned()),
        "{v}"
    );
    let resp = flow
        .submit(
            &app,
            &json!({"method": "authenticator_code_sign_in",
                    "values": {"identifier": CAROL, "code": WRONG}}),
        )
        .await;
    let v = headless_support::body(&resp);
    assert_eq!(v["step"], "form", "{v}");
    assert_eq!(v["form"]["id"], "login-authenticator-code");
    assert_eq!(
        headless_support::message_keys(&v),
        vec!["login.authenticator_code_invalid".to_owned()]
    );
    // The form offers the other fallback.
    assert!(
        method_kinds(&v).contains(&"recovery_code".to_owned()),
        "{v}"
    );
    let resp = flow
        .submit(
            &app,
            &json!({"method": "authenticator_code_sign_in",
                    "values": {"identifier": CAROL, "code": code_now(&app, &seed)}}),
        )
        .await;
    let v = headless_support::body(&resp);
    assert_eq!(v["step"], "completed", "{v}");
    let session = current_session(&app).await;
    assert_eq!(session.amr, vec![AMR_OTP.to_owned()]);

    // Switched off: not offered, and refused.
    let t = default_tenant(&app);
    headless_support::allow_origins(
        &app,
        &[headless_support::SPA],
        TenantSettings {
            authenticator_sign_in: false,
            ..t.settings.clone()
        },
    )
    .await;
    app.clear_cookies();
    next_step(&app);
    let (flow, v) = start(&app, "login", &json!({})).await;
    assert!(
        !method_kinds(&v).contains(&"authenticator_code".to_owned()),
        "{v}"
    );
    let resp = flow
        .submit(
            &app,
            &json!({"method": "authenticator_code_sign_in",
                    "values": {"identifier": CAROL, "code": code_now(&app, &seed)}}),
        )
        .await;
    assert_eq!(resp.status, 400, "{}", resp.text());
}

// ---------------------------------------------------------------------------------------------
// The last sign-in method and the security page
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_app_is_a_way_in_for_the_last_sign_in_method_guard() {
    let app = app().await;
    let carol = passwordless(&app, CAROL).await;
    let passkey = app
        .storage()
        .users()
        .passkeys(default_tenant(&app).id, carol)
        .await
        .expect("passkeys")[0]
        .id;
    let (totp, _) = enrol_totp(&app, carol).await;
    sign_in_as(&app, carol).await;

    // The app signs her in: the last passkey may go.
    let resp = remove(&app, passkey).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.passkey_removed".to_owned()]
    );
    // Now the app is her only way in: removing it is refused and nothing is deleted.
    let resp = remove(&app, totp).await;
    assert_eq!(resp.status, 409, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.last_sign_in_method".to_owned()]
    );
    assert!(
        app.storage()
            .users()
            .totp(default_tenant(&app).id, carol)
            .await
            .expect("totp")
            .is_some()
    );
    // With a passkey again, the app may go.
    add_passkey(&app, carol).await;
    let resp = remove(&app, totp).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["account.totp_removed".to_owned()]
    );
}

#[tokio::test]
async fn with_the_switch_off_the_app_is_no_way_in() {
    let app = app().await;
    update_settings(&app, |s| s.authenticator_sign_in = false).await;
    let carol = passwordless(&app, CAROL).await;
    let passkey = app
        .storage()
        .users()
        .passkeys(default_tenant(&app).id, carol)
        .await
        .expect("passkeys")[0]
        .id;
    enrol_totp(&app, carol).await;
    sign_in_as(&app, carol).await;
    let resp = remove(&app, passkey).await;
    assert_eq!(resp.status, 409, "{}", resp.text());
    let html = app.get(PAGE).await.html();
    assert!(!html.contains("id=\"way-authenticator\""), "{html}");
    // The codes that came with the app still sign this passwordless user in when the passkey is
    // lost (`policy::recovery_codes::signs_in_alone`), so the page lists two ways.
    assert!(html.contains("id=\"way-recovery-codes\""), "{html}");
    assert!(!html.contains("id=\"sign-in-ways-single\""), "{html}");
}

#[tokio::test]
async fn the_security_page_lists_the_ways_to_sign_in() {
    let app = app().await;
    let carol = passwordless(&app, CAROL).await;
    sign_in_as(&app, carol).await;
    // A passkey only: one way, and the app's help says it would sign her in too.
    let html = app.get(PAGE).await.html();
    assert!(html.contains("id=\"sign-in-ways\""), "{html}");
    assert!(html.contains("id=\"way-passkey\""), "{html}");
    assert!(!html.contains("id=\"way-password\""), "{html}");
    assert!(!html.contains("id=\"way-authenticator\""), "{html}");
    assert!(html.contains("id=\"sign-in-ways-single\""), "{html}");
    assert!(
        html.contains("a code from the app also signs you in"),
        "{html}"
    );
    // With the app (and its codes) and email sign-in on: the fallbacks are listed.
    enrol_totp(&app, carol).await;
    update_settings(&app, |s| {
        s.email_otp = true;
        s.magic_link = true;
    })
    .await;
    let html = app.get(PAGE).await.html();
    for id in [
        "way-passkey",
        "way-authenticator",
        "way-email-code",
        "way-magic-link",
    ] {
        assert!(html.contains(&format!("id=\"{id}\"")), "{id}: {html}");
    }
    assert!(!html.contains("id=\"sign-in-ways-single\""), "{html}");
    // The German page.
    let html = app.get(&format!("{PAGE}?ui_locales=de")).await.html();
    assert!(html.contains("So melden Sie sich an"), "{html}");

    // A password user: the app is a second factor, never listed as a way to sign in.
    app.clear_cookies();
    register(&app, "", "dave@example.com", PASSWORD).await;
    let dave = user_id(&app, "dave@example.com").await;
    enrol_totp(&app, dave).await;
    sign_in_as(&app, dave).await;
    let html = app.get(PAGE).await.html();
    assert!(html.contains("id=\"way-password\""), "{html}");
    assert!(!html.contains("id=\"way-authenticator\""), "{html}");
    assert!(
        !html.contains("a code from the app also signs you in"),
        "{html}"
    );
}

#[tokio::test]
async fn a_passwordless_user_who_lost_passkey_and_phone_signs_in_with_a_recovery_code() {
    use secrecy::ExposeSecret as _;
    let app = app().await;
    let carol = passwordless(&app, CAROL).await;
    add_passkey(&app, carol).await;
    enrol_totp(&app, carol).await;
    // The set that came with the authenticator app (plaintext known to the test).
    let (codes, hashes) = new_recovery_codes(app.kek()).expect("codes");
    app.storage()
        .users()
        .replace_recovery_codes(default_tenant(&app).id, carol, &hashes, app.clock().now())
        .await
        .expect("store codes");
    let code = codes[0].expose_secret().to_owned();

    // "Lost your passkey?" opens the app form first; switch to the recovery code.
    let page = app.get("/ui/login").await.html();
    let start = action_of(&app, &page, "login-recovery-code-start");
    let html = app
        .post_form(&start, &[("csrf_token", &csrf_from(&page))])
        .await
        .html();
    let switch = action_of(&app, &html, "login-fallback-recovery_code");
    let resp = app
        .post_form(&switch, &[("csrf_token", csrf_from(&html).as_str())])
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    let action = action_of(&app, &html, "login-recovery-code");
    let resp = post_from(
        &app,
        peer(2),
        &action,
        &[
            ("csrf_token", csrf_from(&html).as_str()),
            ("identifier", CAROL),
            ("recovery_code", code.as_str()),
        ],
    )
    .await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    assert!(
        location(&resp).contains("/ui/account/security?notice=recovery_code_sign_in"),
        "{}",
        location(&resp)
    );
    let session = current_session(&app).await;
    assert_eq!(session.user_id, carol);
    assert_eq!(session.amr, vec![AMR_OTP.to_owned()], "single factor");
}
