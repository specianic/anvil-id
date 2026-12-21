//! Self-service account deletion (security page, `POST /ui/account/security/delete`) on the
//! selected backend (`ANVILID_TEST_DB`): it works without JavaScript through the confirmation
//! step, needs a recent sign-in, the flow binding (CSRF token, flow cookie, same-origin POST) and
//! the tenant switch `allow_account_deletion` (section hidden, POST 404 when off); the system
//! tenant's last administrator cannot delete their account. After a deletion the user, their
//! session and their refresh tokens are gone, the browser's session cookie is cleared and the
//! deletion is audited `user_deleted` with the user as actor.

mod admin_support;
mod support;
mod token_support;
mod ui_helpers;

use std::time::Duration;

use admin_support::{API, admin_token, call};
use anvil_core::model::{
    ActorKind, AuditAction, AuditQuery, BrowserSession, ClientAuthMethod, SYSTEM_ADMIN_ROLE,
    SecretHash, Tenant, TenantId, UserId,
};
use anvil_core::ports::Clock as _;
use anvil_jose::encoding::secret_hash;
use axum::body::Body;
use axum::http::{Method, Request, header};
use serde_json::json;
use support::{TestApp, TestResponse, csrf_from, location};
use token_support::{CHALLENGE, assert_oauth_error, exchange, issue_code, params, refresh};
use ui_helpers::{
    default_tenant, error_key, login, message_keys, register, session_cookie, set_settings,
    system_tenant, to_path,
};

const EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "correct horse battery";
const PAGE: &str = "/ui/account/security";

// ---------------------------------------------------------------------------------------------
// Helpers (test code only)
// ---------------------------------------------------------------------------------------------

/// An app with `email` registered and signed in on the tenant at `base` (`""` or `/t/{slug}`).
async fn signed_in_at(app: &TestApp, base: &str, email: &str) {
    register(app, base, email, PASSWORD).await;
    let resp = login(app, base, email, PASSWORD).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert!(session_cookie(app).is_some());
}

async fn signed_in() -> TestApp {
    let app = TestApp::new().await;
    signed_in_at(&app, "", EMAIL).await;
    app
}

async fn user_id(app: &TestApp, tenant: TenantId, email: &str) -> Option<UserId> {
    app.storage()
        .users()
        .get_by_email(tenant, email)
        .await
        .expect("lookup")
        .map(|u| u.id)
}

/// The session of the jar's session cookie in `tenant`, if it is active.
async fn session_of(app: &TestApp, tenant: TenantId, token: &str) -> Option<BrowserSession> {
    app.storage()
        .sessions()
        .get_active(tenant, &SecretHash(secret_hash(token)), app.clock().now())
        .await
        .expect("session lookup")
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

/// Opens the security page at `base` and returns (html, delete action, CSRF token).
async fn delete_form(app: &TestApp, base: &str) -> (String, String, String) {
    let resp = app.get(&format!("{base}{PAGE}")).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    let action = action_of(app, &html, "account-delete-form");
    let csrf = csrf_from(&html);
    (html, action, csrf)
}

/// The deletion action of the page's settings flow, built from another form of the page (for a
/// tenant whose page does not show the section).
fn delete_action_from_flow(app: &TestApp, html: &str) -> String {
    let totp = action_of(app, html, "totp-begin");
    totp.replace("/ui/account/security/totp", "/ui/account/security/delete")
}

fn assert_confirmation_step(resp: &TestResponse) {
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    assert!(
        html.contains("id=\"account-confirm\" data-action=\"delete-account\""),
        "{html}"
    );
    assert!(html.contains("id=\"form-confirm\""), "{html}");
}

async fn audit_deletions(app: &TestApp, tenant: TenantId) -> Vec<(ActorKind, Option<String>)> {
    app.storage()
        .audit()
        .query(
            tenant,
            &AuditQuery {
                limit: 100,
                ..AuditQuery::default()
            },
        )
        .await
        .expect("audit")
        .items
        .into_iter()
        .filter(|e| e.action == AuditAction::UserDeleted)
        .map(|e| (e.actor.kind, e.target))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn deleting_the_account_works_without_javascript_and_ends_everything() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    let user = user_id(&app, tenant.id, EMAIL).await.expect("user");
    let (_, token) = session_cookie(&app).expect("session cookie");
    let session = session_of(&app, tenant.id, &token).await.expect("session");
    let rp = token_support::register(
        &app,
        tenant.id,
        token_support::web_input(ClientAuthMethod::ClientSecretBasic),
    )
    .await;
    let code = issue_code(
        &app,
        tenant.id,
        &rp,
        &session,
        &params("openid offline_access", Some(CHALLENGE)),
    )
    .await;
    let resp = exchange(&app, &rp, &code).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let rt = support::json(&resp)["refresh_token"]
        .as_str()
        .expect("refresh token")
        .to_owned();

    // The section is a plain form: no script involved.
    let (html, action, csrf) = delete_form(&app, "").await;
    assert!(html.contains("id=\"account-delete\""), "{html}");
    assert!(
        action.starts_with(&format!("{PAGE}/delete?flow=")),
        "{action}"
    );
    assert!(!html.contains("account-delete-form\" data-"), "plain form");

    // The first POST only asks for confirmation, naming the account.
    let resp = app.post_form(&action, &[("csrf_token", &csrf)]).await;
    assert_confirmation_step(&resp);
    assert!(
        resp.html()
            .contains(&format!("Delete the account {EMAIL}?")),
        "{}",
        resp.html()
    );
    assert!(user_id(&app, tenant.id, EMAIL).await.is_some());
    assert!(audit_deletions(&app, tenant.id).await.is_empty());

    // The confirmed POST deletes the account and signs this browser out.
    let resp = app
        .post_form(&action, &[("csrf_token", &csrf), ("confirm", "yes")])
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    assert!(
        html.contains("data-message-key=\"account_delete.done\""),
        "{html}"
    );
    assert!(session_cookie(&app).is_none(), "session cookie cleared");

    assert!(user_id(&app, tenant.id, EMAIL).await.is_none(), "user gone");
    assert!(
        session_of(&app, tenant.id, &token).await.is_none(),
        "session revoked"
    );
    assert_oauth_error(&refresh(&app, &rp, &rt, None).await, 400, "invalid_grant");
    assert_eq!(
        audit_deletions(&app, tenant.id).await,
        vec![(ActorKind::User, Some(user.to_string()))]
    );

    // The account pages now ask to sign in.
    let resp = app.get(PAGE).await;
    assert_eq!(resp.status, 303);
}

#[tokio::test]
async fn deletion_needs_a_recent_sign_in() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    // Open the page 10 minutes after sign-in, submit 16 minutes after it.
    app.clock().advance(Duration::from_secs(10 * 60));
    let (_, action, csrf) = delete_form(&app, "").await;
    app.clock().advance(Duration::from_secs(6 * 60));
    for pairs in [
        vec![("csrf_token", csrf.as_str())],
        vec![("csrf_token", csrf.as_str()), ("confirm", "yes")],
    ] {
        let resp = app.post_form(&action, &pairs).await;
        assert_eq!(resp.status, 400, "{}", resp.text());
        let html = resp.html();
        assert_eq!(
            message_keys(&html),
            vec!["account.reauth_required".to_owned()]
        );
        assert!(html.contains("id=\"link-reauth\""), "{html}");
    }
    assert!(user_id(&app, tenant.id, EMAIL).await.is_some());
    assert!(audit_deletions(&app, tenant.id).await.is_empty());
}

#[tokio::test]
async fn deletion_switched_off_is_hidden_and_refused() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    // A flow opened while deletion was on stays useless once it is turned off.
    let (_, on_action, on_csrf) = delete_form(&app, "").await;
    let mut settings = tenant.settings.clone();
    settings.allow_account_deletion = false;
    set_settings(&app, tenant.id, settings).await;

    let resp = app.get(PAGE).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    assert!(!html.contains("id=\"account-delete\""), "{html}");
    assert!(!html.contains("account-delete-form"), "{html}");
    let action = delete_action_from_flow(&app, &html);
    let csrf = csrf_from(&html);
    for (action, csrf) in [(&action, &csrf), (&on_action, &on_csrf)] {
        for pairs in [
            vec![("csrf_token", csrf.as_str())],
            vec![("csrf_token", csrf.as_str()), ("confirm", "yes")],
        ] {
            let resp = app.post_form(action, &pairs).await;
            assert_eq!(resp.status, 404, "{}", resp.text());
        }
    }
    assert!(user_id(&app, tenant.id, EMAIL).await.is_some());
    assert!(audit_deletions(&app, tenant.id).await.is_empty());
}

#[tokio::test]
async fn deletion_without_a_valid_binding_changes_nothing() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    let (_, action, csrf) = delete_form(&app, "").await;

    // No CSRF token, a wrong one, or no flow: the csrf page.
    for (path, pairs) in [
        (action.as_str(), vec![("confirm", "yes")]),
        (
            action.as_str(),
            vec![("csrf_token", "wrong"), ("confirm", "yes")],
        ),
        (
            "/ui/account/security/delete",
            vec![("csrf_token", csrf.as_str()), ("confirm", "yes")],
        ),
    ] {
        let resp = app.post_form(path, &pairs).await;
        assert_eq!(resp.status, 403, "{path} {pairs:?}: {}", resp.text());
        assert_eq!(error_key(&resp.html()).as_deref(), Some("csrf"));
    }

    // A cross-site POST is refused before the handler.
    let body = format!("csrf_token={csrf}&confirm=yes");
    let resp = app
        .send(
            Request::builder()
                .method(Method::POST)
                .uri(&action)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("sec-fetch-site", "cross-site")
                .header(header::CONTENT_LENGTH, body.len())
                .body(Body::from(body))
                .expect("request"),
        )
        .await;
    assert_eq!(resp.status, 403, "{}", resp.text());

    // Without the flow cookie (another browser holding only the token): refused.
    assert!(ui_helpers::flow_cookie(&app).is_some());
    let (session_name, session) = session_cookie(&app).expect("session cookie");
    app.clear_cookies();
    let body = format!("csrf_token={csrf}&confirm=yes");
    let resp = app
        .send(
            Request::builder()
                .method(Method::POST)
                .uri(&action)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("sec-fetch-site", "same-origin")
                .header(header::COOKIE, format!("{session_name}={session}"))
                .header(header::CONTENT_LENGTH, body.len())
                .body(Body::from(body))
                .expect("request"),
        )
        .await;
    assert_eq!(resp.status, 403, "{}", resp.text());

    // Without a session: to the sign-in page.
    let resp = app
        .post_form(&action, &[("csrf_token", &csrf), ("confirm", "yes")])
        .await;
    assert_eq!(resp.status, 303);
    assert!(location(&resp).contains("/ui/login"), "{}", location(&resp));

    assert!(user_id(&app, tenant.id, EMAIL).await.is_some());
    assert!(audit_deletions(&app, tenant.id).await.is_empty());
}

/// Signs `email` in on the system tenant (registration opened for the test) and makes them an
/// administrator.
async fn system_admin_signed_in(app: &TestApp, email: &str) -> (Tenant, UserId) {
    let tenant = system_tenant(app);
    let mut settings = tenant.settings.clone();
    settings.registration = anvil_core::model::RegistrationMode::Open;
    set_settings(app, tenant.id, settings).await;
    signed_in_at(app, "/t/system", email).await;
    let user = user_id(app, tenant.id, email).await.expect("user");
    make_admin(app, &tenant, user).await;
    (tenant, user)
}

async fn make_admin(app: &TestApp, tenant: &Tenant, user: UserId) {
    let role = app
        .storage()
        .roles()
        .get_by_name(tenant.id, SYSTEM_ADMIN_ROLE)
        .await
        .expect("lookup")
        .expect("install creates the administrator role");
    assert!(
        app.storage()
            .roles()
            .assign(tenant.id, role.id, user, app.clock().now())
            .await
            .expect("assign")
    );
}

#[tokio::test]
async fn the_system_tenants_last_administrator_cannot_delete_their_account() {
    let app = TestApp::new().await;
    let (tenant, _) = system_admin_signed_in(&app, EMAIL).await;
    let (_, action, csrf) = delete_form(&app, "/t/system").await;
    for pairs in [
        vec![("csrf_token", csrf.as_str())],
        vec![("csrf_token", csrf.as_str()), ("confirm", "yes")],
    ] {
        let resp = app.post_form(&action, &pairs).await;
        assert_eq!(resp.status, 409, "{}", resp.text());
        assert_eq!(
            message_keys(&resp.html()),
            vec!["account.last_administrator".to_owned()]
        );
    }
    assert!(user_id(&app, tenant.id, EMAIL).await.is_some());
    assert!(audit_deletions(&app, tenant.id).await.is_empty());

    // With a second administrator the first can leave.
    let other = app
        .storage()
        .users()
        .get_by_email(tenant.id, EMAIL)
        .await
        .expect("lookup")
        .expect("user");
    let second = token_support::seed_user(&app, tenant.id, "second@example.com").await;
    make_admin(&app, &tenant, second.id).await;
    let resp = app
        .post_form(&action, &[("csrf_token", &csrf), ("confirm", "yes")])
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert!(user_id(&app, tenant.id, EMAIL).await.is_none());
    assert_eq!(
        audit_deletions(&app, tenant.id).await,
        vec![(ActorKind::User, Some(other.id.to_string()))]
    );
}

#[tokio::test]
async fn the_admin_api_reads_and_turns_the_switch() {
    let app = TestApp::new().await;
    let token = admin_token(&app, "admin:read admin:write").await;
    let path = format!("{API}/tenants/default");
    let resp = call(&app, Method::GET, &path, Some(&token), None).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        support::json(&resp)["settings"]["allow_account_deletion"],
        true
    );
    let resp = call(
        &app,
        Method::PATCH,
        &path,
        Some(&token),
        Some(json!({"settings": {"allow_account_deletion": false}})),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        support::json(&resp)["settings"]["allow_account_deletion"],
        false
    );
    let stored = app
        .storage()
        .tenants()
        .get(default_tenant(&app).id)
        .await
        .expect("lookup")
        .expect("tenant");
    assert!(!stored.settings.allow_account_deletion);
    // An unrelated patch keeps it.
    let resp = call(
        &app,
        Method::PATCH,
        &path,
        Some(&token),
        Some(json!({"settings": {"auto_link": false}})),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        support::json(&resp)["settings"]["allow_account_deletion"],
        false
    );
}
