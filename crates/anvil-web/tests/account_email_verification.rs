//! "Send a new verification email" on the account email page and the account overview, on the
//! selected backend (`ANVILID_TEST_DB`): the new link verifies the address, the send is audited,
//! a verified address gets nothing, the settings-flow binding (CSRF token, flow cookie, session)
//! is required, and the one limiter stops repeated sends.

mod support;
mod ui_helpers;

use anvil_core::model::{AuditAction, AuditEvent, AuditQuery, UserUpdate};
use anvil_core::ports::Clock as _;
use axum::body::Body;
use axum::http::{Method, Request, header};
use support::{TestApp, TestResponse, csrf_from, location};
use ui_helpers::*;

const EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "correct horse battery";
const EMAIL_PAGE: &str = "/ui/account/email";

/// A registered (unverified) user, signed in; the registration email is drained.
async fn signed_in(app: TestApp) -> TestApp {
    register(&app, "", EMAIL, PASSWORD).await;
    let resp = login(&app, "", EMAIL, PASSWORD).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert!(session_cookie(&app).is_some());
    let emails = take_emails(&app).await;
    assert_eq!(emails.len(), 1, "the registration's verification email");
    app
}

async fn unlimited() -> TestApp {
    signed_in(TestApp::with(|c| c.rate_limits.enabled = false).await).await
}

async fn user(app: &TestApp) -> anvil_core::model::User {
    app.storage()
        .users()
        .get_by_email(default_tenant(app).id, EMAIL)
        .await
        .expect("lookup")
        .expect("user")
}

async fn events(app: &TestApp, action: AuditAction) -> Vec<AuditEvent> {
    app.storage()
        .audit()
        .query(
            default_tenant(app).id,
            &AuditQuery {
                action: Some(action),
                limit: 100,
                ..AuditQuery::default()
            },
        )
        .await
        .expect("audit query")
        .items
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

/// Opens `page` and returns the resend form's (action, CSRF token).
async fn open_resend(app: &TestApp, page: &str, form_id: &str) -> (String, String) {
    let resp = app.get(page).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    (action_of(app, &html, form_id), csrf_from(&html))
}

async fn resend(app: &TestApp, action: &str, csrf: &str) -> TestResponse {
    app.post_form_follow(action, &[("csrf_token", csrf)]).await
}

fn assert_message(resp: &TestResponse, status: u16, key: &str) {
    assert_eq!(resp.status, status, "{}", resp.text());
    assert_eq!(message_keys(&resp.html()), vec![key.to_owned()]);
}

#[tokio::test]
async fn a_new_verification_link_verifies_the_address_and_is_audited() {
    let app = unlimited().await;
    let (action, csrf) = open_resend(&app, EMAIL_PAGE, "email-verify-resend").await;
    assert!(
        action.starts_with("/ui/account/email/verify?flow="),
        "{action}"
    );
    let resp = resend(&app, &action, &csrf).await;
    assert_message(&resp, 200, "account.verification_sent");
    // The page stays usable: the form is shown again for another try.
    assert!(resp.html().contains("id=\"email-verify-resend\""));

    let emails = take_emails(&app).await;
    assert_eq!(emails.len(), 1, "{emails:?}");
    assert_eq!(emails[0].to, EMAIL);
    let link = link_of(&app, &emails, "verification");
    assert!(link.starts_with("/ui/verification?token="), "{link}");
    assert_eq!(emails[0].payload["expires_in"], "24 hours");

    let u = user(&app).await;
    let sent = events(&app, AuditAction::VerificationEmailSent).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].target.as_deref(), Some(u.id.to_string().as_str()));

    // The new link verifies the address.
    let resp = submit_form(&app, &link, &[]).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        message_keys(&resp.html()),
        vec!["verification.done".to_owned()]
    );
    assert!(user(&app).await.email_verified);

    // Verified: neither page offers the action any more.
    let html = app.get(EMAIL_PAGE).await.html();
    assert!(!html.contains("email-verify-resend"), "{html}");
    let html = app.get("/ui/account/").await.html();
    assert!(!html.contains("overview-verify-resend"), "{html}");
}

#[tokio::test]
async fn the_overview_offers_the_resend_without_javascript() {
    let app = unlimited().await;
    let (action, csrf) = open_resend(&app, "/ui/account/", "overview-verify-resend").await;
    assert!(
        action.starts_with("/ui/account/email/verify?flow="),
        "{action}"
    );
    let resp = resend(&app, &action, &csrf).await;
    assert_message(&resp, 200, "account.verification_sent");
    let emails = take_emails(&app).await;
    link_of(&app, &emails, "verification");
}

#[tokio::test]
async fn a_verified_address_gets_nothing() {
    let app = unlimited().await;
    // The page was opened while unverified; the address is verified meanwhile.
    let (action, csrf) = open_resend(&app, EMAIL_PAGE, "email-verify-resend").await;
    let u = user(&app).await;
    app.storage()
        .users()
        .update(
            default_tenant(&app).id,
            u.id,
            &UserUpdate {
                email_verified: Some(true),
                ..UserUpdate::default()
            },
            app.clock().now(),
        )
        .await
        .expect("update")
        .expect("user");
    let resp = resend(&app, &action, &csrf).await;
    assert_message(&resp, 200, "account.verification_already");
    assert!(take_emails(&app).await.is_empty());
    assert!(
        events(&app, AuditAction::VerificationEmailSent)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn the_resend_requires_the_settings_flow_binding_and_a_session() {
    let app = unlimited().await;
    let (action, csrf) = open_resend(&app, EMAIL_PAGE, "email-verify-resend").await;

    // No CSRF token, a wrong one, no flow id: the csrf page, nothing sent.
    for (path, pairs) in [
        (action.as_str(), vec![]),
        (action.as_str(), vec![("csrf_token", "wrong")]),
        (
            "/ui/account/email/verify",
            vec![("csrf_token", csrf.as_str())],
        ),
    ] {
        let resp = app.post_form(path, &pairs).await;
        assert_eq!(resp.status, 403, "{path}: {}", resp.text());
        assert_eq!(error_key(&resp.html()).as_deref(), Some("csrf"));
    }

    // Without the flow cookie (another browser holding only the session): refused.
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
                .uri(&action)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie)
                .body(Body::from(format!("csrf_token={csrf}")))
                .expect("request"),
        )
        .await;
    assert_eq!(resp.status, 403, "{}", resp.text());

    // Without a session: to sign-in.
    app.clear_cookies();
    let resp = app.post_form(&action, &[("csrf_token", &csrf)]).await;
    assert_eq!(resp.status, 303);
    assert!(location(&resp).contains("/ui/login"), "{}", location(&resp));

    assert!(take_emails(&app).await.is_empty());
    assert!(
        events(&app, AuditAction::VerificationEmailSent)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn repeated_resends_are_stopped_by_the_limiter() {
    let app = signed_in(TestApp::new().await).await;
    let (action, csrf) = open_resend(&app, EMAIL_PAGE, "email-verify-resend").await;
    let mut sent = 0;
    let mut throttled = None;
    for _ in 0..20 {
        let resp = resend(&app, &action, &csrf).await;
        if resp.status == 429 {
            throttled = Some(resp);
            break;
        }
        assert_message(&resp, 200, "account.verification_sent");
        sent += 1;
    }
    let resp = throttled.expect("the limiter stops the sends");
    assert!(sent >= 1, "a few sends are allowed first");
    assert_message(&resp, 429, "account.verification_throttled");
    assert!(resp.headers.get("retry-after").is_some());
    // Exactly the allowed sends went out; the refused one sent nothing.
    assert_eq!(take_emails(&app).await.len(), sent);
    assert_eq!(
        events(&app, AuditAction::VerificationEmailSent).await.len(),
        sent
    );
}
