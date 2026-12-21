//! The pending email change on the account email page, on the selected backend
//! (`ANVILID_TEST_DB`): the page shows the address waiting for confirmation and when the link
//! was sent; "Send the link again" issues a new link and withdraws the old one; "Cancel the
//! change" withdraws the link so it can no longer confirm; a taken address looks the same as a
//! free one; and the binding and re-authentication refusals change nothing.

mod support;
mod ui_helpers;

use std::time::Duration;

use anvil_core::model::{AuditAction, AuditQuery, NewUser, StandardClaims, UserId, UserStatus};
use anvil_core::ports::Clock as _;
use support::{TestApp, TestResponse, csrf_from};
use ui_helpers::*;

const EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "correct horse battery";
const NEW_EMAIL: &str = "alice.new@example.com";
const PAGE: &str = "/ui/account/email";

// ---------------------------------------------------------------------------------------------
// Helpers (test code only)
// ---------------------------------------------------------------------------------------------

async fn signed_in() -> TestApp {
    let app = TestApp::new().await;
    register(&app, "", EMAIL, PASSWORD).await;
    let resp = login(&app, "", EMAIL, PASSWORD).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    take_emails(&app).await;
    app
}

/// The `action` of the form with `id`, as a path.
fn action_of(app: &TestApp, html: &str, form_id: &str) -> String {
    let start = html
        .find(&format!("<form id=\"{form_id}\""))
        .unwrap_or_else(|| panic!("form #{form_id} in {html}"));
    form_action(app, &html[start..])
}

fn assert_message(resp: &TestResponse, status: u16, key: &str) {
    assert_eq!(resp.status, status, "{}", resp.text());
    assert_eq!(message_keys(&resp.html()), vec![key.to_owned()]);
}

async fn page(app: &TestApp) -> String {
    let resp = app.get(PAGE).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    resp.html()
}

/// Posts the page's form `form_id` (with the page's CSRF token) and returns the answer.
async fn submit(app: &TestApp, form_id: &str, extra: &[(&str, &str)]) -> TestResponse {
    let html = page(app).await;
    let action = action_of(app, &html, form_id);
    let csrf = csrf_from(&html);
    let mut pairs = vec![("csrf_token", csrf.as_str())];
    pairs.extend_from_slice(extra);
    app.post_form_follow(&action, &pairs).await
}

/// The `token` hidden field of the confirmation page behind `link`.
async fn link_token(app: &TestApp, link: &str) -> String {
    hidden_inputs(&app.get(link).await.html())
        .into_iter()
        .find(|(k, _)| k == "token")
        .map(|(_, v)| v)
        .expect("token field")
}

async fn confirm(app: &TestApp, token: &str) -> TestResponse {
    app.post_form_follow("/ui/account/email/confirm", &[("token", token)])
        .await
}

async fn current_email(app: &TestApp, id: UserId) -> String {
    app.storage()
        .users()
        .get(default_tenant(app).id, id)
        .await
        .expect("get")
        .expect("user")
        .email
}

async fn alice(app: &TestApp) -> UserId {
    app.storage()
        .users()
        .get_by_email(default_tenant(app).id, EMAIL)
        .await
        .expect("lookup")
        .expect("alice")
        .id
}

async fn requested_events(app: &TestApp) -> usize {
    app.storage()
        .audit()
        .query(
            default_tenant(app).id,
            &AuditQuery {
                limit: 200,
                ..AuditQuery::default()
            },
        )
        .await
        .expect("audit")
        .items
        .into_iter()
        .filter(|e| e.action == AuditAction::EmailChangeRequested)
        .count()
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_page_shows_the_pending_change_and_resend_replaces_the_link() {
    let app = signed_in().await;
    let id = alice(&app).await;
    assert!(!page(&app).await.contains("id=\"email-pending\""));

    let resp = submit(&app, "email-change", &[("new_email", NEW_EMAIL)]).await;
    assert_message(&resp, 200, "account.email_change_sent");
    let html = resp.html();
    assert!(html.contains("id=\"email-pending\""), "{html}");
    assert_eq!(element_text(&html, "email-pending-address"), NEW_EMAIL);
    assert!(html.contains("<time datetime="), "{html}");
    assert!(html.contains("id=\"email-pending-resend\""));
    assert!(html.contains("id=\"email-pending-cancel\""));
    assert!(!html.contains("<script"), "no script");
    // A fresh GET shows it too.
    assert_eq!(
        element_text(&page(&app).await, "email-pending-address"),
        NEW_EMAIL
    );
    let first = link_of(&app, &take_emails(&app).await, "email_change");
    let first = link_token(&app, &first).await;

    // Send the link again: a new email to the pending address, the old link withdrawn.
    let resp = submit(&app, "email-pending-resend", &[]).await;
    assert_message(&resp, 200, "account.email_change_sent");
    let emails = take_emails(&app).await;
    assert_eq!(emails.len(), 1, "{emails:?}");
    assert_eq!(emails[0].to, NEW_EMAIL);
    let second = link_token(&app, &link_of(&app, &emails, "email_change")).await;
    assert_ne!(first, second);
    assert_eq!(requested_events(&app).await, 2);

    assert_message(
        &confirm(&app, &first).await,
        400,
        "account.email_token_invalid",
    );
    assert_eq!(current_email(&app, id).await, EMAIL);
    assert_message(&confirm(&app, &second).await, 200, "account.email_changed");
    assert_eq!(current_email(&app, id).await, NEW_EMAIL);
    assert!(!page(&app).await.contains("id=\"email-pending\""));
}

#[tokio::test]
async fn a_new_request_withdraws_the_earlier_link() {
    let app = signed_in().await;
    let id = alice(&app).await;
    submit(&app, "email-change", &[("new_email", NEW_EMAIL)]).await;
    let first = link_token(
        &app,
        &link_of(&app, &take_emails(&app).await, "email_change"),
    )
    .await;
    submit(
        &app,
        "email-change",
        &[("new_email", "alice.other@example.com")],
    )
    .await;
    take_emails(&app).await;
    assert_eq!(
        element_text(&page(&app).await, "email-pending-address"),
        "alice.other@example.com"
    );
    assert_message(
        &confirm(&app, &first).await,
        400,
        "account.email_token_invalid",
    );
    assert_eq!(current_email(&app, id).await, EMAIL);
}

#[tokio::test]
async fn cancel_makes_the_emailed_link_stop_working() {
    let app = signed_in().await;
    let id = alice(&app).await;
    submit(&app, "email-change", &[("new_email", NEW_EMAIL)]).await;
    let link = link_of(&app, &take_emails(&app).await, "email_change");
    let token = link_token(&app, &link).await;

    let resp = submit(&app, "email-pending-cancel", &[]).await;
    assert_message(&resp, 200, "account.email_change_cancelled");
    assert!(!resp.html().contains("id=\"email-pending\""));

    // The outstanding link no longer confirms anything.
    assert_message(
        &confirm(&app, &token).await,
        400,
        "account.email_token_invalid",
    );
    assert_eq!(current_email(&app, id).await, EMAIL);
    assert!(take_emails(&app).await.is_empty());

    // Nothing pending: cancel says so, resend refuses and sends nothing.
    let html = page(&app).await;
    let (cancel, csrf) = (
        // The forms are gone; post to the same routes with the page's binding.
        action_of(&app, &html, "email-change")
            .replace("/ui/account/email?", "/ui/account/email/change/cancel?"),
        csrf_from(&html),
    );
    let resp = app
        .post_form_follow(&cancel, &[("csrf_token", &csrf)])
        .await;
    assert_message(&resp, 200, "account.email_change_not_pending");
    let resend = cancel.replace("/change/cancel?", "/change/resend?");
    let resp = app
        .post_form_follow(&resend, &[("csrf_token", &csrf)])
        .await;
    assert_message(&resp, 400, "account.email_change_not_pending");
    assert!(take_emails(&app).await.is_empty());
}

#[tokio::test]
async fn a_taken_address_looks_pending_like_a_free_one_and_is_never_sent() {
    let app = signed_in().await;
    let tenant = default_tenant(&app);
    app.storage()
        .users()
        .create(
            tenant.id,
            &NewUser {
                id: UserId::new_v7(),
                email: "bob@example.com".into(),
                email_verified: true,
                username: None,
                claims: StandardClaims::default(),
                status: UserStatus::Active,
                created_at: app.clock().now(),
            },
            None,
            None,
            None,
        )
        .await
        .expect("bob");
    let resp = submit(&app, "email-change", &[("new_email", "bob@example.com")]).await;
    assert_message(&resp, 200, "account.email_change_sent");
    assert_eq!(
        element_text(&resp.html(), "email-pending-address"),
        "bob@example.com"
    );
    assert!(take_emails(&app).await.is_empty());
    let resp = submit(&app, "email-pending-resend", &[]).await;
    assert_message(&resp, 200, "account.email_change_sent");
    assert!(take_emails(&app).await.is_empty(), "still nothing sent");
    let resp = submit(&app, "email-pending-cancel", &[]).await;
    assert_message(&resp, 200, "account.email_change_cancelled");
}

#[tokio::test]
async fn resend_needs_a_recent_sign_in_and_both_need_the_binding() {
    let app = signed_in().await;
    submit(&app, "email-change", &[("new_email", NEW_EMAIL)]).await;
    let link = link_of(&app, &take_emails(&app).await, "email_change");
    let token = link_token(&app, &link).await;

    // Without or with a wrong CSRF token: the csrf page, nothing changes.
    let html = page(&app).await;
    for form in ["email-pending-resend", "email-pending-cancel"] {
        let action = action_of(&app, &html, form);
        for pairs in [vec![], vec![("csrf_token", "wrong")]] {
            let resp = app.post_form_follow(&action, &pairs).await;
            assert_eq!(resp.status, 403, "{form} {pairs:?}");
            assert_eq!(error_key(&resp.html()).as_deref(), Some("csrf"));
        }
    }
    assert!(take_emails(&app).await.is_empty());

    // 16 minutes after sign-in: resend needs a new sign-in, cancel does not.
    app.clock().advance(Duration::from_secs(16 * 60));
    let resp = submit(&app, "email-pending-resend", &[]).await;
    assert_message(&resp, 400, "account.reauth_required");
    assert!(take_emails(&app).await.is_empty());
    assert!(
        resp.html().contains("id=\"email-pending\""),
        "still pending"
    );
    let resp = submit(&app, "email-pending-cancel", &[]).await;
    assert_message(&resp, 200, "account.email_change_cancelled");
    assert_message(
        &confirm(&app, &token).await,
        400,
        "account.email_token_invalid",
    );
}

#[tokio::test]
async fn another_users_cancel_never_touches_this_users_link() {
    let app = signed_in().await;
    let id = alice(&app).await;
    submit(&app, "email-change", &[("new_email", NEW_EMAIL)]).await;
    let token = link_token(
        &app,
        &link_of(&app, &take_emails(&app).await, "email_change"),
    )
    .await;

    // Bob signs in in another browser and cancels his (absent) change.
    app.clear_cookies();
    register(&app, "", "bob@example.com", PASSWORD).await;
    login(&app, "", "bob@example.com", PASSWORD).await;
    take_emails(&app).await;
    let html = page(&app).await;
    assert!(
        !html.contains("id=\"email-pending\""),
        "Alice's change is not Bob's"
    );
    let cancel = action_of(&app, &html, "email-change")
        .replace("/ui/account/email?", "/ui/account/email/change/cancel?");
    let resp = app
        .post_form_follow(&cancel, &[("csrf_token", &csrf_from(&html))])
        .await;
    assert_message(&resp, 200, "account.email_change_not_pending");

    assert_message(&confirm(&app, &token).await, 200, "account.email_changed");
    assert_eq!(current_email(&app, id).await, NEW_EMAIL);
}

async fn cancelled_events(app: &TestApp) -> usize {
    app.storage()
        .audit()
        .query(
            default_tenant(app).id,
            &AuditQuery {
                limit: 200,
                ..AuditQuery::default()
            },
        )
        .await
        .expect("audit")
        .items
        .into_iter()
        .filter(|e| e.action == AuditAction::EmailChangeCancelled)
        .count()
}

/// A cancel that withdrew a link is audited once; a cancel with nothing pending is not.
#[tokio::test]
async fn cancelling_a_pending_change_is_audited() {
    let app = signed_in().await;
    submit(&app, "email-change", &[("new_email", NEW_EMAIL)]).await;
    take_emails(&app).await;
    assert_eq!(cancelled_events(&app).await, 0);

    let resp = submit(&app, "email-pending-cancel", &[]).await;
    assert_message(&resp, 200, "account.email_change_cancelled");
    assert_eq!(cancelled_events(&app).await, 1);

    // Nothing pending any more: the next cancel writes nothing.
    let html = page(&app).await;
    let cancel = action_of(&app, &html, "email-change")
        .replace("/ui/account/email?", "/ui/account/email/change/cancel?");
    app.post_form_follow(&cancel, &[("csrf_token", &csrf_from(&html))])
        .await;
    assert_eq!(cancelled_events(&app).await, 1);
}

/// "Send the link again" counts against the limiter: after a few sends the page answers 429
/// with `Retry-After` and sends nothing more.
#[tokio::test]
async fn repeated_email_change_resends_are_stopped_by_the_limiter() {
    let app = signed_in().await;
    submit(&app, "email-change", &[("new_email", NEW_EMAIL)]).await;
    take_emails(&app).await;
    let mut sent = 0;
    let mut throttled = None;
    for _ in 0..20 {
        let resp = submit(&app, "email-pending-resend", &[]).await;
        if resp.status == 429 {
            throttled = Some(resp);
            break;
        }
        assert_message(&resp, 200, "account.email_change_sent");
        sent += 1;
    }
    let resp = throttled.expect("the limiter stops the resends");
    assert!(sent >= 1, "a few resends are allowed first");
    assert_message(&resp, 429, "account.verification_throttled");
    assert!(resp.headers.get("retry-after").is_some());
    assert_eq!(take_emails(&app).await.len(), sent);
}
