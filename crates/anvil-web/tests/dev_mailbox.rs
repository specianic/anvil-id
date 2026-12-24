//! The development mailbox routes (DX-04): absent unless `AppConfig.dev_mailbox` is set; when
//! set, a real sign-in code sent by the production outbox worker through the `DevMailbox`
//! transport shows up in the tenant's JSON API and completes the sign-in; every route is
//! tenant-scoped; the page escapes mail content and keeps the standard CSP.
//! Selected backend via `ANVILID_TEST_DB`.

mod email_code_support;
mod support;
mod ui_helpers;

use std::sync::Arc;

use anvil_core::model::TenantId;
use anvil_mail::{
    DevMailbox, EmailRenderer, MailTransport, OutboxWorker, OutgoingMail, StorageOutbox,
};
use anvil_web::layers::security_headers::CSP;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use email_code_support::*;
use support::{TestApp, TestResponse, json};
use ui_helpers::*;

/// The harness clock's current time, frozen (the worker and the mailbox only read it).
struct Frozen(time::OffsetDateTime);

impl anvil_core::ports::Clock for Frozen {
    fn now(&self) -> time::OffsetDateTime {
        self.0
    }
}

/// The email-code app (Alice verified, email sign-in on) with a dev mailbox wired.
async fn enabled() -> (TestApp, DevMailbox) {
    let mailbox = DevMailbox::new(50, Arc::new(Frozen(support::start_time())));
    let routes = Arc::new(mailbox.clone());
    let app = setup_with(move |c| c.dev_mailbox = Some(routes)).await;
    (app, mailbox)
}

/// One batch of the production outbox worker with the dev mailbox as the installation and the
/// tenant transport (the wiring the binary uses).
async fn deliver(app: &TestApp, mailbox: &DevMailbox) -> usize {
    let worker = OutboxWorker {
        source: Arc::new(StorageOutbox(app.storage_arc())),
        transport: Some(Arc::new(mailbox.clone()) as Arc<dyn MailTransport>),
        transports: Arc::new(mailbox.clone()),
        renderer: EmailRenderer::embedded(),
        clock: Arc::new(Frozen(anvil_core::ports::Clock::now(app.clock()))),
        from: "AnvilID <noreply@example.test>".to_owned(),
        kek: app.kek_arc(),
        on_delivery: None,
    };
    worker.run_once().await.expect("outbox batch")
}

/// Puts a mail for `tenant` straight into the mailbox (as the worker would).
async fn inject(mailbox: &DevMailbox, tenant: TenantId, to: &str, subject: &str, text: &str) {
    mailbox
        .send(OutgoingMail {
            to: to.to_owned(),
            from: String::new(),
            subject: subject.to_owned(),
            text: text.to_owned(),
            html: "<p>never shown</p>".to_owned(),
            tenant: Some(tenant),
            template: Some("test".to_owned()),
            code: None,
            links: Vec::new(),
        })
        .await
        .expect("mailbox accepts tenant mail");
}

async fn delete(app: &TestApp, path: &str) -> TestResponse {
    app.send(
        Request::builder()
            .method(Method::DELETE)
            .uri(path)
            .body(Body::empty())
            .expect("request"),
    )
    .await
}

fn subjects(resp: &TestResponse) -> Vec<String> {
    json(resp)["messages"]
        .as_array()
        .expect("messages array")
        .iter()
        .map(|m| m["subject"].as_str().expect("subject").to_owned())
        .collect()
}

#[tokio::test]
async fn mailbox_absent_when_disabled() {
    let app = TestApp::new().await;
    create_tenant(&app, "other").await;
    for path in [
        "/dev/mailbox",
        "/dev/mailbox/api/messages",
        "/dev/mailbox/api/messages/latest?to=a@example.com",
        "/t/other/dev/mailbox",
        "/t/other/dev/mailbox/api/messages/latest",
        "/t/system/dev/mailbox/api/messages",
    ] {
        let resp = app.get(path).await;
        assert_eq!(resp.status, StatusCode::NOT_FOUND, "{path}");
        // The router's HTML 404 page, not a mailbox answer.
        assert!(!resp.text().contains("\"messages\""), "{path}");
    }
    for path in [
        "/dev/mailbox/api/messages",
        "/t/other/dev/mailbox/api/messages",
    ] {
        // DELETE has no route either (the fallback answers, never a deletion).
        let resp = delete(&app, path).await;
        assert_eq!(resp.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn mailbox_captures_login_code() {
    let (app, mailbox) = enabled().await;
    let empty = app.get("/dev/mailbox/api/messages").await;
    assert_eq!(empty.status, StatusCode::OK, "{}", empty.text());
    assert_eq!(json(&empty), serde_json::json!({ "messages": [] }));
    let none = app
        .get("/dev/mailbox/api/messages/latest?to=alice@example.com")
        .await;
    assert_eq!(none.status, StatusCode::NOT_FOUND);
    assert_eq!(
        none.header("content-type"),
        Some("application/problem+json")
    );

    let page = request_code(&app, ALICE).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    assert!(deliver(&app, &mailbox).await >= 1);

    // The recipient filter is case-insensitive.
    let resp = app
        .get("/dev/mailbox/api/messages/latest?to=ALICE@Example.com")
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let m = json(&resp);
    assert_eq!(m["to"], ALICE);
    assert_eq!(m["template"], "login_code");
    let code = m["codes"][0].as_str().expect("one code").to_owned();
    assert_eq!(code.len(), 6);
    assert!(m["text"].as_str().expect("text").contains(&code));
    assert!(m["id"].as_u64().is_some());
    let received = m["received_at"].as_str().expect("received_at");
    time::OffsetDateTime::parse(received, &time::format_description::well_known::Rfc3339)
        .expect("RFC 3339 received_at");
    assert!(
        m["links"][0]
            .as_str()
            .expect("magic link")
            .contains("/ui/login/email-link?flow="),
        "{m}"
    );

    let list = app
        .get("/dev/mailbox/api/messages?to=alice@example.com")
        .await;
    assert_eq!(list.header("cache-control"), Some("no-store"));
    assert_eq!(json(&list)["messages"][0]["id"], m["id"]);
    let other = app
        .get("/dev/mailbox/api/messages?to=bob@example.com")
        .await;
    // Bob only has his registration mail: the filter never returns Alice's code.
    let bob = json(&other)["messages"]
        .as_array()
        .expect("messages array")
        .clone();
    assert!(!bob.is_empty());
    assert!(
        bob.iter()
            .all(|b| b["to"] == BOB && b["template"] != "login_code"),
        "{bob:?}"
    );

    // The captured code completes the sign-in.
    let signed_in = submit_code(&app, &page, &code).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text());
    assert_eq!(message_keys(&signed_in.html()), vec!["login.signed_in"]);
    let s = session(&app).await.expect("signed in");
    assert_eq!(s.user_id, user_id(&app, ALICE).await);
}

#[tokio::test]
async fn mailbox_is_tenant_isolated() {
    let (app, mailbox) = enabled().await;
    let b = create_tenant(&app, "b").await;
    inject(
        &mailbox,
        default_tenant(&app).id,
        ALICE,
        "for tenant a",
        "a",
    )
    .await;
    inject(&mailbox, b.id, ALICE, "for tenant b", "b").await;

    assert_eq!(
        subjects(&app.get("/dev/mailbox/api/messages").await),
        ["for tenant a"]
    );
    assert_eq!(
        subjects(&app.get("/t/b/dev/mailbox/api/messages").await),
        ["for tenant b"]
    );
    let latest_b = app
        .get("/t/b/dev/mailbox/api/messages/latest?to=alice@example.com")
        .await;
    assert_eq!(json(&latest_b)["subject"], "for tenant b");
    let page_b = app.get("/t/b/dev/mailbox").await;
    assert_eq!(page_b.status, StatusCode::OK, "{}", page_b.text());
    assert!(page_b.text().contains("for tenant b"));
    assert!(!page_b.text().contains("for tenant a"));

    // DELETE on b removes b's mail only.
    let cleared = delete(&app, "/t/b/dev/mailbox/api/messages").await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.text());
    assert_eq!(json(&cleared), serde_json::json!({ "deleted": 1 }));
    assert_eq!(cleared.header("cache-control"), Some("no-store"));
    assert_eq!(
        subjects(&app.get("/t/b/dev/mailbox/api/messages").await),
        Vec::<String>::new()
    );
    let latest_b = app
        .get("/t/b/dev/mailbox/api/messages/latest?to=alice@example.com")
        .await;
    assert_eq!(latest_b.status, StatusCode::NOT_FOUND);
    assert_eq!(
        subjects(&app.get("/dev/mailbox/api/messages").await),
        ["for tenant a"]
    );

    // A tenant without mail sees nothing from the others.
    create_tenant(&app, "c").await;
    assert_eq!(
        subjects(&app.get("/t/c/dev/mailbox/api/messages").await),
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn mailbox_page_escapes_and_keeps_csp() {
    let (app, mailbox) = enabled().await;
    inject(
        &mailbox,
        default_tenant(&app).id,
        ALICE,
        "<script>alert('s')</script>",
        "body <script>alert('t')</script> see https://op.test/ui/login?a=1&b=<x> \
         and javascript:alert(1)",
    )
    .await;
    let resp = app.get("/dev/mailbox").await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.header("content-security-policy"), Some(CSP));
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let html = resp.text();
    assert!(!html.to_ascii_lowercase().contains("<script"), "{html}");
    assert!(html.contains("&lt;script&gt;alert("), "{html}");
    assert!(
        !html.contains("never shown"),
        "the HTML part is never rendered"
    );
    assert!(!html.contains("href=\"javascript"), "{html}");
    assert!(html.contains("id=\"dev-mailbox-warning\""), "{html}");
    assert!(
        html.contains("<meta http-equiv=\"refresh\" content=\"5\">"),
        "{html}"
    );
    assert!(!html.contains("style="), "no inline styles under the CSP");
    // The extracted http(s) link is an anchor with an escaped href.
    let decoded = resp.html();
    assert!(
        decoded.contains("<a href=\"https://op.test/ui/login?a=1&amp;b=\""),
        "{decoded}"
    );
}
