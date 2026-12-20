//! 1.3 email delivery status and template preview (UI-12):
//!
//! - `GET …/email-delivery` answers 200 with `source` `tenant` (with the SMTP view, never the
//!   password), `installation` (the `/system/info` `smtp_configured` flag) or `none`;
//! - `POST …/email-templates/{kind}/preview` renders a submitted template with the fixed sample
//!   values the save check uses, stores nothing, queues nothing and audits nothing.
//!
//! The rejections (401/403/404/422) are in `security_admin_email_v13.rs`.

mod admin_support;
mod support;

use admin_support::*;
use anvil_cache::limiter::RateQuota;
use anvil_core::model::AuditQuery;
use anvil_core::ports::Clock as _;
use axum::http::Method;
use serde_json::{Value, json};
use support::{TestApp, TestResponse, json as body_json};

async fn app(installation_smtp: bool) -> TestApp {
    TestApp::with(|c| {
        c.rate_limits.admin = RateQuota::per_second(100_000, 100_000);
        c.installation_smtp = installation_smtp;
        // `/system/info` needs a version to answer.
        c.server_version = Some("0.0.0-test".to_owned());
    })
    .await
}

fn ok(resp: &TestResponse) -> Value {
    assert_eq!(resp.status.as_u16(), 200, "{}", resp.text());
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    body_json(resp)
}

async fn get(app: &TestApp, t: &str, path: &str) -> TestResponse {
    call(app, Method::GET, &format!("{API}{path}"), Some(t), None).await
}

async fn send(app: &TestApp, t: &str, method: Method, path: &str, body: Value) -> TestResponse {
    call(app, method, &format!("{API}{path}"), Some(t), Some(body)).await
}

const DELIVERY: &str = "/tenants/default/email-delivery";

#[tokio::test]
async fn email_delivery_reports_none_then_installation_without_a_404() {
    for (installation, expected) in [(false, "none"), (true, "installation")] {
        let app = app(installation).await;
        let t = admin_token(&app, "admin:settings:read").await;
        let body = ok(&get(&app, &t, DELIVERY).await);
        assert_eq!(body, json!({ "source": expected, "smtp": null }));

        // Same flag as `/system/info`.
        let info = ok(&get(&app, &t, "/system/info").await);
        assert_eq!(info["smtp_configured"], installation);

        // GET /smtp keeps its behaviour: 404 without tenant settings.
        assert_problem(&get(&app, &t, "/tenants/default/smtp").await, 404);
    }
}

#[tokio::test]
async fn email_delivery_reports_tenant_settings_without_the_password() {
    for installation in [false, true] {
        let app = app(installation).await;
        let t = admin_token(&app, "admin:settings:write").await;
        let password = "delivery-password-never-shown-7";
        let resp = send(
            &app,
            &t,
            Method::PUT,
            "/tenants/default/smtp",
            json!({
                "host": "smtp.example.com", "port": 587, "username": "mailer",
                "password": password, "from": "noreply@example.com", "tls": "starttls",
            }),
        )
        .await;
        let stored = ok(&resp);

        let resp = get(&app, &t, DELIVERY).await;
        assert!(!resp.text().contains(password), "{}", resp.text());
        let body = ok(&resp);
        assert_eq!(body["source"], "tenant");
        assert_eq!(body["smtp"], stored);
        assert_eq!(body["smtp"]["host"], "smtp.example.com");
        assert_eq!(body["smtp"]["password_set"], true);
        assert!(body["smtp"].get("password").is_none(), "{body}");

        // Removing the tenant settings falls back to the installation (or none).
        let resp = call(
            &app,
            Method::DELETE,
            &format!("{API}/tenants/default/smtp"),
            Some(&t),
            None,
        )
        .await;
        assert_eq!(resp.status.as_u16(), 204, "{}", resp.text());
        let body = ok(&get(&app, &t, DELIVERY).await);
        let expected = if installation { "installation" } else { "none" };
        assert_eq!(body["source"], expected);
    }
}

#[tokio::test]
async fn preview_renders_the_check_sample_values() {
    let app = app(false).await;
    let t = admin_token(&app, "admin:settings:read").await;
    let body = ok(&send(
        &app,
        &t,
        Method::POST,
        "/tenants/default/email-templates/verification/preview",
        json!({
            "subject": "Confirm your {{ tenant_name }} address",
            "body_html": "<p>Hello {{ email }}</p><a href=\"{{ link }}\">Confirm</a>",
            "body_text": "Hello {{ email }}, open {{ link }} within {{ expires_in }}.",
        }),
    )
    .await);
    assert_eq!(body["subject"], "Confirm your Example Organisation address");
    assert_eq!(
        body["body_text"],
        "Hello user@example.com, open \
         https://id.example.com/t/default/ui/verification?token=sample-token within 1 hour."
    );
    let html = body["body_html"].as_str().unwrap();
    assert!(html.contains("<p>Hello user@example.com</p>"), "{html}");
    // Autoescaped like a delivered email.
    assert!(html.contains("https:&#x2f;&#x2f;id.example.com"), "{html}");
    assert_eq!(body.as_object().unwrap().len(), 3, "{body}");

    // Other kinds use their own sample values.
    let body = ok(&send(
        &app,
        &t,
        Method::POST,
        "/tenants/default/email-templates/recovery_code_used/preview",
        json!({
            "subject": "{{ remaining }} left",
            "body_html": "<p>{{ tenant_name }}</p>",
            "body_text": "{{ remaining }}",
        }),
    )
    .await);
    assert_eq!(body["subject"], "7 left");
    assert_eq!(body["body_text"], "7");
}

#[tokio::test]
async fn preview_stores_queues_and_audits_nothing() {
    let app = app(true).await;
    let t = admin_token(&app, "admin:settings:write").await;
    let path = "/tenants/default/email-templates/verification";
    let before = ok(&get(&app, &t, path).await);
    assert_eq!(before["customized"], false);
    let tenant = app.default.as_ref().unwrap().tenant.id;
    let events = |app: &TestApp| {
        let storage = app.storage_arc();
        async move {
            storage
                .audit()
                .query(
                    tenant,
                    &AuditQuery {
                        limit: 500,
                        ..AuditQuery::default()
                    },
                )
                .await
                .unwrap()
                .items
                .len()
        }
    };
    let audit_before = events(&app).await;

    let resp = send(
        &app,
        &t,
        Method::POST,
        &format!("{path}/preview"),
        json!({ "subject": "Preview {{ tenant_name }}", "body_html": "<p>x</p>", "body_text": "x" }),
    )
    .await;
    ok(&resp);

    assert_eq!(ok(&get(&app, &t, path).await), before);
    assert_eq!(events(&app).await, audit_before);
    let queued = app
        .storage()
        .outbox()
        .claim_due(app.clock().now(), 50, std::time::Duration::from_secs(120))
        .await
        .unwrap();
    assert!(queued.is_empty(), "{queued:?}");
}
