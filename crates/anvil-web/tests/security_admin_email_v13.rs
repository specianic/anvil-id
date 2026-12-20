//! Negative tests for the 1.3 email routes (QUAL-01, UI-12): `GET …/email-delivery` and
//! `POST …/email-templates/{kind}/preview` reject a missing token and tokens of another tenant
//! (401), a token without a settings scope (403) and an unknown tenant (404); the preview also
//! rejects an unknown kind (404) and an invalid template (422 naming the field and line, the
//! same problem as saving).

mod admin_support;
mod support;

use admin_support::*;
use anvil_cache::limiter::RateQuota;
use axum::http::Method;
use serde_json::{Value, json};
use support::{TestApp, TestResponse};

async fn app() -> TestApp {
    TestApp::with(|c| c.rate_limits.admin = RateQuota::per_second(100_000, 100_000)).await
}

fn valid_template() -> Value {
    json!({
        "subject": "Hi {{ tenant_name }}",
        "body_html": "<p>{{ link }}</p>",
        "body_text": "{{ link }}",
    })
}

/// The two routes on `tenant`: method, path, body.
fn routes(tenant: &str) -> Vec<(Method, String, Option<Value>)> {
    let base = format!("{API}/tenants/{tenant}");
    vec![
        (Method::GET, format!("{base}/email-delivery"), None),
        (
            Method::POST,
            format!("{base}/email-templates/verification/preview"),
            Some(valid_template()),
        ),
    ]
}

async fn send(
    app: &TestApp,
    route: &(Method, String, Option<Value>),
    t: Option<&str>,
) -> TestResponse {
    call(app, route.0.clone(), &route.1, t, route.2.clone()).await
}

fn assert_unauthorized(resp: &TestResponse, what: &str) {
    let body = assert_problem(resp, 401);
    assert_eq!(body["type"], "urn:anvilid:problem:invalid_token", "{what}");
    assert!(
        resp.header("www-authenticate")
            .is_some_and(|c| c.starts_with("Bearer")),
        "{what}"
    );
    assert_eq!(resp.header("cache-control"), Some("no-store"), "{what}");
}

#[tokio::test]
async fn email_delivery_and_preview_reject_a_missing_token() {
    let app = app().await;
    for route in routes("default") {
        let resp = send(&app, &route, None).await;
        assert_unauthorized(&resp, &route.1);
    }
}

#[tokio::test]
async fn email_delivery_and_preview_reject_tokens_of_another_tenant() {
    let app = app().await;
    let default = app.default.as_ref().unwrap();
    let client_id = system_client(&app, &["admin:write"]).await;
    // A genuine default-tenant token, and the default key claiming the system issuer.
    let tokens = [
        mint_access_token(
            &app,
            default,
            &app.issuer(None),
            &client_id,
            "admin:read admin:write",
        )
        .await,
        mint_access_token(
            &app,
            default,
            &system_issuer(&app),
            &client_id,
            "admin:read admin:write",
        )
        .await,
    ];
    for token in &tokens {
        for route in routes("default") {
            let resp = send(&app, &route, Some(token)).await;
            assert_unauthorized(&resp, &route.1);
        }
    }
}

#[tokio::test]
async fn email_delivery_and_preview_require_a_settings_scope() {
    let app = app().await;
    let unrelated = admin_token(
        &app,
        "admin:tenants:write admin:clients:write admin:users:write",
    )
    .await;
    for route in routes("default") {
        let resp = send(&app, &route, Some(&unrelated)).await;
        let body = assert_problem(&resp, 403);
        assert_eq!(
            body["type"], "urn:anvilid:problem:insufficient_scope",
            "{}",
            route.1
        );
        assert_eq!(resp.header("cache-control"), Some("no-store"));
    }
    // Every settings or broad scope reads both (the preview stores nothing).
    for scope in [
        "admin:settings:read",
        "admin:settings:write",
        "admin:read",
        "admin:write",
    ] {
        let token = admin_token(&app, scope).await;
        for route in routes("default") {
            let resp = send(&app, &route, Some(&token)).await;
            assert_eq!(
                resp.status.as_u16(),
                200,
                "{scope} {}: {}",
                route.1,
                resp.text()
            );
        }
    }
}

#[tokio::test]
async fn email_delivery_and_preview_reject_an_unknown_tenant() {
    let app = app().await;
    let token = admin_token(&app, "admin:settings:read").await;
    for route in routes("no-such-tenant") {
        let resp = send(&app, &route, Some(&token)).await;
        assert_problem(&resp, 404);
    }
}

#[tokio::test]
async fn preview_rejects_an_unknown_kind() {
    let app = app().await;
    let token = admin_token(&app, "admin:settings:read").await;
    for kind in ["newsletter", "Verification", "verification.html"] {
        let resp = call(
            &app,
            Method::POST,
            &format!("{API}/tenants/default/email-templates/{kind}/preview"),
            Some(&token),
            Some(valid_template()),
        )
        .await;
        assert_problem(&resp, 404);
    }
}

async fn preview(app: &TestApp, token: &str, body: Value) -> TestResponse {
    call(
        app,
        Method::POST,
        &format!("{API}/tenants/default/email-templates/verification/preview"),
        Some(token),
        Some(body),
    )
    .await
}

#[tokio::test]
async fn preview_rejects_an_invalid_template_with_field_and_line() {
    let app = app().await;
    let token = admin_token(&app, "admin:settings:write").await;
    // Unknown variable on line 3 of the text body.
    let bad = json!({
        "subject": "Hi {{ tenant_name }}",
        "body_html": "<p>{{ link }}</p>",
        "body_text": "Hello\n\n{{ unknown_var }}\n",
    });
    let resp = preview(&app, &token, bad.clone()).await;
    let body = assert_problem(&resp, 422);
    assert_eq!(body["errors"][0]["field"], "body_text", "{body}");
    assert_eq!(body["errors"][0]["line"], 3, "{body}");
    assert!(
        body["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("unknown_var"),
        "{body}"
    );
    // The same problem as saving the template.
    let saved = call(
        &app,
        Method::PUT,
        &format!("{API}/tenants/default/email-templates/verification"),
        Some(&token),
        Some(bad),
    )
    .await;
    assert_eq!(assert_problem(&saved, 422), body);

    // Syntax error in the HTML body, multi-line subject.
    let resp = preview(
        &app,
        &token,
        json!({ "subject": "Hi", "body_html": "<p>\n{{ email }\n</p>", "body_text": "x" }),
    )
    .await;
    assert_field_error(&resp, "body_html");
    let resp = preview(
        &app,
        &token,
        json!({ "subject": "Hi\nBcc: x@example.com", "body_html": "x", "body_text": "x" }),
    )
    .await;
    assert_field_error(&resp, "subject");
    // Oversized subject (the service limit; whole bodies are capped by the body limit first).
    let resp = preview(
        &app,
        &token,
        json!({ "subject": "x".repeat(1_001), "body_html": "x", "body_text": "x" }),
    )
    .await;
    assert_field_error(&resp, "subject");
}

#[tokio::test]
async fn preview_rejects_unknown_and_missing_fields() {
    let app = app().await;
    let token = admin_token(&app, "admin:settings:read").await;
    let mut extra = valid_template();
    extra["to"] = json!("victim@example.com");
    for body in [extra, json!({ "subject": "Hi" })] {
        let resp = preview(&app, &token, body).await;
        let status = resp.status.as_u16();
        assert!(status == 400 || status == 422, "{status}: {}", resp.text());
    }
}
