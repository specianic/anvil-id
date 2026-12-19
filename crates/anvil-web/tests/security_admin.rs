//! Negative tests for management API authentication and authorisation (QUAL-01): every way a
//! request can lack the right credentials is rejected.

mod admin_support;
mod support;

use std::time::Duration;

use admin_support::*;
use anvil_core::ports::Clock as _;
use axum::body::Body;
use axum::http::{Method, Request, header};
use serde_json::json;
use support::TestApp;

fn tenants() -> String {
    format!("{API}/tenants")
}

fn assert_unauthorized(resp: &support::TestResponse) {
    let body = assert_problem(resp, 401);
    assert_eq!(body["type"], "urn:anvilid:problem:invalid_token");
    let challenge = resp.header("www-authenticate").expect("WWW-Authenticate");
    assert!(challenge.starts_with("Bearer"), "{challenge}");
}

fn assert_insufficient_scope(resp: &support::TestResponse) {
    let body = assert_problem(resp, 403);
    assert_eq!(body["type"], "urn:anvilid:problem:insufficient_scope");
    let challenge = resp.header("www-authenticate").expect("WWW-Authenticate");
    assert!(
        challenge.starts_with("Bearer") && challenge.contains("error=\"insufficient_scope\""),
        "{challenge}"
    );
}

#[tokio::test]
async fn missing_or_malformed_authorization_is_401() {
    let app = TestApp::new().await;
    let resp = call(&app, Method::GET, &tenants(), None, None).await;
    assert_unauthorized(&resp);
    // No credentials at all: a challenge without an error code (RFC 6750 §3.1).
    assert!(!resp.header("www-authenticate").unwrap().contains("error="));

    let token = admin_token(&app, "admin:read").await;
    for value in [
        format!("Basic {token}"),
        "Bearer".to_owned(),
        "Bearer ".to_owned(),
        format!("Bearer {token} extra"),
        "Bearer not.a.jwt".to_owned(),
    ] {
        let req = Request::get(tenants())
            .header(header::AUTHORIZATION, value.clone())
            .body(Body::empty())
            .unwrap();
        let resp = app.send(req).await;
        assert_unauthorized(&resp);
        assert!(
            resp.header("www-authenticate")
                .unwrap()
                .contains("error=\"invalid_token\""),
            "{value}"
        );
    }

    // Tokens in the query string are not accepted.
    let resp = call(
        &app,
        Method::GET,
        &format!("{}?access_token={token}", tenants()),
        None,
        None,
    )
    .await;
    assert_ne!(resp.status, 200);

    // The same token in the header works (positive control).
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
}

#[tokio::test]
async fn tampered_token_is_401() {
    let app = TestApp::new().await;
    let token = admin_token(&app, "admin:write").await;
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    let sig = parts[2].clone();
    let flipped = if sig.starts_with('A') { "B" } else { "A" };
    parts[2] = format!("{flipped}{}", &sig[1..]);
    let resp = call(&app, Method::GET, &tenants(), Some(&parts.join(".")), None).await;
    assert_unauthorized(&resp);
}

#[tokio::test]
async fn id_token_as_bearer_is_401() {
    let app = TestApp::new().await;
    let client_id = system_client(&app, &["admin:write"]).await;
    let id_token = mint_system_id_token(&app, &client_id).await;
    let resp = call(&app, Method::GET, &tenants(), Some(&id_token), None).await;
    assert_unauthorized(&resp);
}

#[tokio::test]
async fn access_token_of_another_tenant_is_401() {
    let app = TestApp::new().await;
    let default = app.default.as_ref().unwrap();
    let client_id = system_client(&app, &["admin:write"]).await;

    // A genuine default-tenant token (default key, default issuer).
    let token = mint_access_token(
        &app,
        default,
        &app.issuer(None),
        &client_id,
        "admin:read admin:write",
    )
    .await;
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_unauthorized(&resp);

    // The default tenant's key claiming the system issuer.
    let token = mint_access_token(
        &app,
        default,
        &system_issuer(&app),
        &client_id,
        "admin:read admin:write",
    )
    .await;
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_unauthorized(&resp);

    // The system key with another issuer.
    let system = app.system.as_ref().unwrap();
    let token = mint_access_token(
        &app,
        system,
        &app.issuer(Some("default")),
        &client_id,
        "admin:write",
    )
    .await;
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_unauthorized(&resp);
}

#[tokio::test]
async fn expired_token_is_401() {
    let app = TestApp::new().await;
    let token = admin_token(&app, "admin:read").await;
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_eq!(resp.status, 200);
    app.clock().advance(Duration::from_secs(11 * 60));
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_unauthorized(&resp);
}

#[tokio::test]
async fn token_of_a_deleted_client_is_401() {
    let app = TestApp::new().await;
    let admin = admin_token(&app, "admin:write").await;
    let client_id = system_client(&app, &["admin:read"]).await;
    let system = app.system.as_ref().unwrap();
    let token =
        mint_access_token(&app, system, &system_issuer(&app), &client_id, "admin:read").await;
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_eq!(resp.status, 200);

    let resp = call(
        &app,
        Method::DELETE,
        &format!("{API}/tenants/system/clients/{client_id}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(resp.status, 204, "{}", resp.text());
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_unauthorized(&resp);
}

#[tokio::test]
async fn read_scope_cannot_write() {
    let app = TestApp::new().await;
    let token = admin_token(&app, "admin:read").await;
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_eq!(resp.status, 200);
    let resp = call(
        &app,
        Method::POST,
        &tenants(),
        Some(&token),
        Some(json!({"slug": "acme", "display_name": "Acme"})),
    )
    .await;
    assert_insufficient_scope(&resp);
    let resp = call(
        &app,
        Method::POST,
        &format!("{API}/tenants/default/users"),
        Some(&token),
        Some(json!({"email": "x@example.com", "invite": true})),
    )
    .await;
    assert_insufficient_scope(&resp);
    let resp = call(
        &app,
        Method::DELETE,
        &format!("{API}/tenants/default"),
        Some(&token),
        None,
    )
    .await;
    assert_insufficient_scope(&resp);
}

#[tokio::test]
async fn resource_scopes_are_confined_to_their_resource() {
    let app = TestApp::new().await;
    let token = admin_token(&app, "admin:users:write").await;
    let resp = call(
        &app,
        Method::POST,
        &format!("{API}/tenants/default/users"),
        Some(&token),
        Some(json!({"email": "erin@example.com", "invite": true})),
    )
    .await;
    assert_eq!(resp.status, 201, "{}", resp.text());
    let resp = call(
        &app,
        Method::GET,
        &format!("{API}/tenants/default/users"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(resp.status, 200);

    let resp = call(
        &app,
        Method::POST,
        &format!("{API}/tenants/default/clients"),
        Some(&token),
        Some(json!({"name": "x", "client_type": "public", "redirect_uris": ["https://a.example/cb"]})),
    )
    .await;
    assert_insufficient_scope(&resp);
    let resp = call(
        &app,
        Method::GET,
        &format!("{API}/tenants/default/clients"),
        Some(&token),
        None,
    )
    .await;
    assert_insufficient_scope(&resp);
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_insufficient_scope(&resp);

    // admin:clients:read reads clients only.
    let token = admin_token(&app, "admin:clients:read").await;
    let resp = call(
        &app,
        Method::GET,
        &format!("{API}/tenants/default/clients"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(resp.status, 200);
    let resp = call(
        &app,
        Method::POST,
        &format!("{API}/tenants/default/clients"),
        Some(&token),
        Some(json!({"name": "x", "client_type": "public", "redirect_uris": ["https://a.example/cb"]})),
    )
    .await;
    assert_insufficient_scope(&resp);
}

#[tokio::test]
async fn system_clients_need_full_admin() {
    let app = TestApp::new().await;
    let token = admin_token(&app, "admin:clients:write").await;
    let cc = json!({
        "name": "escalation",
        "client_type": "confidential",
        "grant_types": ["client_credentials"],
        "scopes": ["admin:write"],
    });

    // Admin scope names are refused outright in an application tenant (05-32): they would grant
    // nothing there, so storing them is an error rather than a silent no-op.
    let resp = call(
        &app,
        Method::POST,
        &format!("{API}/tenants/default/clients"),
        Some(&token),
        Some(cc.clone()),
    )
    .await;
    assert_eq!(resp.status, 422, "{}", resp.text());
    assert!(resp.text().contains("scopes"), "{}", resp.text());

    // In the system tenant a client can carry admin scopes: admin:clients:write must not mint
    // or take over one.
    let resp = call(
        &app,
        Method::POST,
        &format!("{API}/tenants/system/clients"),
        Some(&token),
        Some(cc.clone()),
    )
    .await;
    assert_insufficient_scope(&resp);
    let existing = system_client(&app, &["admin:write"]).await;
    for (method, path, body) in [
        (
            Method::POST,
            format!("{API}/tenants/system/clients/{existing}/secret"),
            None,
        ),
        (
            Method::PATCH,
            format!("{API}/tenants/system/clients/{existing}"),
            Some(json!({"name": "mine"})),
        ),
        (
            Method::DELETE,
            format!("{API}/tenants/system/clients/{existing}"),
            None,
        ),
    ] {
        let resp = call(&app, method, &path, Some(&token), body).await;
        assert_insufficient_scope(&resp);
    }
    // Reading system clients is fine (no secrets are returned).
    let resp = call(
        &app,
        Method::GET,
        &format!("{API}/tenants/system/clients/{existing}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(resp.status, 200);

    // admin:write may.
    let admin = admin_token(&app, "admin:write").await;
    let resp = call(
        &app,
        Method::POST,
        &format!("{API}/tenants/system/clients"),
        Some(&admin),
        Some(cc),
    )
    .await;
    assert_eq!(resp.status, 201, "{}", resp.text());
}

#[tokio::test]
async fn admin_api_is_installation_level_only() {
    let app = TestApp::new().await;
    let token = admin_token(&app, "admin:read admin:write").await;
    let resp = call(
        &app,
        Method::POST,
        &tenants(),
        Some(&token),
        Some(json!({"slug": "acme", "display_name": "Acme", "host": "login.acme.test"})),
    )
    .await;
    assert_eq!(resp.status, 201, "{}", resp.text());

    for path in [
        "/t/acme/api/admin/v1/tenants",
        "/t/default/api/admin/v1/tenants",
        "/t/system/api/admin/v1/tenants",
        "/t/acme/api/admin/v1/openapi.json",
    ] {
        let resp = call(&app, Method::GET, path, Some(&token), None).await;
        assert_eq!(resp.status, 404, "{path}: {}", resp.text());
    }

    // Host-based tenant.
    let req = Request::get(tenants())
        .header(header::HOST, "login.acme.test")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.send(req).await;
    assert_eq!(resp.status, 404, "{}", resp.text());

    // Positive control at the root.
    let resp = call(&app, Method::GET, &tenants(), Some(&token), None).await;
    assert_eq!(resp.status, 200);
}

// ---------------------------------------------------------------------------------------------
// Environment admin client (ADM-13): read-only through the admin API
// ---------------------------------------------------------------------------------------------

const ENV_CLIENT: &str = "ci-admin";
const ENV_SECRET: &str = "env-secret-env-secret-env-secret-env-secret";
const ENV_REFUSED: &str = "this admin client is managed by the environment \
     (ANVILID_ADMIN_CLIENT_ID): change its secret there and restart; unset the variables to manage \
     it here";

async fn env_app() -> TestApp {
    TestApp::with(|c| {
        c.rate_limits.enabled = false;
        c.environment_admin_client_id = Some(ENV_CLIENT.into());
    })
    .await
}

fn bootstrap(app: &TestApp) -> anvil_core::service::bootstrap::BootstrapService {
    anvil_core::service::bootstrap::BootstrapService {
        storage: app.storage_arc(),
        clock: std::sync::Arc::new(anvil_core::clock::SystemClock),
        kek: app.kek_arc(),
        hasher: std::sync::Arc::new(
            anvil_web::adapters::argon2::Argon2Pool::new(
                argon2::Params::new(256, 1, 1, None).expect("test argon2 params"),
                1,
            )
            .expect("argon2 pool"),
        ),
        policy: app.config.password_policy,
        public_url: app.config.public_url.clone(),
    }
}

/// `client_credentials` at the system token endpoint with Basic credentials.
async fn env_client_token(app: &TestApp, secret: &str) -> support::TestResponse {
    let raw = format!("{ENV_CLIENT}:{secret}");
    let req = Request::post("/t/system/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::AUTHORIZATION,
            format!("Basic {}", anvil_jose::encoding::b64std(raw.as_bytes())),
        )
        .body(Body::from(
            "grant_type=client_credentials&scope=admin%3Awrite",
        ))
        .unwrap();
    app.send(req).await
}

fn env_writes(tenant: &str) -> [(Method, String, Option<serde_json::Value>); 3] {
    let path = format!("{API}/tenants/{tenant}/clients/{ENV_CLIENT}");
    [
        (Method::PATCH, path.clone(), Some(json!({"name": "mine"}))),
        (Method::POST, format!("{path}/secret"), None),
        (Method::DELETE, path, None),
    ]
}

#[tokio::test]
async fn environment_admin_client_is_read_only_in_the_admin_api() {
    let app = env_app().await;
    // Created the way startup creates it.
    bootstrap(&app)
        .ensure_automation_client(ENV_CLIENT, &secrecy::SecretString::from(ENV_SECRET))
        .await
        .expect("environment client");
    let system = app.system.as_ref().expect("installed").tenant.id;
    let before = app
        .storage()
        .clients()
        .get(system, ENV_CLIENT)
        .await
        .unwrap()
        .expect("stored");

    let token = admin_token(&app, "admin:write").await;
    for (method, path, body) in env_writes("system") {
        let resp = call(&app, method.clone(), &path, Some(&token), body).await;
        let problem = assert_problem(&resp, 409);
        assert_eq!(problem["detail"], ENV_REFUSED, "{method} {path}: {problem}");
    }
    // Reading it is fine.
    let resp = call(
        &app,
        Method::GET,
        &format!("{API}/tenants/system/clients/{ENV_CLIENT}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(support::json(&resp)["managed_by"], "environment");

    // The list marks the environment client and the console client, nothing else.
    ensure_console_client(&app).await;
    let resp = call(
        &app,
        Method::POST,
        &format!("{API}/tenants/system/clients"),
        Some(&token),
        Some(json!({
            "name": "mgmt",
            "client_type": "confidential",
            "auth_method": "client_secret_basic",
            "grant_types": ["client_credentials"],
            "scopes": ["admin:read"],
        })),
    )
    .await;
    assert_eq!(resp.status, 201, "{}", resp.text());
    let created = support::json(&resp);
    assert!(created["managed_by"].is_null(), "{created}");
    let mgmt = created["client_id"].as_str().expect("client_id").to_owned();
    let resp = call(
        &app,
        Method::GET,
        &format!("{API}/tenants/system/clients?limit=200"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let list = support::json(&resp);
    let marker = |id: &str| {
        list["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|c| c["client_id"] == id)
            .unwrap_or_else(|| panic!("{id} listed: {list}"))["managed_by"]
            .clone()
    };
    assert_eq!(marker(ENV_CLIENT), "environment");
    assert_eq!(
        marker(anvil_core::service::bootstrap::CONSOLE_CLIENT_ID),
        "built_in"
    );
    assert!(marker(&mgmt).is_null());
    for item in list["items"].as_array().expect("items") {
        let id = item["client_id"].as_str().expect("client_id");
        if id != ENV_CLIENT && id != anvil_core::service::bootstrap::CONSOLE_CLIENT_ID {
            assert!(item["managed_by"].is_null(), "{item}");
        }
    }
    let resp = call(
        &app,
        Method::GET,
        &format!("{API}/tenants/system/clients/{mgmt}"),
        Some(&token),
        None,
    )
    .await;
    assert!(support::json(&resp)["managed_by"].is_null());
    let resp = call(
        &app,
        Method::DELETE,
        &format!("{API}/tenants/system/clients/{mgmt}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(resp.status, 204, "{}", resp.text());

    // Nothing changed: the stored client is the same and its original secret still works.
    let after = app
        .storage()
        .clients()
        .get(system, ENV_CLIENT)
        .await
        .unwrap()
        .expect("the environment client survives");
    assert_eq!(after, before);
    let resp = env_client_token(&app, ENV_SECRET).await;
    assert_eq!(resp.status, 200, "{}", resp.text());

    // The environment client's own token is refused the same way.
    let own = support::json(&resp)["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();
    let resp = call(
        &app,
        Method::DELETE,
        &format!("{API}/tenants/system/clients/{ENV_CLIENT}"),
        Some(&own),
        None,
    )
    .await;
    assert_problem(&resp, 409);
}

#[tokio::test]
async fn environment_admin_client_marker_only_in_the_system_tenant() {
    let app = env_app().await;
    let default = app.default.as_ref().expect("installed").tenant.id;
    // The same client_id as an ordinary client of an application tenant.
    let mut client = anvil_core::service::bootstrap::build_automation_client(
        app.clock().now(),
        ENV_CLIENT,
        &secrecy::SecretString::from(ENV_SECRET),
    );
    client.scopes = vec!["orders:read".into()];
    app.storage()
        .clients()
        .create(default, &client)
        .await
        .expect("client stored");
    let token = admin_token(&app, "admin:write").await;
    // Never marked outside the system tenant: GET and list show null.
    let resp = call(
        &app,
        Method::GET,
        &format!("{API}/tenants/default/clients/{ENV_CLIENT}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert!(support::json(&resp)["managed_by"].is_null());
    let resp = call(
        &app,
        Method::GET,
        &format!("{API}/tenants/default/clients?limit=200"),
        Some(&token),
        None,
    )
    .await;
    let list = support::json(&resp);
    let items = list["items"].as_array().expect("items");
    assert!(items.iter().any(|c| c["client_id"] == ENV_CLIENT), "{list}");
    assert!(items.iter().all(|c| c["managed_by"].is_null()), "{list}");
    for (method, path, body) in env_writes("default") {
        let resp = call(&app, method.clone(), &path, Some(&token), body).await;
        assert!(
            resp.status == 200 || resp.status == 204,
            "{method} {path}: {} {}",
            resp.status,
            resp.text()
        );
    }
    assert!(
        app.storage()
            .clients()
            .get(default, ENV_CLIENT)
            .await
            .unwrap()
            .is_none()
    );
}

/// Stores the console client the way startup does, if the fixture has not.
async fn ensure_console_client(app: &TestApp) {
    use anvil_core::service::bootstrap::{CONSOLE_CLIENT_ID, build_console_client};
    let system = app.system.as_ref().expect("installed").tenant.id;
    if app
        .storage()
        .clients()
        .get(system, CONSOLE_CLIENT_ID)
        .await
        .unwrap()
        .is_none()
    {
        app.storage()
            .clients()
            .create(
                system,
                &build_console_client(app.clock().now(), &app.config.public_url),
            )
            .await
            .expect("console client");
    }
}

#[tokio::test]
async fn console_client_cannot_become_client_credentials() {
    use anvil_core::service::bootstrap::CONSOLE_CLIENT_ID;
    let app = TestApp::new().await;
    let system = app.system.as_ref().expect("installed").tenant.id;
    ensure_console_client(&app).await;
    let before = app
        .storage()
        .clients()
        .get(system, CONSOLE_CLIENT_ID)
        .await
        .unwrap()
        .expect("console client");
    let token = admin_token(&app, "admin:write").await;
    let path = format!("{API}/tenants/system/clients/{CONSOLE_CLIENT_ID}");
    for patch in [
        json!({"grant_types": ["client_credentials"]}),
        json!({"grant_types": ["authorization_code", "client_credentials"]}),
    ] {
        let resp = call(
            &app,
            Method::PATCH,
            &path,
            Some(&token),
            Some(patch.clone()),
        )
        .await;
        assert_field_error(&resp, "grant_types");
    }
    // A public client has no secret to rotate into a client_credentials credential.
    let resp = call(
        &app,
        Method::POST,
        &format!("{path}/secret"),
        Some(&token),
        None,
    )
    .await;
    assert_field_error(&resp, "auth_method");
    let after = app
        .storage()
        .clients()
        .get(system, CONSOLE_CLIENT_ID)
        .await
        .unwrap()
        .expect("console client");
    assert_eq!(after, before, "the console client is unchanged");
}
