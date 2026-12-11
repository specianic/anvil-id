//! Refresh-token security controls at `POST /token`: rotation, reuse detection with family
//! revocation, client binding without collateral revocation, no scope widening, idle expiry and
//! the refreshed ID token (same auth_time, no nonce).

mod support;
mod token_support;

use std::time::Duration;

use anvil_core::model::{ClientAuthMethod, ClientUpdate};
use support::{TestApp, json};
use token_support::*;

const SCOPE: &str = "openid profile email";

fn rt(body: &serde_json::Value) -> String {
    body["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned()
}

#[tokio::test]
async fn rotation_issues_a_new_refresh_token() {
    let app = TestApp::new().await;
    let (flow, body) = tokens(&app, SCOPE).await;
    let old = rt(&body);
    let resp = refresh(&app, &flow.rp, &old, None).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let new = rt(&json(&resp));
    assert_ne!(old, new);
    assert_eq!(json(&resp)["scope"], "email openid profile");
}

#[tokio::test]
async fn reuse_revokes_the_whole_family() {
    let app = TestApp::new().await;
    let (flow, body) = tokens(&app, SCOPE).await;
    let old = rt(&body);
    let resp = refresh(&app, &flow.rp, &old, None).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let new = rt(&json(&resp));

    assert_oauth_error(
        &refresh(&app, &flow.rp, &old, None).await,
        400,
        "invalid_grant",
    );
    // The newest token of the family is dead too.
    assert_oauth_error(
        &refresh(&app, &flow.rp, &new, None).await,
        400,
        "invalid_grant",
    );
}

#[tokio::test]
async fn another_clients_refresh_token_is_rejected_without_revocation() {
    let app = TestApp::new().await;
    let (flow, body) = tokens(&app, SCOPE).await;
    let a_rt = rt(&body);
    let b = register(
        &app,
        flow.tenant,
        web_input(ClientAuthMethod::ClientSecretBasic),
    )
    .await;

    assert_oauth_error(&refresh(&app, &b, &a_rt, None).await, 400, "invalid_grant");
    // Client A's token is untouched.
    let resp = refresh(&app, &flow.rp, &a_rt, None).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
}

#[tokio::test]
async fn scope_widening_is_rejected() {
    let app = TestApp::new().await;
    let (flow, body) = tokens(&app, SCOPE).await;
    let old = rt(&body);
    let resp = refresh(&app, &flow.rp, &old, Some("openid admin")).await;
    assert_oauth_error(&resp, 400, "invalid_scope");
    let resp = refresh(&app, &flow.rp, &old, Some("openid phone")).await;
    assert_oauth_error(&resp, 400, "invalid_scope");

    // Narrowing is allowed and the token was not consumed by the rejected requests.
    let resp = refresh(&app, &flow.rp, &old, Some("openid email")).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(json(&resp)["scope"], "email openid");
}

#[tokio::test]
async fn idle_expired_refresh_token_is_rejected() {
    let app = TestApp::new().await;
    let (flow, body) = tokens(&app, SCOPE).await;
    app.clock().advance(Duration::from_secs(14 * 24 * 3600 + 1));
    assert_oauth_error(
        &refresh(&app, &flow.rp, &rt(&body), None).await,
        400,
        "invalid_grant",
    );
}

#[tokio::test]
async fn unknown_refresh_token_is_rejected() {
    let app = TestApp::new().await;
    let (flow, _) = tokens(&app, SCOPE).await;
    assert_oauth_error(
        &refresh(&app, &flow.rp, "not-a-refresh-token", None).await,
        400,
        "invalid_grant",
    );
}

#[tokio::test]
async fn refreshed_id_token_keeps_auth_time_and_drops_nonce() {
    let app = TestApp::new().await;
    let (flow, body) = tokens(&app, SCOPE).await;
    let original = jwt_claims(body["id_token"].as_str().expect("id_token"));
    assert_eq!(original["nonce"], NONCE);

    app.clock().advance(Duration::from_secs(300));
    let resp = refresh(&app, &flow.rp, &rt(&body), None).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let refreshed = json(&resp);
    let id_token = refreshed["id_token"].as_str().expect("refreshed id_token");
    let c = jwt_claims(id_token);
    assert_eq!(c["auth_time"], original["auth_time"]);
    assert!(c.get("nonce").is_none(), "{c}");
    assert_eq!(c["sub"], original["sub"]);
    assert!(c["iat"].as_i64() > original["iat"].as_i64());
    let jwks = published(&app, flow.tenant).await;
    anvil_jose::jws::verify_jwt(id_token, &jwks, &[anvil_jose::keys::Alg::RS256])
        .expect("refreshed id_token verifies");
}

#[tokio::test]
async fn client_without_the_refresh_grant_cannot_refresh() {
    let app = TestApp::new().await;
    let (flow, body) = tokens(&app, SCOPE).await;
    let code_only = register(
        &app,
        flow.tenant,
        anvil_core::service::client::ClientInput {
            grant_types: vec![anvil_core::model::GrantType::AuthorizationCode],
            ..web_input(ClientAuthMethod::ClientSecretBasic)
        },
    )
    .await;
    let resp = refresh(&app, &code_only, &rt(&body), None).await;
    assert_oauth_error(&resp, 400, "unauthorized_client");
}

/// DX-09: a refreshed ID token of an opted-in client carries the scope claims of the narrowed
/// refresh scope only, and turning the option off takes effect at the next refresh.
#[tokio::test]
async fn refreshed_id_token_scope_claims_follow_the_narrowed_scope() {
    let app = TestApp::new().await;
    let tenant = default_tenant(&app);
    let rp = register_with(
        &app,
        tenant,
        web_input(ClientAuthMethod::ClientSecretBasic),
        |c| c.id_token_scope_claims = true,
    )
    .await;
    let user = seed_user(&app, tenant, "ada@example.test").await;
    let session = seed_session(&app, tenant, &user).await;
    let code = issue_code(
        &app,
        tenant,
        &rp,
        &session,
        &params("openid profile email offline_access", Some(CHALLENGE)),
    )
    .await;
    let resp = exchange(&app, &rp, &code).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let body = json(&resp);
    let id = jwt_claims(body["id_token"].as_str().expect("id_token"));
    assert_eq!(id["email"], "ada@example.test", "{id}");

    // Narrowed refresh: profile claims stay, email goes.
    let resp = refresh(&app, &rp, &rt(&body), Some("openid profile offline_access")).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let body = json(&resp);
    let id = jwt_claims(body["id_token"].as_str().expect("id_token"));
    assert_eq!(id["name"], "Ada Lovelace", "{id}");
    for absent in ["email", "email_verified"] {
        assert!(id.get(absent).is_none(), "{absent} after narrowing: {id}");
    }

    // Option off: the next refreshed ID token has no scope claims.
    app.storage()
        .clients()
        .update(
            tenant,
            rp.id(),
            &ClientUpdate {
                id_token_scope_claims: Some(false),
                ..ClientUpdate::default()
            },
            app.clock_now(),
        )
        .await
        .expect("client update")
        .expect("client exists");
    let resp = refresh(&app, &rp, &rt(&body), None).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let id = jwt_claims(json(&resp)["id_token"].as_str().expect("id_token"));
    for absent in ["name", "updated_at", "preferred_username", "email"] {
        assert!(
            id.get(absent).is_none(),
            "{absent} with the option off: {id}"
        );
    }
}
