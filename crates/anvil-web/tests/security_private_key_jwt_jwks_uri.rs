//! `private_key_jwt` with a client registered by `jwks_uri` (RFC 7591 §2) at `POST /token`: the
//! keys come from a key server (a wiremock instance on loopback). The app runs with a production
//! public URL; the key server is reachable only because these tests open loopback through the
//! operator setting `outbound_allow_cidrs` (with plain http), as an operator with an internal key
//! server would. Without that, loopback is refused (SSRF) and the client cannot authenticate.

mod support;
mod token_support;

use anvil_core::model::ClientAuthMethod;
use anvil_core::service::client::ClientInput;
use anvil_jose::encoding::random_token;
use anvil_web::adapters::OutboundPolicy;
use serde_json::{Value, json};
use support::{TestApp, start_time};
use token_support::*;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CC: &[(&str, &str)] = &[("grant_type", "client_credentials")];

struct Setup {
    app: TestApp,
    server: MockServer,
    rp: Rp,
    issuer: String,
}

async fn serve(server: &MockServer, status: u16, body: Value) {
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/jwks.json"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

async fn requests(server: &MockServer) -> usize {
    server.received_requests().await.map_or(0, |r| r.len())
}

fn set_of(keys: &[&ClientKey]) -> Value {
    let keys: Vec<Value> = keys
        .iter()
        .map(|k| serde_json::from_str::<Value>(&k.jwks).expect("jwks")["keys"][0].clone())
        .collect();
    json!({ "keys": keys })
}

/// An app whose outbound policy reaches loopback (operator allow-list), a key server and a
/// client registered with its `jwks_uri`.
async fn setup_with(policy: OutboundPolicy, uri_of: impl FnOnce(&MockServer) -> String) -> Setup {
    let app = TestApp::with(|c| c.outbound = policy).await;
    let server = MockServer::start().await;
    let rp = register(
        &app,
        default_tenant(&app),
        ClientInput {
            jwks_uri: Some(uri_of(&server)),
            ..cc_input(ClientAuthMethod::PrivateKeyJwt)
        },
    )
    .await;
    let issuer = app.issuer(None);
    Setup {
        app,
        server,
        rp,
        issuer,
    }
}

async fn setup() -> Setup {
    setup_with(OutboundPolicy::loopback_dev(), |s| {
        format!("{}/jwks.json", s.uri())
    })
    .await
}

impl Setup {
    fn claims(&self) -> Value {
        let now = start_time().unix_timestamp();
        json!({
            "iss": self.rp.id(),
            "sub": self.rp.id(),
            "aud": self.issuer,
            "iat": now,
            "exp": now + 60,
            "jti": random_token(),
        })
    }

    fn sign(&self, key: &ClientKey) -> String {
        key.signer
            .sign_jwt(Some("client-authentication+jwt"), &self.claims())
            .expect("sign")
    }

    async fn send(&self, key: &ClientKey) -> support::TestResponse {
        token(&self.app, &Auth::Assertion(self.sign(key)), CC).await
    }

    async fn accepts(&self, key: &ClientKey, what: &str) {
        let resp = self.send(key).await;
        assert_eq!(resp.status, 200, "{what}: {}", resp.text());
    }

    async fn rejects(&self, key: &ClientKey, what: &str) {
        let resp = self.send(key).await;
        assert_eq!(resp.status, 401, "{what}: {}", resp.text());
        assert_oauth_error(&resp, 401, "invalid_client");
    }
}

#[tokio::test]
async fn assertion_verifies_with_a_key_from_the_jwks_uri() {
    let s = setup().await;
    let key = client_key();
    serve(&s.server, 200, set_of(&[&key])).await;
    s.accepts(&key, "key from jwks_uri").await;
    s.accepts(&key, "cached set").await;
    assert_eq!(requests(&s.server).await, 1, "the set is cached");

    // A key that is not published is refused, after one refresh.
    s.rejects(&client_key(), "unpublished key").await;
}

#[tokio::test]
async fn rotation_is_picked_up_through_an_unknown_kid_refetch_with_a_cooldown() {
    let s = setup().await;
    let old = client_key();
    serve(&s.server, 200, set_of(&[&old])).await;
    s.accepts(&old, "old key").await;

    // The client rotates: the new kid is unknown to the cached set, so one refresh happens.
    let new = client_key();
    serve(&s.server, 200, set_of(&[&new])).await;
    s.accepts(&new, "rotated key").await;
    assert_eq!(
        requests(&s.server).await,
        1,
        "one refresh for the unknown kid"
    );

    // Assertions with random unknown kids cannot make AnvilID hammer the key server: within the
    // cooldown no further fetch happens, even though the server now has yet another key.
    let newer = client_key();
    serve(&s.server, 200, set_of(&[&newer])).await;
    for _ in 0..5 {
        s.rejects(&client_key(), "random kid").await;
    }
    s.rejects(&newer, "published after the refresh, inside the cooldown")
        .await;
    assert_eq!(requests(&s.server).await, 0, "cooldown: no request");
    s.accepts(&new, "the cached set still works").await;
}

#[tokio::test]
async fn unreachable_or_bad_key_sets_are_invalid_client_never_a_server_error() {
    let s = setup().await;
    let key = client_key();
    // Server error, then a document that is not a JWK Set, then a set with a private key.
    serve(&s.server, 500, json!({})).await;
    s.rejects(&key, "500 from the key server").await;

    let s = setup().await;
    serve(&s.server, 200, json!({"not": "a jwks"})).await;
    s.rejects(&key, "not a JWK Set").await;

    let s = setup().await;
    let mut leaked = set_of(&[&key]);
    leaked["keys"][0]["d"] = json!("c2VjcmV0");
    serve(&s.server, 200, leaked).await;
    s.rejects(&key, "private key member").await;

    // A redirect is not followed (the target is never asked).
    let s = setup().await;
    let target = MockServer::start().await;
    serve(&target, 200, set_of(&[&key])).await;
    s.server.reset().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/jwks.json", target.uri())),
        )
        .mount(&s.server)
        .await;
    s.rejects(&key, "redirect").await;
    assert_eq!(requests(&target).await, 0);
}

#[tokio::test]
async fn loopback_jwks_uri_is_refused_without_the_operator_allow_list() {
    // Production outbound policy: loopback is blocked and plain http never sent, so a client
    // whose key URL points at the loopback key server cannot authenticate, and the server is
    // never contacted.
    for scheme in ["http", "https"] {
        let s = setup_with(OutboundPolicy::default(), |srv| {
            format!("{scheme}://127.0.0.1:{}/jwks.json", srv.address().port())
        })
        .await;
        let key = client_key();
        serve(&s.server, 200, set_of(&[&key])).await;
        s.rejects(&key, scheme).await;
        assert_eq!(requests(&s.server).await, 0, "{scheme}: nothing fetched");
    }
}
