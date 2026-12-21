//! The client JWK Set source (`adapters::jwks::ClientJwksHttp`, port `ClientJwksSource`): the
//! shared JWK Set cache with the client policy, on the SSRF-guarded outbound client. Servers are
//! wiremock instances on loopback, reached through the development-mode outbound policy (or, for
//! the SSRF cases, refused by the production policy). Short TTL, grace and timeout values come
//! from a test-built `JwksCachePolicy`; the production policy is pinned by the unit tests in
//! `adapters::jwks`.

use std::sync::Arc;
use std::time::Duration;

use anvil_core::ports::{ClientJwksSource, UpstreamError};
use anvil_web::adapters::jwks::{ClientJwksHttp, JwksCachePolicy};
use anvil_web::adapters::{OutboundClient, OutboundPolicy};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn public_jwks() -> Value {
    let g = anvil_jose::generate_rs256().expect("key");
    json!({ "keys": [g.public_jwk] })
}

fn outbound(policy: &OutboundPolicy) -> Arc<OutboundClient> {
    Arc::new(OutboundClient::new(policy).expect("outbound client"))
}

fn dev_source(policy: JwksCachePolicy) -> ClientJwksHttp {
    ClientJwksHttp::with_policy(outbound(&OutboundPolicy::loopback_dev()), policy)
}

/// A policy whose entries go stale after `ttl` (no 5-minute floor) and are served for `grace`.
fn short(ttl: Duration, grace: Duration, cooldown: Duration) -> JwksCachePolicy {
    JwksCachePolicy {
        min_ttl: Duration::ZERO,
        default_ttl: ttl,
        stale_grace: grace,
        failure_cooldown: cooldown,
        ..JwksCachePolicy::CLIENT
    }
}

async fn serve(server: &MockServer, status: u16, body: Value) {
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

async fn requests(server: &MockServer) -> usize {
    server.received_requests().await.map_or(0, |r| r.len())
}

#[tokio::test]
async fn set_is_cached_and_forced_refresh_is_throttled() {
    let server = MockServer::start().await;
    let first = public_jwks();
    serve(&server, 200, first.clone()).await;
    let src = dev_source(JwksCachePolicy::CLIENT);
    let uri = format!("{}/jwks", server.uri());

    let set = src.client_jwks(&uri, false).await.expect("jwks");
    assert_eq!(set.keys.len(), 1);
    src.client_jwks(&uri, false).await.expect("cached");
    assert_eq!(requests(&server).await, 1, "served from the cache");

    // Rotation: one forced refresh sees the new set...
    let second = public_jwks();
    serve(&server, 200, second.clone()).await;
    let refreshed = src.client_jwks(&uri, true).await.expect("forced refresh");
    assert_eq!(
        refreshed.keys[0].kid.as_deref(),
        second["keys"][0]["kid"].as_str()
    );
    assert_eq!(requests(&server).await, 1);
    // ...and further forced refreshes within the cooldown are served from the cache.
    serve(&server, 200, public_jwks()).await;
    for _ in 0..5 {
        let again = src.client_jwks(&uri, true).await.expect("throttled");
        assert_eq!(again, refreshed);
    }
    assert_eq!(requests(&server).await, 0, "no request within the cooldown");
}

#[tokio::test]
async fn content_type_is_not_checked() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(public_jwks().to_string())
                .insert_header("content-type", "text/plain"),
        )
        .mount(&server)
        .await;
    let src = dev_source(JwksCachePolicy::CLIENT);
    let set = src
        .client_jwks(&format!("{}/jwks", server.uri()), false)
        .await
        .expect("a JWK Set labelled text/plain is still a JWK Set");
    assert_eq!(set.keys.len(), 1);
}

#[tokio::test]
async fn private_keys_and_non_jwks_documents_are_rejected() {
    let server = MockServer::start().await;
    let uri = format!("{}/jwks", server.uri());
    for private in ["d", "p", "q", "dp", "dq", "qi", "k"] {
        let mut set = public_jwks();
        set["keys"][0][private] = json!("c2VjcmV0");
        serve(&server, 200, set).await;
        let err = dev_source(JwksCachePolicy::CLIENT)
            .client_jwks(&uri, false)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            UpstreamError::InvalidResponse("malformed JWKS"),
            "{private}"
        );
    }
    for doc in [json!({"not": "a jwks"}), json!([]), json!("keys")] {
        serve(&server, 200, doc.clone()).await;
        let err = dev_source(JwksCachePolicy::CLIENT)
            .client_jwks(&uri, false)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            UpstreamError::InvalidResponse("malformed JWKS"),
            "{doc}"
        );
    }
}

#[tokio::test]
async fn oversize_set_is_rejected() {
    let server = MockServer::start().await;
    let mut set = public_jwks();
    set["padding"] = json!("x".repeat(JwksCachePolicy::CLIENT.body_limit));
    serve(&server, 200, set).await;
    let err = dev_source(JwksCachePolicy::CLIENT)
        .client_jwks(&format!("{}/jwks", server.uri()), false)
        .await
        .unwrap_err();
    assert_eq!(err, UpstreamError::TooLarge);
}

#[tokio::test]
async fn slow_server_times_out() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(public_jwks())
                .set_delay(Duration::from_secs(3)),
        )
        .mount(&server)
        .await;
    let policy = JwksCachePolicy {
        timeout: Some(Duration::from_millis(300)),
        ..JwksCachePolicy::CLIENT
    };
    let started = std::time::Instant::now();
    let err = dev_source(policy)
        .client_jwks(&format!("{}/jwks", server.uri()), false)
        .await
        .unwrap_err();
    assert_eq!(err, UpstreamError::Timeout);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn ssrf_destinations_are_refused() {
    let server = MockServer::start().await;
    serve(&server, 200, public_jwks()).await;
    // The production policy: loopback, private, link-local and metadata addresses are blocked,
    // plain http is never sent.
    let prod = ClientJwksHttp::new(outbound(&OutboundPolicy::default()));
    let port = server.address().port();
    for uri in [
        format!("http://127.0.0.1:{port}/jwks"),
        format!("https://127.0.0.1:{port}/jwks"),
        format!("https://localhost:{port}/jwks"),
        "https://10.0.0.1/jwks".to_owned(),
        "https://192.168.1.1/jwks".to_owned(),
        "https://169.254.169.254/latest/meta-data".to_owned(),
        "https://[::1]/jwks".to_owned(),
        "https://[::ffff:127.0.0.1]/jwks".to_owned(),
        "https://user:pw@keys.example/jwks".to_owned(),
    ] {
        let err = prod.client_jwks(&uri, false).await.unwrap_err();
        assert_eq!(err, UpstreamError::Blocked, "{uri}");
    }
    assert_eq!(requests(&server).await, 0, "nothing reached the server");
}

#[tokio::test]
async fn redirects_are_never_followed() {
    let target = MockServer::start().await;
    serve(&target, 200, public_jwks()).await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", format!("{}/jwks", target.uri())),
        )
        .mount(&server)
        .await;
    let err = dev_source(JwksCachePolicy::CLIENT)
        .client_jwks(&format!("{}/jwks", server.uri()), false)
        .await
        .unwrap_err();
    assert_eq!(err, UpstreamError::Status(302));
    assert_eq!(
        requests(&target).await,
        0,
        "the redirect target is never asked"
    );
}

#[tokio::test]
async fn stale_set_is_served_on_failure_within_the_grace_only() {
    let server = MockServer::start().await;
    serve(&server, 200, public_jwks()).await;
    let src = dev_source(short(
        Duration::from_millis(400),
        Duration::from_millis(1200),
        Duration::ZERO,
    ));
    let uri = format!("{}/jwks", server.uri());
    let good = src.client_jwks(&uri, false).await.expect("jwks");

    // Stale: a refetch is attempted, fails, and the last good set is served.
    tokio::time::sleep(Duration::from_millis(600)).await;
    serve(&server, 500, json!({})).await;
    assert_eq!(src.client_jwks(&uri, false).await.expect("stale"), good);
    assert_eq!(requests(&server).await, 1, "a stale entry is refetched");

    // Past the grace the entry is gone and the failure is an error.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        src.client_jwks(&uri, false).await.unwrap_err(),
        UpstreamError::Status(500)
    );

    // The upstream policy fails closed: no stale set, ever.
    let server = MockServer::start().await;
    serve(&server, 200, public_jwks()).await;
    let closed = dev_source(JwksCachePolicy {
        min_ttl: Duration::ZERO,
        default_ttl: Duration::from_millis(300),
        ..JwksCachePolicy::UPSTREAM
    });
    let uri = format!("{}/jwks", server.uri());
    closed.client_jwks(&uri, false).await.expect("jwks");
    tokio::time::sleep(Duration::from_millis(500)).await;
    serve(&server, 500, json!({})).await;
    assert_eq!(
        closed.client_jwks(&uri, false).await.unwrap_err(),
        UpstreamError::Status(500)
    );
}

#[tokio::test]
async fn failure_cooldown_stops_hammering_a_failing_url() {
    let server = MockServer::start().await;
    serve(&server, 503, json!({})).await;
    let src = dev_source(short(
        Duration::from_secs(300),
        Duration::from_secs(60),
        Duration::from_millis(800),
    ));
    let uri = format!("{}/jwks", server.uri());
    for _ in 0..10 {
        assert_eq!(
            src.client_jwks(&uri, false).await.unwrap_err(),
            UpstreamError::Status(503)
        );
        assert_eq!(
            src.client_jwks(&uri, true).await.unwrap_err(),
            UpstreamError::Status(503)
        );
    }
    assert_eq!(requests(&server).await, 1, "one request per cooldown");

    // After the cooldown the URL is tried again, and a recovered server is used.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    serve(&server, 200, public_jwks()).await;
    src.client_jwks(&uri, false).await.expect("recovered");
    assert_eq!(requests(&server).await, 1);
}
