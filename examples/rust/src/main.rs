//! Minimal AnvilID sign-in example: an axum web app that signs a user in with OpenID Connect
//! (authorization code flow with PKCE S256, `state` and `nonce`) using the `openidconnect` crate.
//!
//! Routes: `/` (home, shows the signed-in user's email), `/login`, `/callback`, `/logout`,
//! `/healthz`. Sessions live in memory, keyed by a random cookie value.

use std::{
    collections::HashMap,
    env,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, Scope, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata, CoreUserInfoClaims},
    reqwest,
};
use serde::Deserialize;

const APP_URL: &str = "http://localhost:8083";
const REDIRECT_URI: &str = "http://localhost:8083/callback";
const LISTEN_ADDR: &str = "127.0.0.1:8083";
const COOKIE: &str = "example_session";

/// The client type after discovery and `set_redirect_uri`: authorization endpoint set, token and
/// userinfo endpoints taken from the discovery document.
type OidcClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Per-browser state, keyed by the session cookie.
#[derive(Default)]
struct Session {
    /// Pending sign-in: `state`, PKCE verifier and nonce, used once by `/callback`.
    pending: Option<(CsrfToken, PkceCodeVerifier, Nonce)>,
    /// Email of the signed-in user.
    email: Option<String>,
}

struct App {
    client: OidcClient,
    http: reqwest::Client,
    sessions: Mutex<HashMap<String, Session>>,
}

type Shared = Arc<App>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = env::var("ANVILID_ISSUER").map_err(|_| "ANVILID_ISSUER is required")?;
    let client_id = env::var("ANVILID_CLIENT_ID").map_err(|_| "ANVILID_CLIENT_ID is required")?;
    let client_secret =
        env::var("ANVILID_CLIENT_SECRET").map_err(|_| "ANVILID_CLIENT_SECRET is required")?;

    // The openidconnect docs ask for an HTTP client that does not follow redirects (SSRF).
    let http = reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    // Discovery: the issuer string must match the `issuer` in the discovery document exactly.
    let metadata = CoreProviderMetadata::discover_async(IssuerUrl::new(issuer)?, &http)
        .await
        .map_err(|e| format!("OpenID Connect discovery failed: {e}"))?;
    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(client_id),
        Some(ClientSecret::new(client_secret)),
    )
    .set_redirect_uri(RedirectUrl::new(REDIRECT_URI.to_string())?);

    let app = Arc::new(App {
        client,
        http,
        sessions: Mutex::new(HashMap::new()),
    });
    let router = Router::new()
        .route("/", get(home))
        .route("/login", get(login))
        .route("/callback", get(callback))
        .route("/logout", get(logout))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(app);

    let listener = tokio::net::TcpListener::bind(LISTEN_ADDR).await?;
    println!("Rust example listening on {APP_URL}");
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

/// Reads the session id from the request's cookie header.
fn session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value.to_string())
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn home(State(app): State<Shared>, headers: HeaderMap) -> Html<String> {
    let email = session_id(&headers).and_then(|id| {
        let sessions = app.sessions.lock().expect("session lock");
        sessions.get(&id).and_then(|s| s.email.clone())
    });
    let body = match email {
        Some(email) => format!(
            "<p>Signed in as <strong>{}</strong></p><p><a href=\"/logout\">Log out</a></p>",
            escape(&email)
        ),
        None => "<p>Not signed in.</p><p><a href=\"/login\">Log in with AnvilID</a></p>".into(),
    };
    Html(format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>AnvilID Rust example</title>\
         </head><body><h1>AnvilID Rust example</h1>{body}</body></html>"
    ))
}

async fn login(State(app): State<Shared>, headers: HeaderMap) -> Response {
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let (auth_url, csrf, nonce) = app
        .client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("email".into()))
        .add_scope(Scope::new("profile".into()))
        .set_pkce_challenge(pkce_challenge)
        .url();

    // Reuse the browser's session id or mint a new random one.
    let id = session_id(&headers).unwrap_or_else(|| CsrfToken::new_random().secret().clone());
    app.sessions
        .lock()
        .expect("session lock")
        .entry(id.clone())
        .or_default()
        .pending = Some((csrf, pkce_verifier, nonce));

    let cookie = format!("{COOKIE}={id}; Path=/; HttpOnly; SameSite=Lax");
    let mut response = Redirect::to(auth_url.as_str()).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("cookie value"),
    );
    response
}

#[derive(Deserialize)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn fail(status: StatusCode, message: impl Into<String>) -> Response {
    let message = message.into();
    eprintln!("sign-in failed: {message}");
    (
        status,
        Html(format!("<p>Sign-in failed: {}</p>", escape(&message))),
    )
        .into_response()
}

async fn callback(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Response {
    if let Some(error) = params.error {
        let description = params.error_description.unwrap_or_default();
        return fail(StatusCode::BAD_REQUEST, format!("{error} {description}"));
    }
    let Some(id) = session_id(&headers) else {
        return fail(StatusCode::BAD_REQUEST, "no session cookie");
    };
    // Take the pending sign-in: each state/verifier/nonce is used at most once.
    let pending = app
        .sessions
        .lock()
        .expect("session lock")
        .get_mut(&id)
        .and_then(|s| s.pending.take());
    let Some((csrf, verifier, nonce)) = pending else {
        return fail(StatusCode::BAD_REQUEST, "no sign-in in progress");
    };
    if params.state.as_deref() != Some(csrf.secret().as_str()) {
        return fail(StatusCode::BAD_REQUEST, "state mismatch");
    }
    let Some(code) = params.code else {
        return fail(StatusCode::BAD_REQUEST, "missing code");
    };

    // Token request with the PKCE verifier; client_secret_basic is the crate's default.
    let request = match app.client.exchange_code(AuthorizationCode::new(code)) {
        Ok(request) => request,
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let token = match request
        .set_pkce_verifier(verifier)
        .request_async(&app.http)
        .await
    {
        Ok(token) => token,
        Err(e) => return fail(StatusCode::BAD_GATEWAY, format!("token request: {e}")),
    };

    // Verify the ID token: signature (JWKS), issuer, audience, expiry and nonce.
    let Some(id_token) = token.id_token() else {
        return fail(StatusCode::BAD_GATEWAY, "no id_token in the token response");
    };
    let claims = match id_token.claims(&app.client.id_token_verifier(), &nonce) {
        Ok(claims) => claims,
        Err(e) => return fail(StatusCode::BAD_GATEWAY, format!("ID token: {e}")),
    };
    // AnvilID returns the `email` scope's claims from UserInfo (OIDC Core 5.4), not in the ID
    // token. Use the ID token's email if present, otherwise ask UserInfo; its `sub` must match.
    let email = match claims.email() {
        Some(email) => email.as_str().to_string(),
        None => {
            let request = match app
                .client
                .user_info(token.access_token().clone(), Some(claims.subject().clone()))
            {
                Ok(request) => request,
                Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            };
            let info: CoreUserInfoClaims = match request.request_async(&app.http).await {
                Ok(info) => info,
                Err(e) => return fail(StatusCode::BAD_GATEWAY, format!("UserInfo: {e}")),
            };
            match info.email() {
                Some(email) => email.as_str().to_string(),
                None => return fail(StatusCode::BAD_GATEWAY, "no email claim from UserInfo"),
            }
        }
    };

    if let Some(session) = app.sessions.lock().expect("session lock").get_mut(&id) {
        session.email = Some(email);
    }
    Redirect::to("/").into_response()
}

async fn logout(State(app): State<Shared>, headers: HeaderMap) -> Redirect {
    // Local logout: forgets this app's session (the AnvilID session stays).
    if let Some(id) = session_id(&headers) {
        app.sessions.lock().expect("session lock").remove(&id);
    }
    Redirect::to("/")
}
