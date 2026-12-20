//! Account sessions page (AUTH-10): the signed-in user's active sessions, signing out one of
//! them or every other one.
//!
//! | Route | |
//! |---|---|
//! | `GET  /ui/account/sessions` | page; starts a settings flow (flow cookie + CSRF token) |
//! | `POST /ui/account/sessions/{id}/revoke?flow=` | signs out one session (the current one: 303 to the signed-out page) |
//! | `POST /ui/account/sessions/revoke-others?flow=` | signs out every other session (with `confirm=yes`; without it the confirmation step) |
//!
//! Without a session every route answers 303 to the sign-in page. Every POST is behind the
//! Fetch-Metadata layer and must carry the flow cookie and the CSRF token of a settings flow of
//! the same user (`SessionService::check_settings_binding`); otherwise the `csrf` error page
//! (403). Signing out needs no recent sign-in. Revoking a session also revokes the token families
//! issued under it. The page needs no JavaScript and keeps the default CSP.

use anvil_core::error::CoreError;
use anvil_core::model::{BrowserSession, FlowId, SessionId};
use anvil_core::service::account::{AccountError, SettingsBinding};
use anvil_core::service::session::{
    MSG_OTHERS_REVOKED, MSG_SESSION_NOT_FOUND, MSG_SESSION_REVOKED, SessionInfo,
};
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Path, Query, RawQuery, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum_extra::extract::cookie::CookieJar;
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};

use super::account_attributes::attributes_nav_or_page;
use super::account_confirm::{Confirmation, Destructive, confirm_page, confirmed};
use super::account_security::{AccountHeader, account_header, client_id_param};
use super::consent::{PageMessage, account_locale, localized};
use super::format::{Ago, ago, device, human, iso};
use super::login::{UiQuery, csrf_page, rejected_form};
use super::logout::signed_out_url;
use super::nav::{AccountSection, NavContext};
use crate::errors::core_error_page_in;
use crate::i18n::{Locale, RequestLocale};
use crate::render::PageContext;
use crate::request_context::AuditContext;
use crate::state::AppState;
use crate::tenant::ResolvedTenant;

const PAGE: &str = "/ui/account/sessions";

/// The routes of this module (tenant-relative paths).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(PAGE, get(show))
        .route("/ui/account/sessions/{id}/revoke", post(revoke_one))
        .route("/ui/account/sessions/revoke-others", post(revoke_others))
}

#[derive(Default, Deserialize)]
struct SessionsForm {
    csrf_token: Option<String>,
    /// `yes` on the confirmed "sign out other devices".
    confirm: Option<String>,
}

/// A submission resolved to its session, page locale and settings flow binding.
struct Submission {
    session: BrowserSession,
    locale: Locale,
    flow_id: FlowId,
    cookie: Option<String>,
    csrf: String,
    /// The account header (no `client_id` on a form post).
    header: AccountHeader,
}

impl Submission {
    fn binding(&self) -> SettingsBinding<'_> {
        SettingsBinding {
            flow_id: self.flow_id,
            cookie_token: self.cookie.as_deref(),
            csrf_token: &self.csrf,
        }
    }
}

#[derive(Serialize)]
struct SessionRow {
    id: String,
    device: String,
    ip: Option<String>,
    /// Absolute, `YYYY-MM-DD HH:MM UTC` (secondary text).
    created: String,
    created_iso: String,
    /// Relative to the clock ("5 minutes ago"), localized.
    created_ago: String,
    last_seen: String,
    last_seen_iso: String,
    last_seen_ago: String,
    current: bool,
    revoke_url: String,
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// `Cache-Control: no-store` (the page lists IP addresses and devices).
fn with_headers(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn to_login(tenant: &ResolvedTenant, jar: CookieJar) -> Response {
    let location = NavContext::login_returning_to(tenant, AccountSection::Sessions);
    with_headers((StatusCode::SEE_OTHER, jar, [(header::LOCATION, location)]).into_response())
}

/// The device as shown (U-M16): "Firefox on Linux" from the browser and OS families of the user
/// agent ([`device`]); "Unknown browser" when it names no known browser (with the OS when known);
/// "Unknown device" without a user agent. The raw string is never shown.
fn device_label(state: &AppState, loc: &Locale, user_agent: Option<&str>) -> String {
    let ua = user_agent.map(str::trim).unwrap_or_default();
    if ua.is_empty() {
        return state.renderer().text(loc, "sessions.unknown_device");
    }
    let d = device(ua);
    let browser = d
        .browser
        .map(str::to_owned)
        .unwrap_or_else(|| state.renderer().text(loc, "sessions.unknown_browser"));
    match d.os {
        Some(os) => state.renderer().catalogs().text(
            loc,
            "sessions.device",
            &[("browser", browser.into()), ("os", os.into())],
        ),
        None => browser,
    }
}

/// `t` relative to the server clock, localized ("5 minutes ago", "vor 5 Minuten"; the date
/// after a week).
fn relative(state: &AppState, loc: &Locale, t: time::OffsetDateTime) -> String {
    match ago(state.clock().now(), t) {
        Ago::On(date) => date,
        a => {
            // Every other bucket has a message key.
            let (key, count) = a.key().unwrap_or(("time.just_now", 0));
            state
                .renderer()
                .catalogs()
                .text(loc, key, &[("count", count.into())])
        }
    }
}

fn flow_url(tenant: &ResolvedTenant, path: &str, flow: FlowId) -> String {
    tenant.ui_url(&format!("{path}?flow={flow}"))
}

fn row(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    flow: FlowId,
    s: &SessionInfo,
) -> SessionRow {
    SessionRow {
        id: s.id.to_string(),
        device: device_label(state, loc, s.user_agent.as_deref()),
        ip: s.ip.clone(),
        created: human(s.created_at),
        created_iso: iso(s.created_at),
        created_ago: relative(state, loc, s.created_at),
        last_seen: human(s.last_seen_at),
        last_seen_iso: iso(s.last_seen_at),
        last_seen_ago: relative(state, loc, s.last_seen_at),
        current: s.current,
        revoke_url: flow_url(
            tenant,
            &format!("/ui/account/sessions/{}/revoke", s.id),
            flow,
        ),
    }
}

/// The caller's active session, if any (records the activity, throttled).
async fn session(
    state: &AppState,
    tenant: &ResolvedTenant,
    jar: &CookieJar,
) -> Result<Option<BrowserSession>, CoreError> {
    let name = state.cookies().session_name(&tenant.tenant);
    let token = jar.get(&name).map(|c| c.value().to_owned());
    state
        .ui_session_service()
        .current(tenant.tenant.id, token.as_deref())
        .await
}

/// Resolves the session (303 to sign-in without one) and the flow binding (csrf page when the
/// flow id or the CSRF token is missing).
async fn submission(
    state: &AppState,
    tenant: &ResolvedTenant,
    locale: &RequestLocale,
    jar: &CookieJar,
    query: &UiQuery,
    csrf: Option<String>,
) -> Result<Submission, Box<Response>> {
    let session = match session(state, tenant, jar).await {
        Ok(Some(s)) => s,
        Ok(None) => return Err(Box::new(to_login(tenant, CookieJar::new()))),
        Err(e) => {
            return Err(Box::new(core_error_page_in(
                state,
                Some(tenant),
                &locale.0,
                &e,
            )));
        }
    };
    let loc = account_locale(state, tenant, locale, &session).await;
    let (Some(flow_id), Some(csrf)) = (query.flow_id(), csrf.filter(|c| !c.is_empty())) else {
        return Err(Box::new(csrf_page(state, Some(tenant), &loc)));
    };
    let cookie = jar
        .get(&state.cookies().flow_name(&tenant.tenant))
        .map(|c| c.value().to_owned());
    let header = account_header(state, tenant, &loc, &session, None).await?;
    Ok(Submission {
        session,
        locale: loc,
        flow_id,
        cookie,
        csrf,
        header,
    })
}

/// Renders the session list bound to `flow` / `csrf`.
#[expect(
    clippy::too_many_arguments,
    reason = "page renderer threads the request's binding"
)]
async fn render_list(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    session: &BrowserSession,
    header: &AccountHeader,
    flow: FlowId,
    csrf: &str,
    messages: Vec<PageMessage>,
    status: StatusCode,
    jar: CookieJar,
) -> Response {
    let sessions = match state
        .ui_session_service()
        .list_for_user(tenant.tenant.id, session.user_id, Some(session.id))
        .await
    {
        Ok(s) => s,
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let rows: Vec<SessionRow> = sessions
        .iter()
        .map(|s| row(state, tenant, loc, flow, s))
        .collect();
    let others = rows.iter().filter(|r| !r.current).count();
    let attributes_nav = match attributes_nav_or_page(state, tenant, loc).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    let messages = localized(state, loc, messages);
    let ctx = minijinja::context! {
        page => PageContext::for_tenant(state, tenant, loc, "title.account_sessions").into_value(),
        account_base => tenant.base_path(),
        account_nav => "sessions",
        account_attributes_nav => attributes_nav,
        account_header => header.value(),
        csrf_token => csrf,
        messages => minijinja::Value::from(minijinja::value::Serde(&messages)),
        sessions => minijinja::Value::from(minijinja::value::Serde(&rows)),
        other_count => others,
        revoke_others_url => flow_url(tenant, "/ui/account/sessions/revoke-others", flow),
    };
    match state.renderer().page("account_sessions.html", ctx) {
        Ok(html) => with_headers((status, jar, html).into_response()),
        Err(e) => {
            tracing::error!(error = %e, "rendering the sessions page failed");
            core_error_page_in(
                state,
                Some(tenant),
                loc,
                &CoreError::Internal("render".into()),
            )
        }
    }
}

/// Starts a fresh settings flow (sets its cookie) and renders the list with `messages`.
async fn fresh_list(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    session: &BrowserSession,
    header: &AccountHeader,
    messages: Vec<PageMessage>,
    status: StatusCode,
) -> Response {
    let started = match state
        .ui_account_service()
        .start(tenant.tenant.id, session)
        .await
    {
        Ok(s) => s,
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let jar = CookieJar::new().add(
        state
            .cookies()
            .flow_cookie(&tenant.tenant, started.cookie_token.expose_secret()),
    );
    render_list(
        state,
        tenant,
        loc,
        session,
        header,
        started.flow_id,
        started.csrf_token.expose_secret(),
        messages,
        status,
        jar,
    )
    .await
}

/// Checks the settings binding of a submission; `Err` is the response to send.
async fn check_binding(
    state: &AppState,
    tenant: &ResolvedTenant,
    sub: &Submission,
) -> Result<(), Box<Response>> {
    match state
        .ui_session_service()
        .check_settings_binding(tenant.tenant.id, &sub.session, &sub.binding())
        .await
    {
        Ok(()) => Ok(()),
        Err(AccountError::Core(CoreError::Forbidden)) => {
            Err(Box::new(csrf_page(state, Some(tenant), &sub.locale)))
        }
        Err(AccountError::Core(e)) => Err(Box::new(core_error_page_in(
            state,
            Some(tenant),
            &sub.locale,
            &e,
        ))),
        Err(AccountError::Failure(f)) => Err(Box::new(
            fresh_list(
                state,
                tenant,
                &sub.locale,
                &sub.session,
                &sub.header,
                vec![PageMessage::error(f.key())],
                StatusCode::BAD_REQUEST,
            )
            .await,
        )),
    }
}

/// Re-renders the list of a submission (same flow) with one message.
async fn same_flow(
    state: &AppState,
    tenant: &ResolvedTenant,
    sub: &Submission,
    message: PageMessage,
    status: StatusCode,
) -> Response {
    render_list(
        state,
        tenant,
        &sub.locale,
        &sub.session,
        &sub.header,
        sub.flow_id,
        &sub.csrf,
        vec![message],
        status,
        CookieJar::new(),
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------------------------

async fn show(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    RawQuery(query): RawQuery,
) -> Response {
    match session(&state, &tenant, &jar).await {
        Ok(Some(s)) => {
            let loc = account_locale(&state, &tenant, &locale, &s).await;
            let client_id = client_id_param(query.as_deref());
            let header = match account_header(&state, &tenant, &loc, &s, client_id.as_deref()).await
            {
                Ok(h) => h,
                Err(page) => return *page,
            };
            fresh_list(
                &state,
                &tenant,
                &loc,
                &s,
                &header,
                Vec::new(),
                StatusCode::OK,
            )
            .await
        }
        Ok(None) => to_login(&tenant, CookieJar::new()),
        Err(e) => core_error_page_in(&state, Some(&tenant), &locale.0, &e),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn revoke_one(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Path(id): Path<String>,
    Query(q): Query<UiQuery>,
    form: Result<Form<SessionsForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(&state, &tenant, &locale, &jar, &q, form.csrf_token).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = check_binding(&state, &tenant, &sub).await {
        return *resp;
    }
    let not_found = || PageMessage::error(MSG_SESSION_NOT_FOUND);
    let Ok(id) = uuid::Uuid::parse_str(&id).map(SessionId) else {
        return same_flow(&state, &tenant, &sub, not_found(), StatusCode::BAD_REQUEST).await;
    };
    match state
        .ui_session_service()
        .revoke_mine(tenant.tenant.id, sub.session.user_id, id, &ctx)
        .await
    {
        Ok(()) if id == sub.session.id => {
            state.wake_logout_worker();
            // Signed out of this browser: drop its cookies and show the signed-out page (with
            // "Sign in again"), like any other sign-out.
            let jar = CookieJar::new()
                .add(state.cookies().clear_session(&tenant.tenant))
                .add(state.cookies().clear_flow(&tenant.tenant));
            let location = signed_out_url(&tenant, &sub.locale, None);
            with_headers(
                (StatusCode::SEE_OTHER, jar, [(header::LOCATION, location)]).into_response(),
            )
        }
        Ok(()) => {
            state.wake_logout_worker();
            same_flow(
                &state,
                &tenant,
                &sub,
                PageMessage::info(MSG_SESSION_REVOKED),
                StatusCode::OK,
            )
            .await
        }
        Err(CoreError::NotFound) => {
            same_flow(&state, &tenant, &sub, not_found(), StatusCode::BAD_REQUEST).await
        }
        Err(e) => core_error_page_in(&state, Some(&tenant), &sub.locale, &e),
    }
}

async fn revoke_others(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Query(q): Query<UiQuery>,
    form: Result<Form<SessionsForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(&state, &tenant, &locale, &jar, &q, form.csrf_token).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = check_binding(&state, &tenant, &sub).await {
        return *resp;
    }
    if !confirmed(form.confirm.as_deref()) {
        return with_headers(
            confirm_page(
                &state,
                &tenant,
                &sub.locale,
                Confirmation {
                    action: Destructive::SignOutOthers,
                    subject: String::new(),
                    section: "sessions",
                    title_key: "title.account_sessions",
                    post_url: flow_url(&tenant, "/ui/account/sessions/revoke-others", sub.flow_id),
                    csrf: &sub.csrf,
                    cancel_url: tenant.ui_url(PAGE),
                    header: &sub.header,
                },
            )
            .await,
        );
    }
    match state
        .ui_session_service()
        .revoke_others(tenant.tenant.id, sub.session.user_id, sub.session.id, &ctx)
        .await
    {
        Ok(_) => {
            state.wake_logout_worker();
            same_flow(
                &state,
                &tenant,
                &sub,
                PageMessage::info(MSG_OTHERS_REVOKED),
                StatusCode::OK,
            )
            .await
        }
        Err(e) => core_error_page_in(&state, Some(&tenant), &sub.locale, &e),
    }
}

#[cfg(test)]
mod tests {
    use anvil_core::service::account::AccountFailure;

    use super::*;

    #[test]
    fn page_message_keys_have_english_text() {
        let catalogs = crate::i18n::Catalogs::load(None).expect("catalogs");
        let en = Locale::fallback();
        for key in [
            AccountFailure::FlowExpired.key(),
            MSG_SESSION_REVOKED,
            MSG_OTHERS_REVOKED,
            MSG_SESSION_NOT_FOUND,
            "sessions.unknown_device",
            "sessions.unknown_browser",
            "sessions.device",
            "account_content.this_device",
            "time.just_now",
        ] {
            assert_ne!(catalogs.text(&en, key, &[]), key, "{key}");
        }
        assert!(PageMessage::error(MSG_SESSION_NOT_FOUND).text.is_empty());
    }
}
