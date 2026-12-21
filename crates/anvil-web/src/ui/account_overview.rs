//! Account overview (09.3, UI-09): the landing of the account area.
//!
//! | Route | |
//! |---|---|
//! | `GET /ui/account/` | the overview: name, email with its verified state, 2-step verification status, active sessions count, a link to each section |
//! | `GET /ui/account`  | 303 to `/ui/account/` (same tenant, query dropped) |
//!
//! Without a session the overview answers 303 to the sign-in page with
//! `return_to=/ui/account/` (an allowlisted target, `policy::return_to`), so the user lands back
//! on the overview. Its only forms are the header's sign-out and, next to an unverified address,
//! "Send a new verification email" (bound to a settings flow started for it, posting to the email
//! page's action, `ui::account_profile`). It needs no JavaScript, keeps the default CSP and is
//! `Cache-Control: no-store` (it shows the user's email). Everything it shows is read through the
//! account and session services.

use anvil_core::model::BrowserSession;
use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum_extra::extract::cookie::CookieJar;
use serde::Serialize;

use secrecy::ExposeSecret as _;

use super::account_attributes::attributes_nav_or_page;
use super::account_profile::EMAIL_VERIFY;
use super::account_security::{AccountHeader, account_header, client_id_param, two_step_warning};
use super::consent::{account_locale, current_session, no_store};
use super::nav::{AccountSection, NavContext};
use crate::errors::core_error_page_in;
use crate::i18n::{Locale, RequestLocale};
use crate::render::PageContext;
use crate::state::AppState;
use crate::tenant::ResolvedTenant;

/// The overview's path (also the allowlisted `return_to`).
pub(crate) const PAGE: &str = "/ui/account/";
/// The path without the trailing slash: only a redirect to [`PAGE`].
const BARE: &str = "/ui/account";

/// The routes of this module (tenant-relative paths).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(PAGE, get(show))
        .route(BARE, get(to_overview))
}

/// What the overview shows about the user.
#[derive(Serialize)]
struct OverviewView {
    name: Option<String>,
    email: String,
    email_verified: bool,
    passkeys: usize,
    totp: bool,
    recovery_codes_remaining: u32,
    /// Passkey or authenticator app set up.
    two_step: bool,
    sessions: usize,
}

/// `GET /ui/account`: the overview lives at `/ui/account/`.
async fn to_overview(tenant: ResolvedTenant) -> Response {
    no_store(
        (
            StatusCode::SEE_OTHER,
            [(header::LOCATION, tenant.ui_url(PAGE))],
        )
            .into_response(),
    )
}

async fn show(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    RawQuery(query): RawQuery,
) -> Response {
    let session = match current_session(&state, &tenant, &jar).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            let location = NavContext::login_returning_to(&tenant, AccountSection::Overview);
            return no_store(
                (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response(),
            );
        }
        Err(e) => return core_error_page_in(&state, Some(&tenant), &locale.0, &e),
    };
    let loc = account_locale(&state, &tenant, &locale, &session).await;
    let client_id = client_id_param(query.as_deref());
    let header = match account_header(&state, &tenant, &loc, &session, client_id.as_deref()).await {
        Ok(h) => h,
        Err(page) => return *page,
    };
    render(&state, &tenant, &loc, &session, &header).await
}

async fn render(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    session: &BrowserSession,
    header: &AccountHeader,
) -> Response {
    let tid = tenant.tenant.id;
    let accounts = state.ui_account_service();
    let profile = match accounts.profile(tid, session).await {
        Ok(p) => p,
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let security = match accounts.overview(&tenant.tenant, session).await {
        Ok(o) => o,
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let sessions = match state
        .ui_session_service()
        .list_for_user(tid, session.user_id, Some(session.id))
        .await
    {
        Ok(s) => s.len(),
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let attributes_nav = match attributes_nav_or_page(state, tenant, loc).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    let view = OverviewView {
        name: profile.name.filter(|n| !n.trim().is_empty()),
        email: profile.email,
        email_verified: profile.email_verified,
        passkeys: security.passkeys.len(),
        totp: security.totp.is_some(),
        recovery_codes_remaining: security.recovery_codes_remaining,
        two_step: security.totp.is_some() || !security.passkeys.is_empty(),
        sessions,
    };
    // The resend form of an unverified address, bound to a settings flow of its own.
    let (verify_action, verify_csrf, jar) = if view.email_verified {
        (None, None, CookieJar::new())
    } else {
        match accounts.start(tid, session).await {
            Ok(started) => (
                Some(format!(
                    "{}{}",
                    tenant.ui_url(&format!("{EMAIL_VERIFY}?flow={}", started.flow_id)),
                    header.client_query_tail()
                )),
                Some(started.csrf_token.expose_secret().to_owned()),
                CookieJar::new().add(
                    state
                        .cookies()
                        .flow_cookie(&tenant.tenant, started.cookie_token.expose_secret()),
                ),
            ),
            Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
        }
    };
    let ctx = minijinja::context! {
        page => PageContext::for_tenant(state, tenant, loc, "title.account_overview").into_value(),
        verify_action => verify_action,
        csrf_token => verify_csrf,
        account_base => tenant.base_path(),
        account_nav => "overview",
        account_attributes_nav => attributes_nav,
        account_header => header.value(),
        two_step_warning => two_step_warning(tenant, view.two_step),
        overview => minijinja::Value::from(minijinja::value::Serde(&view)),
    };
    match state.renderer().page("account_overview.html", ctx) {
        Ok(html) => no_store((StatusCode::OK, jar, html).into_response()),
        Err(e) => {
            tracing::error!(error = %e, "rendering the account overview failed");
            core_error_page_in(
                state,
                Some(tenant),
                loc,
                &anvil_core::error::CoreError::Internal("render".into()),
            )
        }
    }
}
