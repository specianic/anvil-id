//! The organizations of the signed-in user on the account pages, and leaving one.
//!
//! | Route | |
//! |---|---|
//! | `GET  /ui/account/organizations` | the user's organizations with the user's roles in each; starts a settings flow |
//! | `POST /ui/account/organizations/{org_id}/leave?flow=` | leaves one (confirmation step first) |
//!
//! Without a session both routes answer 303 to the sign-in page. The POST is behind the
//! Fetch-Metadata layer and must carry the flow cookie and the CSRF token of a settings flow of
//! the same user (`AccountService::check_flow`); otherwise the `csrf` error page (403). Leaving
//! needs no recent sign-in: like removing an app's access it only removes access. The org is
//! looked up among the caller's own memberships, so another user's membership can never be named
//! and an org the user is not in is `organizations.not_found` (404). Leaving is
//! `OrgService::leave` (audited `org_member_removed`, actor and target the user); it is allowed
//! even when nobody with `org:admin` remains (organizations have no owner; a tenant administrator
//! restores administration). The page needs no JavaScript and is `Cache-Control: no-store`.

use anvil_core::error::CoreError;
use anvil_core::model::{BrowserSession, FlowId, OrgId, Organization, Role};
use anvil_core::service::account::{AccountError, AccountFailure, SettingsBinding};
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Path, Query, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum_extra::extract::cookie::CookieJar;
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};

use super::account_attributes::attributes_nav_or_page;
use super::account_confirm::{Confirmation, Destructive, confirm_page, confirmed};
use super::account_security::{AccountHeader, account_header, client_id_param};
use super::consent::{PageMessage, account_locale, current_session, localized, no_store};
use super::login::{UiQuery, csrf_page, rejected_form};
use super::nav::{AccountSection, NavContext};
use crate::errors::core_error_page_in;
use crate::i18n::{Locale, RequestLocale};
use crate::render::PageContext;
use crate::request_context::AuditContext;
use crate::state::AppState;
use crate::tenant::ResolvedTenant;

const PAGE: &str = "/ui/account/organizations";
/// Message keys.
const MSG_LEFT: &str = "organizations.left";
const MSG_NOT_FOUND: &str = "organizations.not_found";

/// The routes of this module (tenant-relative paths), behind the Fetch-Metadata layer.
pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(PAGE, get(show))
        .route("/ui/account/organizations/{org_id}/leave", post(leave))
}

#[derive(Default, Deserialize)]
struct LeaveForm {
    csrf_token: Option<String>,
    /// `yes` on the confirmed POST.
    confirm: Option<String>,
}

/// One organization as listed.
#[derive(Serialize)]
struct OrgRow {
    id: String,
    name: String,
    slug: String,
    roles: Vec<String>,
    leave_url: String,
}

/// A submission resolved to its session, page locale and settings flow binding.
struct Submission {
    session: BrowserSession,
    locale: Locale,
    flow_id: FlowId,
    cookie: Option<String>,
    csrf: String,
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

fn to_login(tenant: &ResolvedTenant) -> Response {
    let location = NavContext::login_returning_to(tenant, AccountSection::Organizations);
    no_store(
        (
            StatusCode::SEE_OTHER,
            [(axum::http::header::LOCATION, location)],
        )
            .into_response(),
    )
}

fn leave_url(tenant: &ResolvedTenant, org: OrgId, flow: FlowId) -> String {
    tenant.ui_url(&format!("{PAGE}/{org}/leave?flow={flow}"))
}

/// The user's memberships: each org with the names of the user's roles in it.
async fn memberships(
    state: &AppState,
    tenant: &ResolvedTenant,
    session: &BrowserSession,
) -> Result<Vec<(Organization, Vec<Role>)>, CoreError> {
    state
        .admin_orgs()
        .memberships_of_user(tenant.tenant.id, session.user_id)
        .await
}

/// Renders the list bound to `flow` / `csrf` with `messages`.
#[expect(
    clippy::too_many_arguments,
    reason = "page renderer threads the request's binding"
)]
async fn render_page(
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
    let orgs = match memberships(state, tenant, session).await {
        Ok(o) => o,
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let rows: Vec<OrgRow> = orgs
        .into_iter()
        .map(|(org, roles)| OrgRow {
            leave_url: leave_url(tenant, org.id, flow),
            id: org.id.to_string(),
            name: org.display_name,
            slug: org.slug,
            roles: roles.into_iter().map(|r| r.name).collect(),
        })
        .collect();
    let attributes_nav = match attributes_nav_or_page(state, tenant, loc).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    let messages = localized(state, loc, messages);
    let ctx = minijinja::context! {
        page => PageContext::for_tenant(state, tenant, loc, "title.account_organizations")
            .into_value(),
        account_base => tenant.base_path(),
        account_nav => "organizations",
        account_attributes_nav => attributes_nav,
        account_header => header.value(),
        csrf_token => csrf,
        messages => minijinja::Value::from(minijinja::value::Serde(&messages)),
        organizations => minijinja::Value::from(minijinja::value::Serde(&rows)),
    };
    match state.renderer().page("account_organizations.html", ctx) {
        Ok(html) => no_store((status, jar, html).into_response()),
        Err(e) => {
            tracing::error!(error = %e, "rendering the organizations page failed");
            core_error_page_in(
                state,
                Some(tenant),
                loc,
                &CoreError::Internal("render".into()),
            )
        }
    }
}

/// Starts a fresh settings flow (sets its cookie) and renders the page with `messages`.
async fn fresh_page(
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
    render_page(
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

/// The page of a submission with one message: same flow, or a fresh one when it expired.
async fn reply(
    state: &AppState,
    tenant: &ResolvedTenant,
    sub: &Submission,
    message: PageMessage,
    status: StatusCode,
    flow_expired: bool,
) -> Response {
    if flow_expired {
        return fresh_page(
            state,
            tenant,
            &sub.locale,
            &sub.session,
            &sub.header,
            vec![message],
            status,
        )
        .await;
    }
    render_page(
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

/// A refused binding check: the `csrf` page for a broken binding, an error page for a core
/// error, else the page with the refusal (an expired flow gets a fresh one).
async fn refused(
    state: &AppState,
    tenant: &ResolvedTenant,
    sub: &Submission,
    err: AccountError,
) -> Response {
    match err {
        AccountError::Core(CoreError::Forbidden) => csrf_page(state, Some(tenant), &sub.locale),
        AccountError::Core(e) => core_error_page_in(state, Some(tenant), &sub.locale, &e),
        AccountError::Failure(f) => {
            reply(
                state,
                tenant,
                sub,
                PageMessage::error(f.key()),
                StatusCode::BAD_REQUEST,
                f == AccountFailure::FlowExpired,
            )
            .await
        }
    }
}

async fn not_member(state: &AppState, tenant: &ResolvedTenant, sub: &Submission) -> Response {
    reply(
        state,
        tenant,
        sub,
        PageMessage::error(MSG_NOT_FOUND),
        StatusCode::NOT_FOUND,
        false,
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
    match current_session(&state, &tenant, &jar).await {
        Ok(Some(s)) => {
            let loc = account_locale(&state, &tenant, &locale, &s).await;
            let client_id = client_id_param(query.as_deref());
            let header = match account_header(&state, &tenant, &loc, &s, client_id.as_deref()).await
            {
                Ok(h) => h,
                Err(page) => return *page,
            };
            fresh_page(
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
        Ok(None) => to_login(&tenant),
        Err(e) => core_error_page_in(&state, Some(&tenant), &locale.0, &e),
    }
}

/// `POST /ui/account/organizations/{org_id}/leave?flow=`.
#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn leave(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Path(org_id): Path<String>,
    Query(q): Query<UiQuery>,
    form: Result<Form<LeaveForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let session = match current_session(&state, &tenant, &jar).await {
        Ok(Some(s)) => s,
        Ok(None) => return to_login(&tenant),
        Err(e) => return core_error_page_in(&state, Some(&tenant), &locale.0, &e),
    };
    let loc = account_locale(&state, &tenant, &locale, &session).await;
    let (Some(flow_id), Some(csrf)) = (q.flow_id(), form.csrf_token.filter(|c| !c.is_empty()))
    else {
        return csrf_page(&state, Some(&tenant), &loc);
    };
    let header = match account_header(&state, &tenant, &loc, &session, None).await {
        Ok(h) => h,
        Err(page) => return *page,
    };
    let sub = Submission {
        session,
        locale: loc,
        flow_id,
        cookie: jar
            .get(&state.cookies().flow_name(&tenant.tenant))
            .map(|c| c.value().to_owned()),
        csrf,
        header,
    };
    // The binding first: no binding, no answer about the org.
    if let Err(e) = state
        .ui_account_service()
        .check_flow(tenant.tenant.id, &sub.session, &sub.binding())
        .await
    {
        return refused(&state, &tenant, &sub, e).await;
    }
    // Only the caller's own memberships can be named.
    let orgs = match memberships(&state, &tenant, &sub.session).await {
        Ok(o) => o,
        Err(e) => return core_error_page_in(&state, Some(&tenant), &sub.locale, &e),
    };
    let Some((org, _)) = orgs.into_iter().find(|(o, _)| o.id.to_string() == org_id) else {
        return not_member(&state, &tenant, &sub).await;
    };
    if !confirmed(form.confirm.as_deref()) {
        return confirm_page(
            &state,
            &tenant,
            &sub.locale,
            Confirmation {
                action: Destructive::LeaveOrganization,
                subject: org.display_name.clone(),
                section: "organizations",
                title_key: "title.account_organizations",
                post_url: leave_url(&tenant, org.id, sub.flow_id),
                csrf: &sub.csrf,
                cancel_url: tenant.ui_url(PAGE),
                header: &sub.header,
            },
        )
        .await;
    }
    match state
        .admin_orgs()
        .leave(&tenant.tenant, &org, sub.session.user_id, &ctx)
        .await
    {
        Ok(()) => {
            reply(
                &state,
                &tenant,
                &sub,
                PageMessage::info(MSG_LEFT),
                StatusCode::OK,
                false,
            )
            .await
        }
        // Left meanwhile (a concurrent request or an administrator).
        Err(CoreError::NotFound) => not_member(&state, &tenant, &sub).await,
        Err(e) => core_error_page_in(&state, Some(&tenant), &sub.locale, &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_texts_exist_in_english_and_german() {
        let catalogs = crate::i18n::Catalogs::load(None).expect("catalogs");
        for loc in [Locale::fallback(), Locale::new("de")] {
            for key in [
                MSG_LEFT,
                MSG_NOT_FOUND,
                "title.account_organizations",
                "account_nav.organizations",
                "organizations.intro",
                "organizations.roles",
                "organizations.no_roles",
                "organizations.leave",
                "organizations.none",
                "organizations.none_hint",
            ] {
                assert_ne!(catalogs.text(&loc, key, &[]), key, "{key}");
            }
            assert_ne!(
                catalogs.text(&loc, "organizations.leave_org", &[("org", "x".into())]),
                "organizations.leave_org"
            );
        }
    }
}
