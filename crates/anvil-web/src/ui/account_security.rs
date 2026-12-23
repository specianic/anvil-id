//! Account security page (AUTH-04, AUTH-05): passkeys, authenticator app (TOTP) and recovery
//! codes of the signed-in user.
//!
//! | Route | |
//! |---|---|
//! | `GET  /ui/account/security` | page; starts a settings flow (flow cookie + CSRF token) |
//! | `POST /ui/account/security/passkey/options?flow=` | WebAuthn creation options (JSON, for webauthn.js) |
//! | `POST /ui/account/security/passkey?flow=` | finishes the passkey registration |
//! | `POST /ui/account/security/totp?flow=` | starts TOTP enrolment (QR code + key) |
//! | `POST /ui/account/security/totp/confirm?flow=` | confirms it; shows the recovery codes once |
//! | `POST /ui/account/security/recovery-codes?flow=` | new recovery codes (old set invalidated); confirmation step first while a set exists |
//! | `POST /ui/account/security/credentials/{id}/delete?flow=` | removes a passkey or the TOTP; confirmation step first |
//! | `POST /ui/account/security/credentials/{id}/rename?flow=` | renames a passkey (field `label`; no fresh sign-in needed) |
//! | `POST /ui/account/security/delete?flow=` | deletes the account (tenant switch `allow_account_deletion`); confirmation step first |
//!
//! Account deletion is offered only while the tenant's `allow_account_deletion` is on; when it is
//! off the section is not shown and the POST answers 404. The confirmed POST deletes the user
//! through the admin API's deletion ([`AccountService::delete_account`]), clears the session and
//! flow cookies and answers with a plain confirmation page.
//!
//! The destructive POSTs answer without `confirm=yes` with the confirmation step
//! ([`super::account_confirm`]) after checking the binding and the recent sign-in; nothing changes
//! until the confirmed POST.
//!
//! Without a session every route answers 303 to the sign-in page (the options endpoint: 401
//! JSON). Every POST is behind the Fetch-Metadata layer and must carry the flow cookie and the
//! CSRF token (form field `csrf_token`, or header `X-CSRF-Token` on the options endpoint);
//! otherwise the `csrf` error page (403). Changes need a sign-in within the last 15 minutes
//! (`AccountService`); a refusal re-renders the page with a message (400). Everything but adding a
//! passkey works without JavaScript.
//!
//! Recovery codes back up the authenticator app, or (`anvil_core::policy::recovery_codes`) the
//! passkey of a user who signs in with passkeys only, in a tenant with `passkey_recovery_codes`
//! on: such a user gets the recovery-codes row without the authenticator app. After a
//! recovery-code sign-in the page is opened with `?notice=recovery_code_sign_in` and asks for a
//! new passkey (a fixed message; nothing from the query is echoed).
//!
//! Pages of this module allow `script-src 'self'` (webauthn.js) and `connect-src 'self'` (its
//! options request); every other directive equals the default CSP.

use std::sync::Arc;

use anvil_core::error::CoreError;
use anvil_core::model::{
    BrowserSession, CredentialId, CredentialSummary, FlowId, SYSTEM_TENANT_SLUG,
};
use anvil_core::service::account::{
    AccountError, AccountFailure, AccountService, SettingsBinding, TotpEnrolment,
};
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Path, Query, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum_extra::extract::cookie::CookieJar;
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};

use super::account_attributes::attributes_nav_or_page;
use super::account_confirm::{Confirmation, Destructive, confirm_page, confirmed};
use super::consent::{PageMessage, account_locale, localized};
use super::format::{human, iso};
use super::login::{UiQuery, csrf_page, rejected_form, rejection_is_too_large};
use super::nav::{AccountSection, NavContext, UiPage};
use crate::adapters::passkey::{WebauthnPasskeys, relying_party};
use crate::errors::core_error_page_in;
use crate::i18n::{Locale, RequestLocale};
use crate::render::PageContext;
use crate::request_context::AuditContext;
use crate::state::AppState;
use crate::tenant::ResolvedTenant;

/// CSP of the account security pages: the default policy plus webauthn.js and its fetch.
pub const ACCOUNT_CSP: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; \
     style-src 'self'; font-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'";

const PAGE: &str = "/ui/account/security";

/// The account deletion action (tenant-relative).
const DELETE_ACCOUNT: &str = "/ui/account/security/delete";

impl AppState {
    /// The account service for the self-service pages.
    pub(crate) fn ui_account_service(&self) -> AccountService {
        AccountService {
            storage: self.storage_arc(),
            clock: self.clock_arc(),
            kek: self.kek_arc(),
            passkeys: Arc::new(WebauthnPasskeys::new()),
        }
    }
}

/// The routes of this module (tenant-relative paths).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(PAGE, get(show))
        .route(
            "/ui/account/security/passkey/options",
            post(passkey_options),
        )
        .route("/ui/account/security/passkey", post(passkey_finish))
        .route("/ui/account/security/totp", post(totp_begin))
        .route("/ui/account/security/totp/confirm", post(totp_confirm))
        .route("/ui/account/security/recovery-codes", post(recovery_codes))
        .route(
            "/ui/account/security/credentials/{id}/delete",
            post(remove_credential),
        )
        .route(
            "/ui/account/security/credentials/{id}/rename",
            post(rename_passkey),
        )
        .route(DELETE_ACCOUNT, post(delete_account))
}

/// Every field the account security forms post.
#[derive(Default, Deserialize)]
struct SecurityForm {
    csrf_token: Option<String>,
    label: Option<String>,
    response: Option<String>,
    code: Option<String>,
    /// `yes` on the confirmed POST of a destructive action.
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

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// Sets the account CSP and `Cache-Control: no-store` (pages show secrets and recovery codes).
fn with_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ACCOUNT_CSP),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn to_login(tenant: &ResolvedTenant) -> Response {
    let location = NavContext::login_returning_to(tenant, AccountSection::Security);
    with_headers((StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response())
}

/// Longest `client_id` an account page looks up (longer values are ignored, never echoed).
const MAX_CLIENT_ID_LEN: usize = 255;

/// The `client_id` an account page was opened with (`?client_id=`, the app the user came from):
/// the first non-empty value of at most [`MAX_CLIENT_ID_LEN`] bytes. It is only ever used to look
/// up the stored client ([`account_header`]); the value itself is never rendered.
pub(crate) fn client_id_param(query: Option<&str>) -> Option<String> {
    url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "client_id")
        .map(|(_, v)| v.into_owned())
        .filter(|v| !v.is_empty() && v.len() <= MAX_CLIENT_ID_LEN)
}

/// "Back to &lt;app&gt;" in the account header.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct HeaderApp {
    href: String,
    name: String,
}

/// The header of every account page (U-H4): who is signed in, the sign-out form and, when the
/// page was opened for a static client with a stored home, "Back to &lt;app&gt;"; in the system
/// tenant also "Back to console" (09.3). The way back of every account page is therefore
/// back-to-app when it resolves, else the console (system tenant), else the overview entry of the
/// account navigation.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct AccountHeader {
    /// The signed-in user's email (`#account-identity`).
    email: String,
    /// The end-session endpoint the sign-out form posts to (`#form-sign-out`). Without an
    /// `id_token_hint` it only asks for the CSRF-protected confirmation; nothing is signed out by
    /// a `GET` or by a cross-site `POST`.
    sign_out_url: String,
    /// The static client's stored home (`#link-back-to-app`); never a DCR or CIMD client's URL.
    back_to_app: Option<HeaderApp>,
    /// `?client_id=…` for the links between account pages: set only when the client resolved
    /// to a home, so an unknown or third-party value is never echoed.
    nav_query: String,
    /// Installation console URL (`#link-console`), system tenant only, from
    /// [`NavContext::console`] (handlers never format it).
    console: Option<String>,
    /// Whether the tenant has upstream connections (shows `#account-nav-linked`).
    linked_nav: bool,
}

impl AccountHeader {
    /// `?client_id=…` of a resolved static client (or ""): what account links and redirects
    /// carry so "Back to &lt;app&gt;" survives them. Never an unresolved value.
    pub(crate) fn client_query(&self) -> &str {
        &self.nav_query
    }

    /// [`Self::client_query`] to append to a URL that already has a query (`&client_id=…`).
    pub(crate) fn client_query_tail(&self) -> String {
        self.nav_query.replacen('?', "&", 1)
    }

    /// The template value (`account_header`).
    pub(crate) fn value(&self) -> minijinja::Value {
        minijinja::Value::from(minijinja::value::Serde(self))
    }
}

/// Builds the [`AccountHeader`] of `session`'s user. `client_id` is looked up through
/// [`NavContext::for_client`] (static clients only); an unknown client is no link, never an
/// error. A storage failure loading the user or the tenant's connections is the tenant's error
/// page.
pub(crate) async fn account_header(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    session: &BrowserSession,
    client_id: Option<&str>,
) -> Result<AccountHeader, Box<Response>> {
    let user = state
        .storage()
        .users()
        .get(tenant.tenant.id, session.user_id)
        .await
        .map_err(|e| {
            Box::new(core_error_page_in(
                state,
                Some(tenant),
                loc,
                &CoreError::from(e),
            ))
        })?;
    let email = user.map(|u| u.email).unwrap_or_default();
    let (back_to_app, nav_query) = match client_id {
        Some(id) => match NavContext::for_client(state, tenant, id).await.app_home() {
            Some(app) => {
                let encoded: String = url::form_urlencoded::byte_serialize(id.as_bytes()).collect();
                (
                    Some(HeaderApp {
                        href: app.href,
                        name: app.name,
                    }),
                    format!("?client_id={encoded}"),
                )
            }
            None => (None, String::new()),
        },
        None => (None, String::new()),
    };
    let linked_nav = !state
        .admin_connections()
        .list(tenant.tenant.id)
        .await
        .map_err(|e| Box::new(core_error_page_in(state, Some(tenant), loc, &e)))?
        .is_empty();
    Ok(AccountHeader {
        email,
        sign_out_url: NavContext::none().url(tenant, loc, UiPage::SignOut),
        back_to_app,
        nav_query,
        console: NavContext::console(state, tenant),
        linked_nav,
    })
}

/// Whether the account pages warn that 2-step verification is off (09.3-18, N5): only in the
/// system tenant (the installation's console administrators) and only while the user has neither
/// a passkey nor the authenticator app. App-tenant users keep the neutral status.
pub(crate) fn two_step_warning(tenant: &ResolvedTenant, two_step: bool) -> bool {
    tenant.tenant.slug == SYSTEM_TENANT_SLUG && !two_step
}

/// The caller's active session, if any.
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
        Ok(None) => return Err(Box::new(to_login(tenant))),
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

fn flow_url(tenant: &ResolvedTenant, path: &str, flow: FlowId) -> String {
    tenant.ui_url(&format!("{path}?flow={flow}"))
}

/// The page's "Ways to sign in" ([`anvil_core::service::account::SignInWays`]).
#[derive(Serialize)]
struct SignInWaysView {
    password: bool,
    passkey: bool,
    authenticator: bool,
    recovery_codes: bool,
    email_code: bool,
    magic_link: bool,
    linked_account: bool,
}

impl SignInWaysView {
    /// How many ways are listed.
    fn count(&self) -> usize {
        [
            self.password,
            self.passkey,
            self.authenticator,
            self.recovery_codes,
            self.email_code,
            self.magic_link,
            self.linked_account,
        ]
        .into_iter()
        .filter(|w| *w)
        .count()
    }
}

impl From<anvil_core::service::account::SignInWays> for SignInWaysView {
    fn from(w: anvil_core::service::account::SignInWays) -> Self {
        Self {
            password: w.password,
            passkey: w.passkey,
            authenticator: w.authenticator,
            recovery_codes: w.recovery_codes,
            email_code: w.email_code,
            magic_link: w.magic_link,
            linked_account: w.linked_account,
        }
    }
}

#[derive(Serialize)]
struct CredentialRow {
    id: String,
    label: String,
    created: String,
    created_iso: String,
    last_used: Option<String>,
    last_used_iso: Option<String>,
    delete_url: String,
    rename_url: String,
    /// The passkey this answer just registered.
    added: bool,
}

fn row(tenant: &ResolvedTenant, flow: FlowId, c: &CredentialSummary) -> CredentialRow {
    let t = c.created_at.to_offset(time::UtcOffset::UTC);
    let used = c.last_used_at.map(|u| u.to_offset(time::UtcOffset::UTC));
    CredentialRow {
        id: c.id.to_string(),
        label: c.label.clone(),
        created: human(t),
        created_iso: iso(t),
        last_used: used.map(human),
        last_used_iso: used.map(iso),
        delete_url: flow_url(
            tenant,
            &format!("/ui/account/security/credentials/{}/delete", c.id),
            flow,
        ),
        rename_url: flow_url(
            tenant,
            &format!("/ui/account/security/credentials/{}/rename", c.id),
            flow,
        ),
        added: false,
    }
}

fn account_page(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    title_key: &str,
) -> minijinja::Value {
    PageContext::for_tenant(state, tenant, loc, title_key).into_value()
}

fn render(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    template: &str,
    ctx: minijinja::Value,
    status: StatusCode,
    jar: CookieJar,
) -> Response {
    match state.renderer().page(template, ctx) {
        Ok(html) => with_headers((status, jar, html).into_response()),
        Err(e) => {
            tracing::error!(error = %e, template, "rendering an account page failed");
            core_error_page_in(
                state,
                Some(tenant),
                loc,
                &CoreError::Internal("render".into()),
            )
        }
    }
}

/// Renders the security overview bound to `flow` / `csrf`.
#[expect(
    clippy::too_many_arguments,
    reason = "page renderer threads the request's binding"
)]
async fn render_overview(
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
    let binding = Binding { flow, csrf };
    render_overview_with(
        state, tenant, loc, session, header, binding, messages, status, jar, None,
    )
    .await
}

/// The flow binding a page is rendered with.
#[derive(Clone, Copy)]
struct Binding<'a> {
    flow: FlowId,
    csrf: &'a str,
}

/// [`render_overview`], naming the passkey `added` was just registered (its stored label).
#[expect(
    clippy::too_many_arguments,
    reason = "page renderer threads the request's binding"
)]
async fn render_overview_with(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    session: &BrowserSession,
    header: &AccountHeader,
    binding: Binding<'_>,
    messages: Vec<PageMessage>,
    status: StatusCode,
    jar: CookieJar,
    added: Option<CredentialId>,
) -> Response {
    let Binding { flow, csrf } = binding;
    let overview = match state
        .ui_account_service()
        .overview(&tenant.tenant, session)
        .await
    {
        Ok(o) => o,
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let passkeys: Vec<CredentialRow> = overview
        .passkeys
        .iter()
        .map(|c| CredentialRow {
            added: Some(c.id) == added,
            ..row(tenant, flow, c)
        })
        .collect();
    let added_passkey = passkeys.iter().find(|p| p.added).map(|p| p.label.clone());
    let totp = overview.totp.as_ref().map(|c| row(tenant, flow, c));
    let attributes_nav = match attributes_nav_or_page(state, tenant, loc).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    let messages = localized(state, loc, messages);
    let ways = SignInWaysView::from(overview.sign_in_ways);
    let ctx = minijinja::context! {
        page => account_page(state, tenant, loc, "title.account_security"),
        account_base => tenant.base_path(),
        account_nav => "security",
        account_attributes_nav => attributes_nav,
        account_header => header.value(),
        csrf_token => csrf,
        messages => minijinja::Value::from(minijinja::value::Serde(&messages)),
        recent_auth => overview.recent_auth,
        login_url => NavContext::login_returning_to(tenant, AccountSection::Security),
        passkeys => minijinja::Value::from(minijinja::value::Serde(&passkeys)),
        totp => minijinja::Value::from(minijinja::value::Serde(&totp)),
        recovery_codes_remaining => overview.recovery_codes_remaining,
        passkey_recovery_codes => overview.passkey_recovery_codes,
        authenticator_sign_in => overview.authenticator_sign_in,
        sign_in_ways => minijinja::Value::from(minijinja::value::Serde(&ways)),
        sign_in_ways_count => ways.count(),
        passkey_url => flow_url(tenant, "/ui/account/security/passkey", flow),
        passkey_options_url => flow_url(tenant, "/ui/account/security/passkey/options", flow),
        totp_url => flow_url(tenant, "/ui/account/security/totp", flow),
        recovery_codes_url => flow_url(tenant, "/ui/account/security/recovery-codes", flow),
        account_deletion => tenant.tenant.settings.allow_account_deletion,
        delete_account_url => flow_url(tenant, DELETE_ACCOUNT, flow),
        added_passkey => added_passkey,
        two_step_warning => two_step_warning(tenant, !overview.passkeys.is_empty() || overview.totp.is_some()),
    };
    render(
        state,
        tenant,
        loc,
        "account_security.html",
        ctx,
        status,
        jar,
    )
}

/// Starts a fresh settings flow (sets its cookie) and renders the overview with `messages`.
async fn fresh_overview(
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
    render_overview(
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

/// Maps a refused or failed change to a response. Nothing changed in any of these cases.
async fn refused(
    state: &AppState,
    tenant: &ResolvedTenant,
    sub: &Submission,
    err: AccountError,
) -> Response {
    match err {
        AccountError::Core(CoreError::Forbidden) => csrf_page(state, Some(tenant), &sub.locale),
        AccountError::Core(e) => core_error_page_in(state, Some(tenant), &sub.locale, &e),
        AccountError::Failure(AccountFailure::FlowExpired) => {
            fresh_overview(
                state,
                tenant,
                &sub.locale,
                &sub.session,
                &sub.header,
                vec![PageMessage::error(AccountFailure::FlowExpired.key())],
                StatusCode::BAD_REQUEST,
            )
            .await
        }
        AccountError::Failure(f) => {
            // Removing the last way to sign in conflicts with the account's state (as on the
            // linked accounts page); every other refusal is a bad request.
            let status = if matches!(
                f,
                AccountFailure::LastSignInMethod | AccountFailure::LastAdministrator
            ) {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            render_overview(
                state,
                tenant,
                &sub.locale,
                &sub.session,
                &sub.header,
                sub.flow_id,
                &sub.csrf,
                vec![PageMessage::error(f.key())],
                status,
                CookieJar::new(),
            )
            .await
        }
    }
}

fn json_error(status: StatusCode, error: &str) -> Response {
    with_headers((status, axum::Json(serde_json::json!({ "error": error }))).into_response())
}

/// Groups a base32 key in blocks of four for manual entry.
pub(super) fn grouped(base32: &str) -> String {
    base32
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

fn render_enrolment(
    state: &AppState,
    tenant: &ResolvedTenant,
    sub: &Submission,
    enrolment: &TotpEnrolment,
    error: Option<PageMessage>,
    attributes_nav: bool,
) -> Response {
    let loc = &sub.locale;
    let svg = match crate::adapters::qr::qr_svg(enrolment.otpauth_uri.expose_secret()) {
        Ok(svg) => svg,
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let error = error.map(|m| m.localized(state, loc));
    let status = if error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let ctx = minijinja::context! {
        page => account_page(state, tenant, loc, "title.totp_enroll"),
        account_base => tenant.base_path(),
        account_nav => "security",
        account_attributes_nav => attributes_nav,
        account_header => sub.header.value(),
        csrf_token => &sub.csrf,
        qr_svg => minijinja::Value::from_safe_string(svg),
        // The same server-side URI as the QR code, for a phone that cannot scan its own screen
        // (#link-otpauth; auto-escaped; the page is no-store).
        otpauth_uri => enrolment.otpauth_uri.expose_secret(),
        secret_groups => grouped(enrolment.secret_base32.expose_secret()),
        confirm_url => flow_url(tenant, "/ui/account/security/totp/confirm", sub.flow_id),
        security_url => tenant.ui_url(PAGE),
        code_error => minijinja::Value::from(minijinja::value::Serde(&error)),
    };
    render(
        state,
        tenant,
        loc,
        "totp_enroll.html",
        ctx,
        status,
        CookieJar::new(),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "page renderer threads the request's header and the codes' factor"
)]
fn render_codes(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    codes: &[secrecy::SecretString],
    message: PageMessage,
    attributes_nav: bool,
    header: &AccountHeader,
    for_passkey: bool,
) -> Response {
    let message = message.localized(state, loc);
    let codes: Vec<String> = codes.iter().map(|c| c.expose_secret().to_owned()).collect();
    let codes_text = codes.join("\n");
    let ctx = minijinja::context! {
        page => account_page(state, tenant, loc, "title.recovery_codes"),
        account_base => tenant.base_path(),
        account_nav => "security",
        account_attributes_nav => attributes_nav,
        account_header => header.value(),
        message => minijinja::Value::from(minijinja::value::Serde(&message)),
        codes => codes,
        codes_text => codes_text,
        for_passkey => for_passkey,
        security_url => tenant.ui_url(PAGE),
    };
    render(
        state,
        tenant,
        loc,
        "recovery_codes.html",
        ctx,
        StatusCode::OK,
        CookieJar::new(),
    )
}

/// The confirmation step of a destructive POST without `confirm=yes`, after the handler checked
/// the binding, the recent sign-in and the target (a refusal is shown like the action's own).
/// Changes nothing.
async fn ask(
    state: &AppState,
    tenant: &ResolvedTenant,
    sub: &Submission,
    action: Destructive,
    subject: String,
    post_url: String,
) -> Response {
    let resp = confirm_page(
        state,
        tenant,
        &sub.locale,
        Confirmation {
            action,
            subject,
            section: "security",
            title_key: "title.account_security",
            post_url,
            csrf: &sub.csrf,
            cancel_url: tenant.ui_url(PAGE),
            header: &sub.header,
        },
    )
    .await;
    with_headers(resp)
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
            fresh_overview(
                &state,
                &tenant,
                &loc,
                &s,
                &header,
                notice_messages(query.as_deref()),
                StatusCode::OK,
            )
            .await
        }
        Ok(None) => to_login(&tenant),
        Err(e) => core_error_page_in(&state, Some(&tenant), &locale.0, &e),
    }
}

/// The fixed message of a `?notice=` the page was opened with: after a recovery-code sign-in
/// ([`super::passkey_fallback::NOTICE`]) the request to add a new passkey. Any other value is
/// ignored; nothing from the query is echoed.
fn notice_messages(query: Option<&str>) -> Vec<PageMessage> {
    let recovery_code = url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .any(|(k, v)| k == "notice" && v == super::passkey_fallback::NOTICE);
    if recovery_code {
        vec![PageMessage::info("account.signed_in_with_recovery_code")]
    } else {
        Vec::new()
    }
}

async fn passkey_options(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    headers: HeaderMap,
    Query(q): Query<UiQuery>,
    form: Result<Form<SecurityForm>, FormRejection>,
) -> Response {
    // The CSRF token may come in the form or the header; a body over the limit is refused.
    let form_csrf = match form {
        Ok(Form(f)) => f.csrf_token,
        Err(e) if rejection_is_too_large(&e) => {
            return json_error(StatusCode::PAYLOAD_TOO_LARGE, "invalid_request");
        }
        Err(_) => None,
    };
    let header_csrf = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    match session(&state, &tenant, &jar).await {
        Ok(Some(_)) => {}
        Ok(None) => return json_error(StatusCode::UNAUTHORIZED, "login_required"),
        Err(e) => return core_error_page_in(&state, Some(&tenant), &locale.0, &e),
    }
    let sub = match submission(
        &state,
        &tenant,
        &locale,
        &jar,
        &q,
        form_csrf.or(header_csrf),
    )
    .await
    {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let rp = match relying_party(&tenant.tenant, &tenant.issuer) {
        Ok(rp) => rp,
        Err(e) => return core_error_page_in(&state, Some(&tenant), &sub.locale, &e),
    };
    match state
        .ui_account_service()
        .begin_passkey(&tenant.tenant, &sub.session, &sub.binding(), &rp)
        .await
    {
        Ok(options) => with_headers(
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                options,
            )
                .into_response(),
        ),
        Err(AccountError::Core(CoreError::Forbidden)) => {
            csrf_page(&state, Some(&tenant), &sub.locale)
        }
        Err(AccountError::Core(e)) => core_error_page_in(&state, Some(&tenant), &sub.locale, &e),
        Err(AccountError::Failure(f)) => json_error(StatusCode::BAD_REQUEST, f.key()),
    }
}

async fn passkey_finish(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Query(q): Query<UiQuery>,
    form: Result<Form<SecurityForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(&state, &tenant, &locale, &jar, &q, form.csrf_token.clone()).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let rp = match relying_party(&tenant.tenant, &tenant.issuer) {
        Ok(rp) => rp,
        Err(e) => return core_error_page_in(&state, Some(&tenant), &sub.locale, &e),
    };
    let result = state
        .ui_account_service()
        .finish_passkey(
            &tenant.tenant,
            &sub.session,
            &sub.binding(),
            &rp,
            form.response.as_deref().unwrap_or_default(),
            form.label.as_deref().unwrap_or_default(),
            &ctx,
        )
        .await;
    match result {
        Ok(id) => {
            render_overview_with(
                &state,
                &tenant,
                &sub.locale,
                &sub.session,
                &sub.header,
                Binding {
                    flow: sub.flow_id,
                    csrf: &sub.csrf,
                },
                vec![PageMessage::info("account.passkey_registered")],
                StatusCode::OK,
                CookieJar::new(),
                Some(id),
            )
            .await
        }
        Err(e) => refused(&state, &tenant, &sub, e).await,
    }
}

async fn totp_begin(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    Query(q): Query<UiQuery>,
    form: Result<Form<SecurityForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(&state, &tenant, &locale, &jar, &q, form.csrf_token).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    // Computed before the change, so a failure here never loses its one-time result.
    let attributes_nav = match attributes_nav_or_page(&state, &tenant, &sub.locale).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    match state
        .ui_account_service()
        .begin_totp(&tenant.tenant, &sub.session, &sub.binding())
        .await
    {
        Ok(enrolment) => render_enrolment(&state, &tenant, &sub, &enrolment, None, attributes_nav),
        Err(e) => refused(&state, &tenant, &sub, e).await,
    }
}

async fn totp_confirm(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Query(q): Query<UiQuery>,
    form: Result<Form<SecurityForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(&state, &tenant, &locale, &jar, &q, form.csrf_token.clone()).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    // Computed before the change, so a failure here never loses its one-time result.
    let attributes_nav = match attributes_nav_or_page(&state, &tenant, &sub.locale).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    let service = state.ui_account_service();
    let result = service
        .confirm_totp(
            &tenant.tenant,
            &sub.session,
            &sub.binding(),
            form.code.as_deref().unwrap_or_default(),
            &ctx,
        )
        .await;
    match result {
        Ok(codes) => render_codes(
            &state,
            &tenant,
            &sub.locale,
            &codes,
            PageMessage::info("account.totp_enrolled"),
            attributes_nav,
            &sub.header,
            false,
        ),
        Err(AccountError::Failure(AccountFailure::TotpInvalidCode)) => {
            // The pending secret is kept: show the same QR code again with the error.
            match service
                .pending_totp(&tenant.tenant, &sub.session, &sub.binding())
                .await
            {
                Ok(enrolment) => render_enrolment(
                    &state,
                    &tenant,
                    &sub,
                    &enrolment,
                    Some(PageMessage::error(AccountFailure::TotpInvalidCode.key())),
                    attributes_nav,
                ),
                Err(e) => refused(&state, &tenant, &sub, e).await,
            }
        }
        Err(e) => refused(&state, &tenant, &sub, e).await,
    }
}

async fn recovery_codes(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Query(q): Query<UiQuery>,
    form: Result<Form<SecurityForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(&state, &tenant, &locale, &jar, &q, form.csrf_token).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    // Binding and recent sign-in first, then the factor the codes back up: the enrolled TOTP or
    // (passkey-only users) the passkey.
    let service = state.ui_account_service();
    if let Err(e) = service
        .check_change(tenant.tenant.id, &sub.session, &sub.binding())
        .await
    {
        return refused(&state, &tenant, &sub, e).await;
    }
    let overview = match service.overview(&tenant.tenant, &sub.session).await {
        Ok(o) if o.totp.is_some() || o.passkey_recovery_codes => o,
        Ok(_) => {
            return refused(&state, &tenant, &sub, AccountFailure::TotpRequired.into()).await;
        }
        Err(e) => return core_error_page_in(&state, Some(&tenant), &sub.locale, &e),
    };
    let for_passkey = overview.totp.is_none();
    let message = if overview.recovery_codes_remaining == 0 {
        "account.recovery_codes_created"
    } else {
        "account.recovery_codes_regenerated"
    };
    // Creating the first set invalidates nothing: no confirmation step.
    if !confirmed(form.confirm.as_deref()) && overview.recovery_codes_remaining > 0 {
        return ask(
            &state,
            &tenant,
            &sub,
            Destructive::RegenerateRecoveryCodes,
            String::new(),
            flow_url(&tenant, "/ui/account/security/recovery-codes", sub.flow_id),
        )
        .await;
    }
    // Computed before the change, so a failure here never loses its one-time result.
    let attributes_nav = match attributes_nav_or_page(&state, &tenant, &sub.locale).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    match state
        .ui_account_service()
        .regenerate_recovery_codes(&tenant.tenant, &sub.session, &sub.binding(), &ctx)
        .await
    {
        Ok(codes) => render_codes(
            &state,
            &tenant,
            &sub.locale,
            &codes,
            PageMessage::info(message),
            attributes_nav,
            &sub.header,
            for_passkey,
        ),
        Err(e) => refused(&state, &tenant, &sub, e).await,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn remove_credential(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Path(id): Path<String>,
    Query(q): Query<UiQuery>,
    form: Result<Form<SecurityForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(&state, &tenant, &locale, &jar, &q, form.csrf_token).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let Ok(id) = uuid::Uuid::parse_str(&id).map(CredentialId) else {
        return refused(
            &state,
            &tenant,
            &sub,
            AccountFailure::CredentialNotFound.into(),
        )
        .await;
    };
    if !confirmed(form.confirm.as_deref()) {
        let service = state.ui_account_service();
        // The binding first: an unbound request learns nothing about the credential.
        if let Err(e) = service
            .check_change(tenant.tenant.id, &sub.session, &sub.binding())
            .await
        {
            return refused(&state, &tenant, &sub, e).await;
        }
        let overview = match service.overview(&tenant.tenant, &sub.session).await {
            Ok(o) => o,
            Err(e) => return core_error_page_in(&state, Some(&tenant), &sub.locale, &e),
        };
        let (action, subject) = if overview.totp.as_ref().is_some_and(|t| t.id == id) {
            (Destructive::RemoveTotp, String::new())
        } else if let Some(p) = overview.passkeys.iter().find(|p| p.id == id) {
            (Destructive::RemovePasskey, p.label.clone())
        } else {
            return refused(
                &state,
                &tenant,
                &sub,
                AccountFailure::CredentialNotFound.into(),
            )
            .await;
        };
        return ask(
            &state,
            &tenant,
            &sub,
            action,
            subject,
            flow_url(
                &tenant,
                &format!("/ui/account/security/credentials/{id}/delete"),
                sub.flow_id,
            ),
        )
        .await;
    }
    match state
        .ui_account_service()
        .remove_credential(&tenant.tenant, &sub.session, &sub.binding(), id, &ctx)
        .await
    {
        Ok(kind) => {
            let key = match kind {
                anvil_core::model::CredentialKind::Totp => "account.totp_removed",
                _ => "account.passkey_removed",
            };
            render_overview(
                &state,
                &tenant,
                &sub.locale,
                &sub.session,
                &sub.header,
                sub.flow_id,
                &sub.csrf,
                vec![PageMessage::info(key)],
                StatusCode::OK,
                CookieJar::new(),
            )
            .await
        }
        Err(e) => refused(&state, &tenant, &sub, e).await,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn rename_passkey(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Path(id): Path<String>,
    Query(q): Query<UiQuery>,
    form: Result<Form<SecurityForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(&state, &tenant, &locale, &jar, &q, form.csrf_token).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let Ok(id) = uuid::Uuid::parse_str(&id).map(CredentialId) else {
        return refused(
            &state,
            &tenant,
            &sub,
            AccountFailure::CredentialNotFound.into(),
        )
        .await;
    };
    match state
        .ui_account_service()
        .rename_passkey(
            &tenant.tenant,
            &sub.session,
            &sub.binding(),
            id,
            form.label.as_deref().unwrap_or_default(),
            &ctx,
        )
        .await
    {
        Ok(_) => {
            render_overview(
                &state,
                &tenant,
                &sub.locale,
                &sub.session,
                &sub.header,
                sub.flow_id,
                &sub.csrf,
                vec![PageMessage::info("account.passkey_renamed")],
                StatusCode::OK,
                CookieJar::new(),
            )
            .await
        }
        Err(e) => refused(&state, &tenant, &sub, e).await,
    }
}

/// `POST /ui/account/security/delete?flow=`: the confirmation step, then the deletion. Refused
/// with 404 while the tenant's `allow_account_deletion` is off (before the step).
async fn delete_account(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Query(q): Query<UiQuery>,
    form: Result<Form<SecurityForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(&state, &tenant, &locale, &jar, &q, form.csrf_token).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let service = state.ui_account_service();
    if !confirmed(form.confirm.as_deref()) {
        if let Err(e) = service
            .check_deletion(&tenant.tenant, &sub.session, &sub.binding())
            .await
        {
            return refused(&state, &tenant, &sub, e).await;
        }
        return ask(
            &state,
            &tenant,
            &sub,
            Destructive::DeleteAccount,
            sub.header.email.clone(),
            flow_url(&tenant, DELETE_ACCOUNT, sub.flow_id),
        )
        .await;
    }
    if let Err(e) = service
        .delete_account(
            &tenant.tenant,
            &sub.session,
            &sub.binding(),
            &state.admin_users(),
            &ctx,
        )
        .await
    {
        return refused(&state, &tenant, &sub, e).await;
    }
    // Deleting the user revoked its sessions and enqueued their back-channel logouts.
    state.wake_logout_worker();
    let jar = CookieJar::new()
        .add(state.cookies().clear_session(&tenant.tenant))
        .add(state.cookies().clear_flow(&tenant.tenant));
    account_deleted_page(&state, &tenant, &sub.locale, jar)
}

/// The plain page after a deletion: the account is gone and this browser is signed out.
fn account_deleted_page(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    jar: CookieJar,
) -> Response {
    let page = PageContext::for_tenant(state, tenant, loc, "account_delete.done_heading");
    let heading = page.title.clone();
    let ctx = minijinja::context! {
        page => page.into_value(),
        heading => heading,
        body_key => "account_delete.done",
        body => state.renderer().text(loc, "account_delete.done"),
    };
    render(state, tenant, loc, "message.html", ctx, StatusCode::OK, jar)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_is_grouped_in_fours() {
        assert_eq!(grouped("ABCDEFGHIJ"), "ABCD EFGH IJ");
        assert_eq!(grouped(""), "");
    }

    #[test]
    fn account_csp_only_adds_self_script_and_connect() {
        let default: Vec<&str> = crate::layers::security_headers::CSP.split("; ").collect();
        let account: Vec<&str> = ACCOUNT_CSP.split("; ").collect();
        for d in &default {
            assert!(account.contains(d), "{d}");
        }
        let extra: Vec<&&str> = account.iter().filter(|d| !default.contains(d)).collect();
        assert_eq!(extra, vec![&"script-src 'self'", &"connect-src 'self'"]);
        assert!(!ACCOUNT_CSP.contains("unsafe"));
    }
}
