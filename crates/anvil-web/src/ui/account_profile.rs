//! Account profile, email and password pages (AUTH-13).
//!
//! | Route | |
//! |---|---|
//! | `GET  /ui/account/profile` | profile form (name, given/family name, language); starts a settings flow |
//! | `POST /ui/account/profile?flow=` | saves it (audited `profile_updated`) |
//! | `GET  /ui/account/email` | current address and the change form; starts a settings flow |
//! | `POST /ui/account/email?flow=` | sends a confirmation link to the new address (re-auth) |
//! | `POST /ui/account/email/verify?flow=` | sends a new verification link to the current, unverified address |
//! | `POST /ui/account/email/change/resend?flow=` | sends the pending change's confirmation link again (re-auth) |
//! | `POST /ui/account/email/change/cancel?flow=` | cancels the pending change: its link stops working |
//! | `GET  /ui/account/email/confirm?token=` | shows a "Confirm new email" button only |
//! | `POST /ui/account/email/confirm` | consumes the link token and switches the address |
//! | `GET  /ui/account/password` | set or change the password; starts a settings flow |
//! | `POST /ui/account/password?flow=` | sets it (re-auth, policy, breach check) |
//!
//! Without a session the account pages answer 303 to the sign-in page (the email confirmation
//! needs no session: the link token is the proof). Every POST is behind the Fetch-Metadata layer;
//! the settings-flow POSTs must carry the flow cookie and the CSRF token, otherwise the `csrf`
//! error page (403). Email and password changes need a sign-in within the last 15 minutes
//! (`AccountService`). A refused profile, email or password POST follows Post/Redirect/Get
//! (07.1-21): `303` to the page's `GET ?flow=` with a sealed one-shot flash (`ui::flash`), which
//! shows the message (with the refusal's status, 400 or 503) and the typed profile values on a
//! fresh flow; passwords are never kept. An address taken at confirmation is shown directly
//! (409). Form actions and redirects carry `client_id` only for a resolved static client (the
//! account header's back link). The confirmation link is consumed only by the POST, so mail scanners that
//! fetch the link never use it up. No page needs JavaScript; the default CSP applies.
//!
//! # New verification email
//!
//! The email page (and the account overview) show "Send a new verification email" next to an
//! unverified address. The form is bound to a settings flow like the others (no recent sign-in
//! needed) and the core sends the registration's verification email again
//! (`AccountService::resend_verification`; a verified address gets nothing). Each send counts
//! against the one limiter as an attempt of the user from this IP (strict key, progressive
//! backoff) and of the user from anywhere (loose key); a locked key answers the email page with
//! `account.verification_throttled` (429, `Retry-After`) and sends nothing. The answer is the
//! email page itself (`account.verification_sent`).

use anvil_cache::limiter::{Decision, LimitKey};
use anvil_core::error::CoreError;
use anvil_core::model::TenantId;
use anvil_core::model::{BrowserSession, FlowId, UserId};
use anvil_core::service::account::{
    AccountError, AccountFailure, PasswordDeps, ProfileInput, SettingsBinding, VerificationResend,
};
use anvil_core::service::flow::FlowContext;
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Query, RawQuery, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum_extra::extract::cookie::CookieJar;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};

use super::account_attributes::attributes_nav_or_page;
use super::account_security::{account_header, client_id_param};
use super::consent::{PageMessage, account_locale, localized};
use super::flash::{self, Flash, FlashValues};
use super::format::{human, iso};
use super::login::{UiQuery, csrf_page, rejected_form, tenant_relying_party, ui_base};
use super::nav::{AccountSection, NavContext};
use crate::client_ip::ClientIp;
use crate::errors::core_error_page_in;
use crate::i18n::{Locale, RequestLocale};
use crate::layers::ratelimit::{guard_attempt, identifier_hash, record_attempt};
use crate::render::PageContext;
use crate::request_context::AuditContext;
use crate::state::AppState;
use crate::tenant::ResolvedTenant;

const PROFILE: &str = "/ui/account/profile";
const EMAIL: &str = "/ui/account/email";
const EMAIL_CONFIRM: &str = "/ui/account/email/confirm";
/// Sends the pending email change's link again / cancels it (`AccountService`, `email_change`).
const EMAIL_RESEND: &str = "/ui/account/email/change/resend";
const EMAIL_CANCEL: &str = "/ui/account/email/change/cancel";
/// The "Send a new verification email" action (email page and account overview).
pub(super) const EMAIL_VERIFY: &str = "/ui/account/email/verify";
const PASSWORD: &str = "/ui/account/password";

/// Form ids (the flash belongs to one form).
const PROFILE_FORM: &str = "profile-form";
const EMAIL_FORM: &str = "email-change";
const PASSWORD_FORM: &str = "password-form";

/// Account profile routes, behind the Fetch-Metadata layer.
pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(PROFILE, get(profile_show).post(profile_submit))
        .route(EMAIL, get(email_show).post(email_submit))
        .route(EMAIL_CONFIRM, get(confirm_show).post(confirm_submit))
        .route(EMAIL_RESEND, post(resend_submit))
        .route(EMAIL_CANCEL, post(cancel_submit))
        .route(EMAIL_VERIFY, post(verify_submit))
        .route(PASSWORD, get(password_show).post(password_submit))
}

/// Every field the forms of this module post.
#[derive(Default, Deserialize)]
struct AccountForm {
    csrf_token: Option<String>,
    name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    locale: Option<String>,
    new_email: Option<String>,
    token: Option<String>,
    new_password: Option<String>,
    revoke_others: Option<String>,
}

/// The profile fields as shown in the form.
#[derive(Default, Serialize)]
struct ProfileView {
    name: String,
    given_name: String,
    family_name: String,
    locale: String,
}

/// A settings-flow submission resolved to its session, page locale and binding.
struct Submission {
    session: BrowserSession,
    locale: Locale,
    flow_id: FlowId,
    cookie: Option<String>,
    csrf: String,
    /// The `client_id` of the form action (looked up for the header, never echoed raw).
    client_id: Option<String>,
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

/// The settings flow a page is bound to: its id, CSRF token and (for a fresh flow) the cookie.
struct Bound {
    flow_id: FlowId,
    csrf: String,
    jar: CookieJar,
    /// The `client_id` the page was opened with (account header; carried by the form action).
    client_id: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// `Cache-Control: no-store` (per-user pages with a CSRF token or a link token).
fn no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// 303 to sign-in, returning to the account page `section` afterwards.
fn to_login(tenant: &ResolvedTenant, section: AccountSection) -> Response {
    let location = NavContext::login_returning_to(tenant, section);
    no_store((StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response())
}

fn flow_url(tenant: &ResolvedTenant, path: &str, flow: FlowId) -> String {
    tenant.ui_url(&format!("{path}?flow={flow}"))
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

/// The session and its page locale for a GET (303 to sign-in without a session, returning to
/// `section`).
async fn page_session(
    state: &AppState,
    tenant: &ResolvedTenant,
    locale: &RequestLocale,
    jar: &CookieJar,
    section: AccountSection,
) -> Result<(BrowserSession, Locale), Box<Response>> {
    match session(state, tenant, jar).await {
        Ok(Some(s)) => {
            let loc = account_locale(state, tenant, locale, &s).await;
            Ok((s, loc))
        }
        Ok(None) => Err(Box::new(to_login(tenant, section))),
        Err(e) => Err(Box::new(core_error_page_in(
            state,
            Some(tenant),
            &locale.0,
            &e,
        ))),
    }
}

/// Resolves the session (303 to sign-in without one) and the flow binding (csrf page when the
/// flow id or the CSRF token is missing).
#[expect(
    clippy::too_many_arguments,
    reason = "one value per request part the submission is resolved from"
)]
async fn submission(
    state: &AppState,
    tenant: &ResolvedTenant,
    locale: &RequestLocale,
    jar: &CookieJar,
    query: &UiQuery,
    raw_query: Option<&str>,
    csrf: Option<String>,
    section: AccountSection,
) -> Result<Submission, Box<Response>> {
    let (session, loc) = page_session(state, tenant, locale, jar, section).await?;
    let (Some(flow_id), Some(csrf)) = (query.flow_id(), csrf.filter(|c| !c.is_empty())) else {
        return Err(Box::new(csrf_page(state, Some(tenant), &loc)));
    };
    let cookie = jar
        .get(&state.cookies().flow_name(&tenant.tenant))
        .map(|c| c.value().to_owned());
    Ok(Submission {
        session,
        locale: loc,
        flow_id,
        cookie,
        csrf,
        client_id: client_id_param(raw_query),
    })
}

/// Starts a settings flow for `session` (its cookie goes into the returned jar).
async fn start_flow(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    session: &BrowserSession,
) -> Result<Bound, Box<Response>> {
    match state
        .ui_account_service()
        .start(tenant.tenant.id, session)
        .await
    {
        Ok(started) => Ok(Bound {
            flow_id: started.flow_id,
            csrf: started.csrf_token.expose_secret().to_owned(),
            jar: CookieJar::new().add(
                state
                    .cookies()
                    .flow_cookie(&tenant.tenant, started.cookie_token.expose_secret()),
            ),
            client_id: None,
        }),
        Err(e) => Err(Box::new(core_error_page_in(state, Some(tenant), loc, &e))),
    }
}

impl Submission {
    /// The submission's own flow (no new cookie).
    fn bound(&self) -> Bound {
        Bound {
            flow_id: self.flow_id,
            csrf: self.csrf.clone(),
            jar: CookieJar::new(),
            client_id: self.client_id.clone(),
        }
    }

    /// The Post/Redirect/Get answer of a refused form (`page`, `form_id`): 303 to the page's
    /// `GET ?flow=` with the refusal and `values` in the flash, carrying the resolved client.
    #[expect(
        clippy::too_many_arguments,
        reason = "the refusal and the request it answers"
    )]
    async fn refused_redirect(
        &self,
        state: &AppState,
        tenant: &ResolvedTenant,
        page: &str,
        form_id: &str,
        failure: AccountFailure,
        status: StatusCode,
        values: FlashValues,
    ) -> Response {
        let header = match account_header(
            state,
            tenant,
            &self.locale,
            &self.session,
            self.client_id.as_deref(),
        )
        .await
        {
            Ok(h) => h,
            Err(page) => return *page,
        };
        flash::account_redirect(
            state,
            tenant,
            &self.locale,
            page,
            self.flow_id,
            header.client_query(),
            Flash::account(
                form_id,
                &[(true, failure.key())],
                &[],
                values,
                status.as_u16(),
            ),
        )
    }
}

/// What a page `GET` shows from the flash of a refused POST (`?flow=`): its messages, values and
/// status. The flash cookie is cleared in the returned jar.
struct Shown {
    messages: Vec<PageMessage>,
    values: Option<FlashValues>,
    status: StatusCode,
    jar: CookieJar,
}

impl Shown {
    fn take(
        state: &AppState,
        tenant: &ResolvedTenant,
        query: Option<&str>,
        form_id: &str,
        jar: &CookieJar,
        out: CookieJar,
    ) -> Self {
        let (flash, jar) = flash::take_account(state, &tenant.tenant, query, form_id, jar, out);
        match flash {
            Some(f) => Self {
                messages: f
                    .page_messages()
                    .map(|(e, k)| PageMessage::from_flash(e, k))
                    .collect(),
                status: f
                    .status()
                    .and_then(|s| StatusCode::from_u16(s).ok())
                    .unwrap_or(StatusCode::BAD_REQUEST),
                values: Some(f.values().clone()),
                jar,
            },
            None => Self {
                messages: Vec::new(),
                values: None,
                status: StatusCode::OK,
                jar,
            },
        }
    }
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
        Ok(html) => no_store((status, jar, html).into_response()),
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

fn messages_value(state: &AppState, loc: &Locale, messages: Vec<PageMessage>) -> minijinja::Value {
    let messages = localized(state, loc, messages);
    minijinja::Value::from(minijinja::value::Serde(&messages))
}

/// The status of a refusal shown on the page.
fn refusal_status(f: AccountFailure) -> StatusCode {
    match f {
        AccountFailure::EmailTaken => StatusCode::CONFLICT,
        AccountFailure::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    }
}

/// What a settings-flow page does with a refusal: core errors become error pages, a broken
/// binding the `csrf` page; `Ok` carries the refusal and its status.
fn classify(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    err: AccountError,
) -> Result<(AccountFailure, StatusCode), Box<Response>> {
    match err {
        AccountError::Core(CoreError::Forbidden) => {
            Err(Box::new(csrf_page(state, Some(tenant), loc)))
        }
        AccountError::Core(e) => Err(Box::new(core_error_page_in(state, Some(tenant), loc, &e))),
        AccountError::Failure(f) => Ok((f, refusal_status(f))),
    }
}

// ---------------------------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------------------------

#[expect(
    clippy::too_many_arguments,
    reason = "page renderer threads the request's binding"
)]
async fn render_profile(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    bound: Bound,
    view: Option<ProfileView>,
    session: &BrowserSession,
    messages: Vec<PageMessage>,
    status: StatusCode,
) -> Response {
    let view = match view {
        Some(v) => v,
        None => match state
            .ui_account_service()
            .profile(tenant.tenant.id, session)
            .await
        {
            Ok(p) => ProfileView {
                name: p.name.unwrap_or_default(),
                given_name: p.given_name.unwrap_or_default(),
                family_name: p.family_name.unwrap_or_default(),
                locale: p.locale.unwrap_or_default(),
            },
            Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
        },
    };
    let attributes_nav = match attributes_nav_or_page(state, tenant, loc).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    let header = match account_header(state, tenant, loc, session, bound.client_id.as_deref()).await
    {
        Ok(h) => h,
        Err(page) => return *page,
    };
    let ctx = minijinja::context! {
        page => PageContext::for_tenant(state, tenant, loc, "title.account_profile").into_value(),
        account_base => tenant.base_path(),
        account_nav => "profile",
        account_attributes_nav => attributes_nav,
        account_header => header.value(),
        csrf_token => &bound.csrf,
        messages => messages_value(state, loc, messages),
        action => format!("{}{}", flow_url(tenant, PROFILE, bound.flow_id), header.client_query_tail()),
        locales => minijinja::Value::from(minijinja::value::Serde(&locale_options(state, &view.locale))),
        profile => minijinja::Value::from(minijinja::value::Serde(&view)),
    };
    render(
        state,
        tenant,
        loc,
        "account_profile.html",
        ctx,
        status,
        bound.jar,
    )
}

async fn profile_show(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    RawQuery(query): RawQuery,
) -> Response {
    let (session, loc) =
        match page_session(&state, &tenant, &locale, &jar, AccountSection::Profile).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
    let (bound, shown) = match bound_and_shown(
        &state,
        &tenant,
        &loc,
        &session,
        &jar,
        query.as_deref(),
        PROFILE_FORM,
    )
    .await
    {
        Ok(b) => b,
        Err(resp) => return *resp,
    };
    // What the user typed before the refusal, so they can correct it.
    let view = shown.values.map(|v| ProfileView {
        name: v.name.unwrap_or_default(),
        given_name: v.given_name.unwrap_or_default(),
        family_name: v.family_name.unwrap_or_default(),
        locale: v.locale.unwrap_or_default(),
    });
    render_profile(
        &state,
        &tenant,
        &loc,
        bound,
        view,
        &session,
        shown.messages,
        shown.status,
    )
    .await
}

/// The fresh flow of a page `GET` (with the page's `client_id`) and what the flash of a refused
/// POST adds to it; the bound jar sets the flow cookie and clears the flash.
async fn bound_and_shown(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    session: &BrowserSession,
    jar: &CookieJar,
    query: Option<&str>,
    form_id: &str,
) -> Result<(Bound, Shown), Box<Response>> {
    let bound = start_flow(state, tenant, loc, session).await?;
    let mut shown = Shown::take(state, tenant, query, form_id, jar, bound.jar);
    let bound = Bound {
        flow_id: bound.flow_id,
        csrf: bound.csrf,
        jar: std::mem::take(&mut shown.jar),
        client_id: client_id_param(query),
    };
    Ok((bound, shown))
}

/// One option of the language select.
#[derive(Serialize)]
struct LocaleOption {
    tag: String,
    name: String,
    selected: bool,
}

/// The language select: the available catalogs, each named in its own language
/// (`profile.language_name`, else the tag), plus the stored tag when no catalog has it (so
/// saving the form keeps it). The empty "not set" option is the template's.
fn locale_options(state: &AppState, current: &str) -> Vec<LocaleOption> {
    let catalogs = state.renderer().catalogs();
    let english = catalogs.text(&Locale::fallback(), "profile.language_name", &[]);
    let mut out: Vec<LocaleOption> = catalogs
        .available()
        .into_iter()
        .map(|tag| {
            let own = catalogs.text(&Locale::new(&tag), "profile.language_name", &[]);
            let name = if tag == crate::i18n::FALLBACK || own != english {
                own
            } else {
                tag.clone()
            };
            LocaleOption {
                selected: tag.eq_ignore_ascii_case(current),
                name,
                tag,
            }
        })
        .collect();
    if !current.is_empty() && !out.iter().any(|o| o.selected) {
        out.push(LocaleOption {
            tag: current.to_owned(),
            name: current.to_owned(),
            selected: true,
        });
    }
    out
}

#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn profile_submit(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Query(q): Query<UiQuery>,
    RawQuery(raw): RawQuery,
    form: Result<Form<AccountForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(
        &state,
        &tenant,
        &locale,
        &jar,
        &q,
        raw.as_deref(),
        form.csrf_token.clone(),
        AccountSection::Profile,
    )
    .await
    {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let input = ProfileInput {
        name: form.name.as_deref().unwrap_or_default(),
        given_name: form.given_name.as_deref().unwrap_or_default(),
        family_name: form.family_name.as_deref().unwrap_or_default(),
        locale: form.locale.as_deref().unwrap_or_default(),
    };
    let result = state
        .ui_account_service()
        .update_profile(tenant.tenant.id, &sub.session, &sub.binding(), &input, &ctx)
        .await;
    match result {
        Ok(_) => {
            // The saved language applies to this response already.
            let loc = account_locale(&state, &tenant, &locale, &sub.session).await;
            render_profile(
                &state,
                &tenant,
                &loc,
                sub.bound(),
                None,
                &sub.session,
                vec![PageMessage::info("account.profile_saved")],
                StatusCode::OK,
            )
            .await
        }
        Err(e) => {
            let (failure, status) = match classify(&state, &tenant, &sub.locale, e) {
                Ok(c) => c,
                Err(resp) => return *resp,
            };
            // Keep what the user typed so they can correct it (the GET shows it again).
            let typed = |v: &str| Some(v.to_owned()).filter(|v| !v.is_empty());
            let values = FlashValues {
                name: typed(input.name),
                given_name: typed(input.given_name),
                family_name: typed(input.family_name),
                locale: typed(input.locale),
                ..FlashValues::default()
            };
            sub.refused_redirect(
                &state,
                &tenant,
                PROFILE,
                PROFILE_FORM,
                failure,
                status,
                values,
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Email change
// ---------------------------------------------------------------------------------------------

async fn render_email(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    bound: Bound,
    session: &BrowserSession,
    messages: Vec<PageMessage>,
    status: StatusCode,
) -> Response {
    let profile = match state
        .ui_account_service()
        .profile(tenant.tenant.id, session)
        .await
    {
        Ok(p) => p,
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let pending = match state
        .ui_account_service()
        .pending_email_change(&tenant.tenant, session)
        .await
    {
        Ok(p) => p,
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let attributes_nav = match attributes_nav_or_page(state, tenant, loc).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    let header = match account_header(state, tenant, loc, session, bound.client_id.as_deref()).await
    {
        Ok(h) => h,
        Err(page) => return *page,
    };
    let pending = pending.map(|p| PendingView {
        email: p.email,
        sent: human(p.created_at),
        sent_iso: iso(p.created_at),
        resend_action: format!(
            "{}{}",
            flow_url(tenant, EMAIL_RESEND, bound.flow_id),
            header.client_query_tail()
        ),
        cancel_action: format!(
            "{}{}",
            flow_url(tenant, EMAIL_CANCEL, bound.flow_id),
            header.client_query_tail()
        ),
    });
    let ctx = minijinja::context! {
        page => PageContext::for_tenant(state, tenant, loc, "title.account_email").into_value(),

        account_base => tenant.base_path(),
        account_nav => "email",
        account_attributes_nav => attributes_nav,
        account_header => header.value(),
        mode => "change",
        csrf_token => &bound.csrf,
        messages => messages_value(state, loc, messages),
        action => format!("{}{}", flow_url(tenant, EMAIL, bound.flow_id), header.client_query_tail()),
        verify_action => format!("{}{}", flow_url(tenant, EMAIL_VERIFY, bound.flow_id), header.client_query_tail()),
        email => profile.email,
        email_verified => profile.email_verified,
        pending => minijinja::Value::from(minijinja::value::Serde(&pending)),
        recent_auth => profile.recent_auth,
        login_url => NavContext::login_returning_to(tenant, AccountSection::Email),
    };
    render(
        state,
        tenant,
        loc,
        "account_email.html",
        ctx,
        status,
        bound.jar,
    )
}

async fn email_show(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    RawQuery(query): RawQuery,
) -> Response {
    let (session, loc) =
        match page_session(&state, &tenant, &locale, &jar, AccountSection::Email).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
    let (bound, shown) = match bound_and_shown(
        &state,
        &tenant,
        &loc,
        &session,
        &jar,
        query.as_deref(),
        EMAIL_FORM,
    )
    .await
    {
        Ok(b) => b,
        Err(resp) => return *resp,
    };
    render_email(
        &state,
        &tenant,
        &loc,
        bound,
        &session,
        shown.messages,
        shown.status,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn email_submit(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Query(q): Query<UiQuery>,
    RawQuery(raw): RawQuery,
    form: Result<Form<AccountForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(
        &state,
        &tenant,
        &locale,
        &jar,
        &q,
        raw.as_deref(),
        form.csrf_token.clone(),
        AccountSection::Email,
    )
    .await
    {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let result = state
        .ui_account_service()
        .request_email_change(
            &tenant.tenant,
            &sub.session,
            &sub.binding(),
            form.new_email.as_deref().unwrap_or_default(),
            &tenant.ui_url(EMAIL_CONFIRM),
            &ctx,
        )
        .await;
    match result {
        Ok(()) => {
            render_email(
                &state,
                &tenant,
                &sub.locale,
                sub.bound(),
                &sub.session,
                vec![PageMessage::info("account.email_change_sent")],
                StatusCode::OK,
            )
            .await
        }
        Err(e) => {
            let (failure, status) = match classify(&state, &tenant, &sub.locale, e) {
                Ok(c) => c,
                Err(resp) => return *resp,
            };
            sub.refused_redirect(
                &state,
                &tenant,
                EMAIL,
                EMAIL_FORM,
                failure,
                status,
                FlashValues::default(),
            )
            .await
        }
    }
}

/// What an account resend sends: each has its own limiter namespace, so a verification resend
/// never counts against an email-change resend (or a sign-in).
#[derive(Clone, Copy)]
enum ResendKind {
    Verification,
    EmailChange,
}

/// The limiter keys of `kind` resends by `user` from `ip`: the strict (user, IP) key locks
/// progressively, the loose user key escalates to a delay (`ratelimit::guard_attempt`).
fn resend_keys(
    kind: ResendKind,
    tenant: TenantId,
    user: UserId,
    ip: std::net::IpAddr,
) -> (LimitKey, LimitKey) {
    let ns = match kind {
        ResendKind::Verification => "verification-resend",
        ResendKind::EmailChange => "email-change-resend",
    };
    let ident = identifier_hash(&format!("{ns}:{user}"));
    (
        LimitKey::IdentIp { tenant, ident, ip },
        LimitKey::Identifier { tenant, ident },
    )
}

/// `POST /ui/account/email/verify?flow=`: a new verification email for the current address
/// (module docs). Answers the email page.
#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn verify_submit(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    ClientIp(ip): ClientIp,
    Query(q): Query<UiQuery>,
    RawQuery(raw): RawQuery,
    form: Result<Form<AccountForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(
        &state,
        &tenant,
        &locale,
        &jar,
        &q,
        raw.as_deref(),
        form.csrf_token.clone(),
        AccountSection::Email,
    )
    .await
    {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let keys = resend_keys(
        ResendKind::Verification,
        tenant.tenant.id,
        sub.session.user_id,
        ip,
    );
    if let Some(resp) = throttled(&state, &tenant, &sub, &keys).await {
        return resp;
    }
    let (strict, loose) = keys;
    let base = ui_base(&tenant);
    let rp = tenant_relying_party(&tenant);
    let cx = FlowContext {
        tenant: &tenant.tenant,
        issuer: &tenant.issuer,
        ui_base: &base,
        rp: &rp,
        ctx: &ctx,
    };
    let result = state
        .ui_account_service()
        .resend_verification(&cx, &sub.session, &sub.binding())
        .await;
    let message = match result {
        Ok(VerificationResend::Sent) => {
            // Every send counts: the limiter allows a few, then backs off.
            record_attempt(
                &state,
                tenant.tenant.id,
                &ctx,
                &[strict, loose],
                None,
                false,
            )
            .await;
            "account.verification_sent"
        }
        Ok(VerificationResend::AlreadyVerified) => "account.verification_already",
        Err(e) => {
            let (failure, status) = match classify(&state, &tenant, &sub.locale, e) {
                Ok(c) => c,
                Err(resp) => return *resp,
            };
            return sub
                .refused_redirect(
                    &state,
                    &tenant,
                    EMAIL,
                    EMAIL_FORM,
                    failure,
                    status,
                    FlashValues::default(),
                )
                .await;
        }
    };
    render_email(
        &state,
        &tenant,
        &sub.locale,
        sub.bound(),
        &sub.session,
        vec![PageMessage::info(message)],
        StatusCode::OK,
    )
    .await
}

/// The email page with `account.verification_throttled` (429, `Retry-After`) when `keys` are
/// locked; `None` when the send may go ahead.
async fn throttled(
    state: &AppState,
    tenant: &ResolvedTenant,
    sub: &Submission,
    (strict, loose): &(LimitKey, LimitKey),
) -> Option<Response> {
    let Decision::Deny { retry_after } = guard_attempt(state, strict, loose, false).await else {
        return None;
    };
    let mut resp = render_email(
        state,
        tenant,
        &sub.locale,
        sub.bound(),
        &sub.session,
        vec![PageMessage::error("account.verification_throttled")],
        StatusCode::TOO_MANY_REQUESTS,
    )
    .await;
    let secs = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs.max(1)));
    Some(resp)
}

/// A pending email change as the email page shows it.
#[derive(Serialize)]
struct PendingView {
    email: String,
    sent: String,
    sent_iso: String,
    resend_action: String,
    cancel_action: String,
}

/// `POST /ui/account/email/change/resend?flow=`: the pending change's link again (re-auth).
/// Every send counts against the limiter like a verification resend (own namespace).
#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn resend_submit(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    ClientIp(ip): ClientIp,
    Query(q): Query<UiQuery>,
    RawQuery(raw): RawQuery,
    form: Result<Form<AccountForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(
        &state,
        &tenant,
        &locale,
        &jar,
        &q,
        raw.as_deref(),
        form.csrf_token.clone(),
        AccountSection::Email,
    )
    .await
    {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let keys = resend_keys(
        ResendKind::EmailChange,
        tenant.tenant.id,
        sub.session.user_id,
        ip,
    );
    if let Some(resp) = throttled(&state, &tenant, &sub, &keys).await {
        return resp;
    }
    let result = state
        .ui_account_service()
        .resend_email_change(
            &tenant.tenant,
            &sub.session,
            &sub.binding(),
            &tenant.ui_url(EMAIL_CONFIRM),
            &ctx,
        )
        .await;
    if result.is_ok() {
        let (strict, loose) = keys;
        record_attempt(
            &state,
            tenant.tenant.id,
            &ctx,
            &[strict, loose],
            None,
            false,
        )
        .await;
    }
    pending_answer(
        &state,
        &tenant,
        &sub,
        result.map(|()| "account.email_change_sent"),
    )
    .await
}

/// `POST /ui/account/email/change/cancel?flow=`: withdraws the pending change's link.
#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn cancel_submit(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Query(q): Query<UiQuery>,
    RawQuery(raw): RawQuery,
    form: Result<Form<AccountForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(
        &state,
        &tenant,
        &locale,
        &jar,
        &q,
        raw.as_deref(),
        form.csrf_token.clone(),
        AccountSection::Email,
    )
    .await
    {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let result = state
        .ui_account_service()
        .cancel_email_change(&tenant.tenant, &sub.session, &sub.binding(), &ctx)
        .await;
    let message = result.map(|cancelled| {
        if cancelled {
            "account.email_change_cancelled"
        } else {
            AccountFailure::EmailChangeNotPending.key()
        }
    });
    pending_answer(&state, &tenant, &sub, message).await
}

/// The email page after a resend or cancel: the page with `message`, or the refusal through
/// Post/Redirect/Get like the change form.
async fn pending_answer(
    state: &AppState,
    tenant: &ResolvedTenant,
    sub: &Submission,
    result: Result<&'static str, AccountError>,
) -> Response {
    match result {
        Ok(message) => {
            render_email(
                state,
                tenant,
                &sub.locale,
                sub.bound(),
                &sub.session,
                vec![PageMessage::info(message)],
                StatusCode::OK,
            )
            .await
        }
        Err(e) => {
            let (failure, status) = match classify(state, tenant, &sub.locale, e) {
                Ok(c) => c,
                Err(resp) => return *resp,
            };
            sub.refused_redirect(
                state,
                tenant,
                EMAIL,
                EMAIL_FORM,
                failure,
                status,
                FlashValues::default(),
            )
            .await
        }
    }
}

/// The confirmation page: `mode` "confirm" (with the token in a hidden field) or "done".
/// `attributes_nav` is computed by the handler before any change (the confirmation is one-time).
fn render_confirm(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    token: Option<&str>,
    messages: Vec<PageMessage>,
    status: StatusCode,
    attributes_nav: bool,
) -> Response {
    let ctx = minijinja::context! {
        page => PageContext::for_tenant(state, tenant, loc, "title.account_email_confirm")
            .into_value(),
        account_base => tenant.base_path(),
        account_nav => "email",
        account_attributes_nav => attributes_nav,
        mode => if token.is_some() { "confirm" } else { "done" },
        messages => messages_value(state, loc, messages),
        confirm_action => tenant.ui_url(EMAIL_CONFIRM),
        token => token.unwrap_or_default(),
    };
    render(
        state,
        tenant,
        loc,
        "account_email.html",
        ctx,
        status,
        CookieJar::new(),
    )
}

async fn confirm_show(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    RequestLocale(loc, _): RequestLocale,
    Query(q): Query<UiQuery>,
) -> Response {
    let attributes_nav = match attributes_nav_or_page(&state, &tenant, &loc).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    // Showing the page consumes nothing (link scanners fetch it).
    match q.token() {
        Some(token) => render_confirm(
            &state,
            &tenant,
            &loc,
            Some(&token),
            Vec::new(),
            StatusCode::OK,
            attributes_nav,
        ),
        None => render_confirm(
            &state,
            &tenant,
            &loc,
            None,
            vec![PageMessage::error(AccountFailure::EmailTokenInvalid.key())],
            StatusCode::BAD_REQUEST,
            attributes_nav,
        ),
    }
}

async fn confirm_submit(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    RequestLocale(loc, _): RequestLocale,
    AuditContext(ctx): AuditContext,
    form: Result<Form<AccountForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &loc, &e),
    };
    let token = form.token.unwrap_or_default();
    // Computed before the change: the confirmation is one-time.
    let attributes_nav = match attributes_nav_or_page(&state, &tenant, &loc).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    match state
        .ui_account_service()
        .complete_email_change(&tenant.tenant, &token, &ctx)
        .await
    {
        Ok(_) => render_confirm(
            &state,
            &tenant,
            &loc,
            None,
            vec![PageMessage::info("account.email_changed")],
            StatusCode::OK,
            attributes_nav,
        ),
        // The token stays usable: offer the button again.
        Err(AccountError::Failure(AccountFailure::EmailTaken)) => render_confirm(
            &state,
            &tenant,
            &loc,
            Some(&token),
            vec![PageMessage::error(AccountFailure::EmailTaken.key())],
            StatusCode::CONFLICT,
            attributes_nav,
        ),
        Err(AccountError::Failure(f)) => render_confirm(
            &state,
            &tenant,
            &loc,
            None,
            vec![PageMessage::error(f.key())],
            refusal_status(f),
            attributes_nav,
        ),
        Err(AccountError::Core(e)) => core_error_page_in(&state, Some(&tenant), &loc, &e),
    }
}

// ---------------------------------------------------------------------------------------------
// Password
// ---------------------------------------------------------------------------------------------

#[expect(
    clippy::too_many_arguments,
    reason = "page renderer threads the request's binding"
)]
async fn render_password(
    state: &AppState,
    tenant: &ResolvedTenant,
    loc: &Locale,
    bound: Bound,
    session: &BrowserSession,
    revoke_others: bool,
    messages: Vec<PageMessage>,
    status: StatusCode,
) -> Response {
    let profile = match state
        .ui_account_service()
        .profile(tenant.tenant.id, session)
        .await
    {
        Ok(p) => p,
        Err(e) => return core_error_page_in(state, Some(tenant), loc, &e),
    };
    let attributes_nav = match attributes_nav_or_page(state, tenant, loc).await {
        Ok(f) => f,
        Err(page) => return *page,
    };
    let header = match account_header(state, tenant, loc, session, bound.client_id.as_deref()).await
    {
        Ok(h) => h,
        Err(page) => return *page,
    };
    let ctx = minijinja::context! {
        page => PageContext::for_tenant(state, tenant, loc, "title.account_password").into_value(),
        account_base => tenant.base_path(),
        account_nav => "password",
        account_attributes_nav => attributes_nav,
        account_header => header.value(),
        csrf_token => &bound.csrf,
        messages => messages_value(state, loc, messages),
        action => format!("{}{}", flow_url(tenant, PASSWORD, bound.flow_id), header.client_query_tail()),
        has_password => profile.has_password,
        recent_auth => profile.recent_auth,
        login_url => NavContext::login_returning_to(tenant, AccountSection::Password),
        revoke_others => revoke_others,
        // The minimum registration states (`password.min_length`), from the same policy.
        password_min_length => state.config().password_policy.min_len,
    };
    render(
        state,
        tenant,
        loc,
        "account_password.html",
        ctx,
        status,
        bound.jar,
    )
}

async fn password_show(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    RawQuery(query): RawQuery,
) -> Response {
    let (session, loc) =
        match page_session(&state, &tenant, &locale, &jar, AccountSection::Password).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
    let (bound, shown) = match bound_and_shown(
        &state,
        &tenant,
        &loc,
        &session,
        &jar,
        query.as_deref(),
        PASSWORD_FORM,
    )
    .await
    {
        Ok(b) => b,
        Err(resp) => return *resp,
    };
    // Signing out the other devices is the default.
    render_password(
        &state,
        &tenant,
        &loc,
        bound,
        &session,
        true,
        shown.messages,
        shown.status,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn password_submit(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    jar: CookieJar,
    AuditContext(ctx): AuditContext,
    Query(q): Query<UiQuery>,
    RawQuery(raw): RawQuery,
    form: Result<Form<AccountForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &locale.0, &e),
    };
    let sub = match submission(
        &state,
        &tenant,
        &locale,
        &jar,
        &q,
        raw.as_deref(),
        form.csrf_token.clone(),
        AccountSection::Password,
    )
    .await
    {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let revoke_others = form.revoke_others.as_deref().is_some_and(|v| !v.is_empty());
    let password = SecretString::from(form.new_password.unwrap_or_default());
    let deps = PasswordDeps {
        hasher: state.hasher(),
        breach: state.breach(),
        policy: state.config().password_policy,
    };
    let result = state
        .ui_account_service()
        .change_password(
            &tenant.tenant,
            &sub.session,
            &sub.binding(),
            &password,
            revoke_others,
            &deps,
            &ctx,
        )
        .await;
    match result {
        Ok(_) => {
            if revoke_others {
                // The change signed out the other sessions; send their back-channel logouts now.
                state.wake_logout_worker();
            }
            render_password(
                &state,
                &tenant,
                &sub.locale,
                sub.bound(),
                &sub.session,
                revoke_others,
                vec![PageMessage::info("account.password_changed")],
                StatusCode::OK,
            )
            .await
        }
        Err(e) => {
            let (failure, status) = match classify(&state, &tenant, &sub.locale, e) {
                Ok(c) => c,
                Err(resp) => return *resp,
            };
            // The password itself is never kept: the GET shows an empty field.
            sub.refused_redirect(
                &state,
                &tenant,
                PASSWORD,
                PASSWORD_FORM,
                failure,
                status,
                FlashValues::default(),
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_statuses() {
        assert_eq!(
            refusal_status(AccountFailure::EmailTaken),
            StatusCode::CONFLICT
        );
        assert_eq!(
            refusal_status(AccountFailure::ReauthRequired),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            refusal_status(AccountFailure::Overloaded),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
