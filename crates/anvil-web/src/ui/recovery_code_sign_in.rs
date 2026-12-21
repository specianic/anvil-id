//! Recovery-code sign-in for users who sign in with passkeys only ("Lost your passkey?",
//! `anvil_core::policy::recovery_codes`).
//!
//! | Route | |
//! |---|---|
//! | `POST /ui/login/recovery-code/start?flow=` | the "Lost your passkey? Use a recovery code" button of the sign-in page: the recovery-code form |
//! | `POST /ui/login/recovery-code?flow=` | `identifier`, `recovery_code` (plus the CAPTCHA response when the gate asks for one) |
//! | `GET  /ui/login/recovery-code?flow=` | the form again after a refused code (Post/Redirect/Get); without the flow cookie 303 to the sign-in page |
//!
//! Every route answers 404 unless the tenant setting `passkey_recovery_codes` is on (the core
//! refuses both inputs as well). Every POST must carry the flow cookie and the CSRF token (else
//! the `csrf` page, 403) and is behind the Fetch-Metadata layer. Works without JavaScript.
//!
//! # Limiter
//!
//! Through the one limiter, driven by [`super::flow_driver`] ([`Throttle::RecoveryCode`]): the
//! same keys as a password for the typed address (strict: address and client IP, progressive
//! lock; loose: the address alone, CAPTCHA or delay), so guessing codes and guessing passwords
//! share one budget per address. A lock shows this form again with the wait.
//!
//! # Enumeration
//!
//! Unknown address, blocked account, an account that is not passkey-only, no codes left, a wrong
//! or used code: the same form with the one message `login.recovery_code_invalid`, the same
//! status (Post/Redirect/Get) and the same limiter count.
//!
//! # After the sign-in
//!
//! The session is single factor (`amr = [otp]`, password ACR). The answer is 303 to the account
//! security page with `?notice=recovery_code_sign_in`, which asks the user to add a new passkey
//! (the page shows the codes left). The authorization request is not resumed from here: the
//! user first restores a passkey, and the app's next sign-in reuses the session (an app that
//! needs multi-factor authentication then asks for the new passkey). When the request's client
//! is a static client with a home, the security page offers "Back to app" (`client_id`).

use anvil_core::flow::engine::FlowInput;
use anvil_core::service::flow::{AuthAttempt, FlowOutcome};
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum_extra::extract::cookie::CookieJar;
use secrecy::ExposeSecret as _;

use super::flow_driver::{self, CaptchaAnswer, DriveOutcome, FlowBinding, Throttle};
use super::login::{
    Extras, UiForm, UiQuery, csrf_page, drive_response, outcome_response_with, rejected_form,
    show_step, sign_in_gate_page,
};
use super::nav::{NavContext, UiPage};
use crate::client_ip::ClientIp;
use crate::errors::error_page_in;
use crate::i18n::{Locale, RequestLocale, carry_ui_locales};
use crate::request_context::AuditContext;
use crate::state::AppState;
use crate::tenant::ResolvedTenant;

/// Path (under `{issuer}/ui/`) of the recovery-code form.
pub(super) const PATH: &str = "login/recovery-code";

/// The `notice` value of the account security page after a recovery-code sign-in.
pub(crate) const NOTICE: &str = "recovery_code_sign_in";

/// Recovery-code sign-in routes, behind the Fetch-Metadata layer.
pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/ui/login/recovery-code", get(show).post(submit))
        .route("/ui/login/recovery-code/start", post(start))
}

fn enabled(tenant: &ResolvedTenant) -> bool {
    tenant.tenant.settings.passkey_recovery_codes
}

fn not_found(state: &AppState, tenant: &ResolvedTenant, loc: &Locale) -> Response {
    error_page_in(
        state,
        Some(tenant),
        loc,
        StatusCode::NOT_FOUND,
        "not_found",
        "",
    )
}

/// `GET /ui/login/recovery-code?flow=`: the form again after a refused code (Post/Redirect/Get,
/// [`show_step`]). Without the flow cookie (or another flow, an expired one, another step): 303 to
/// the sign-in page with no form state.
async fn show(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    headers: HeaderMap,
    jar: CookieJar,
    Query(q): Query<UiQuery>,
) -> Response {
    if !enabled(&tenant) {
        return not_found(&state, &tenant, &locale.0);
    }
    if let Some(flow) = q.flow_id()
        && let Some(resp) =
            show_step(&state, &tenant, locale.clone(), &headers, &jar, flow, PATH).await
    {
        return resp;
    }
    let location = NavContext::none().url(&tenant, &locale.0, UiPage::Login);
    (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response()
}

/// `POST /ui/login/recovery-code/start?flow=`: the recovery-code form of this sign-in. Looks
/// nothing up and records nothing.
async fn start(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    RequestLocale(loc, _): RequestLocale,
    AuditContext(ctx): AuditContext,
    jar: CookieJar,
    Query(q): Query<UiQuery>,
    form: Result<Form<UiForm>, FormRejection>,
) -> Response {
    if !enabled(&tenant) {
        return not_found(&state, &tenant, &loc);
    }
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &loc, &e),
    };
    let (Some(flow_id), Some(csrf)) = (q.flow_id(), form.csrf_token.as_deref()) else {
        return csrf_page(&state, Some(&tenant), &loc);
    };
    let nav = NavContext::from_flow(&state, &tenant, flow_id).await;
    let binding = FlowBinding::Cookie { jar: &jar, csrf };
    let outcome = flow_driver::submit(
        &state,
        &tenant,
        &ctx,
        flow_id,
        binding,
        Throttle::None,
        FlowInput::RecoveryCodeStart,
    )
    .await;
    drive_response(
        &state,
        &tenant,
        &loc,
        &nav,
        outcome,
        &Extras::default(),
        None,
    )
    .await
}

/// `POST /ui/login/recovery-code?flow=`: the email and a recovery code, behind the brute-force
/// gate (module docs).
#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn submit(
    State(state): State<AppState>,
    tenant: ResolvedTenant,
    RequestLocale(loc, _): RequestLocale,
    ClientIp(ip): ClientIp,
    AuditContext(ctx): AuditContext,
    jar: CookieJar,
    Query(q): Query<UiQuery>,
    form: Result<Form<UiForm>, FormRejection>,
) -> Response {
    if !enabled(&tenant) {
        return not_found(&state, &tenant, &loc);
    }
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return rejected_form(&state, Some(&tenant), &loc, &e),
    };
    let (Some(flow_id), Some(csrf)) = (q.flow_id(), form.csrf_token.as_deref()) else {
        return csrf_page(&state, Some(&tenant), &loc);
    };
    let identifier = form.identifier.clone().unwrap_or_default();
    let throttle = Throttle::RecoveryCode {
        identifier: &identifier,
        ip,
        captcha: CaptchaAnswer {
            turnstile: form.turnstile_response.as_deref(),
            hcaptcha: form.hcaptcha_response.as_deref(),
        },
    };
    let input = FlowInput::RecoveryCodeSignIn {
        identifier: identifier.clone(),
        code: form.recovery_code.clone().unwrap_or_default(),
    };
    // Read before the flow runs: a sign-in deletes the flow and its request link.
    let nav = NavContext::from_flow(&state, &tenant, flow_id).await;
    let binding = FlowBinding::Cookie { jar: &jar, csrf };
    let outcome =
        flow_driver::submit(&state, &tenant, &ctx, flow_id, binding, throttle, input).await;
    match outcome {
        DriveOutcome::Flow {
            outcome: FlowOutcome::SignedIn { cookie, .. },
            attempt: Some(AuthAttempt::RecoveryCodeSignInSucceeded { .. }),
            ..
        } => {
            state.wake_logout_worker();
            let cookies = state.cookies();
            let jar = CookieJar::new()
                .add(cookies.clear_flow(&tenant.tenant))
                .add(cookies.session_cookie(&tenant.tenant, cookie.token.expose_secret()));
            let location = security_notice_url(&tenant, &loc, &nav);
            (StatusCode::SEE_OTHER, jar, [(header::LOCATION, location)]).into_response()
        }
        DriveOutcome::Flow {
            outcome, captcha, ..
        } => {
            let extras = Extras {
                captcha: tenant.tenant.settings.captcha.as_ref().filter(|_| captcha),
                ..Extras::default()
            };
            outcome_response_with(&state, &tenant, &loc, &nav, outcome, &extras).await
        }
        other => sign_in_gate_page(&state, &tenant, &loc, &nav, other).await,
    }
}

/// The account security page with the recovery-code notice, carrying the request's `client_id`
/// (the page resolves it to "Back to app" only for a static client with a home, never echoing
/// anything else) and an explicit `ui_locales`.
fn security_notice_url(tenant: &ResolvedTenant, loc: &Locale, nav: &NavContext) -> String {
    let mut path = format!("/ui/account/security?notice={NOTICE}");
    if let Some(request) = nav.request() {
        let encoded: String =
            url::form_urlencoded::byte_serialize(request.client_id.as_bytes()).collect();
        path.push_str("&client_id=");
        path.push_str(&encoded);
    }
    carry_ui_locales(&tenant.ui_url(&path), loc)
}
