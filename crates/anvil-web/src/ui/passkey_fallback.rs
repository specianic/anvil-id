//! Sign-in without the passkey ("Lost your passkey?"): a code from the authenticator app of a
//! user without a password (`anvil_core::policy::authenticator_sign_in`) or a recovery code of a
//! user who signs in with passkeys only (`anvil_core::policy::recovery_codes`).
//!
//! | Route | |
//! |---|---|
//! | `POST /ui/login/authenticator-code/start?flow=` | the authenticator-app form |
//! | `POST /ui/login/authenticator-code?flow=` | `identifier`, `code` (plus the CAPTCHA response when the gate asks for one) |
//! | `GET  /ui/login/authenticator-code?flow=` | the form again after a refused code (Post/Redirect/Get); without the flow cookie 303 to the sign-in page |
//! | `POST /ui/login/recovery-code/start?flow=` | the recovery-code form |
//! | `POST /ui/login/recovery-code?flow=` | `identifier`, `recovery_code` (plus the CAPTCHA response) |
//! | `GET  /ui/login/recovery-code?flow=` | as for the authenticator-app form |
//!
//! The "Lost your passkey?" button of the sign-in and email-first pages (form
//! `login-recovery-code-start`) posts to the start of the first fallback the tenant offers
//! ([`first_start_url`]: the authenticator app, else the recovery code), and each fallback's page
//! offers the other one when it is on (the typed address is kept). Both fallbacks are one
//! implementation: these handlers take the fallback from the route ([`Extension`]), the core runs
//! one step shape (`flow::login`, [`PasskeyFallback`]) and one effect
//! (`FlowService::sign_in_without_passkey`).
//!
//! A fallback's routes answer 404 unless its tenant setting is on (`authenticator_sign_in`,
//! `passkey_recovery_codes`; the core refuses both inputs as well). Every POST must carry the
//! flow cookie and the CSRF token (else the `csrf` page, 403) and is behind the Fetch-Metadata
//! layer. Works without JavaScript.
//!
//! # Limiter
//!
//! Through the one limiter, driven by [`super::flow_driver`] ([`Throttle::PasskeyFallback`]):
//! the same keys as a password for the typed address (strict: address and client IP, progressive
//! lock; loose: the address alone, CAPTCHA or delay), so guessing authenticator codes, recovery
//! codes and passwords share one budget per address. A lock shows the fallback's form again with
//! the wait.
//!
//! # Enumeration
//!
//! Unknown address, blocked account, an account of another kind (a password, no authenticator
//! app, not passkey-only), no codes left, a wrong or used code: the same form with the fallback's
//! one message (`login.authenticator_code_invalid`, `login.recovery_code_invalid`), the same
//! status (Post/Redirect/Get) and the same limiter count.
//!
//! # After the sign-in
//!
//! Both sessions are single factor (`amr = [otp]`, password ACR) and never multi-factor.
//!
//! - **Authenticator app:** a normal sign-in. The answer is the one every sign-in gets: the
//!   authorization request resumes (or the return target, or the signed-in page). The
//!   authorization endpoint applies the MFA policy to the session as to any single-factor
//!   session; a step-up then never takes a TOTP code
//!   (`anvil_core::policy::authenticator_sign_in::steps_up`).
//! - **Recovery code:** an emergency. The answer is 303 to the account security page with
//!   `?notice=recovery_code_sign_in`, which asks the user to add a new passkey (the page shows
//!   the codes left). The authorization request is not resumed from here: the user first restores
//!   a passkey, and the app's next sign-in reuses the session. When the request's client is a
//!   static client with a home, the security page offers "Back to app" (`client_id`).

use anvil_core::flow::engine::{FlowInput, PasskeyFallback};
use anvil_core::service::flow::{AuthAttempt, FlowOutcome};
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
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

/// The `notice` value of the account security page after a recovery-code sign-in.
pub(crate) const NOTICE: &str = "recovery_code_sign_in";

/// The routes of both fallbacks, behind the Fetch-Metadata layer. Each fallback's routes carry
/// it as an [`Extension`], so one set of handlers serves both.
pub(super) fn routes() -> Router<AppState> {
    PasskeyFallback::ALL
        .into_iter()
        .fold(Router::new(), |router, fallback| {
            let path = format!("/ui/{}", fallback.path());
            router.merge(
                Router::new()
                    .route(&path, get(show).post(submit))
                    .route(&format!("{path}/start"), post(start))
                    .layer(Extension(fallback)),
            )
        })
}

/// The start URL (`/ui/{path}/start?flow=`) of `fallback`, `ui_locales` carried.
pub(super) fn start_url(
    tenant: &ResolvedTenant,
    loc: &Locale,
    fallback: PasskeyFallback,
    flow: impl std::fmt::Display,
) -> String {
    carry_ui_locales(
        &tenant.ui_url(&format!("/ui/{}/start?flow={flow}", fallback.path())),
        loc,
    )
}

/// The "Lost your passkey?" button's target: the start of the first fallback in `offered`
/// ([`PasskeyFallback::ALL`] order), `None` when none is.
pub(super) fn first_start_url(
    tenant: &ResolvedTenant,
    loc: &Locale,
    offered: impl IntoIterator<Item = PasskeyFallback>,
    flow: impl std::fmt::Display,
) -> Option<String> {
    let offered: Vec<PasskeyFallback> = offered.into_iter().collect();
    PasskeyFallback::ALL
        .into_iter()
        .find(|f| offered.contains(f))
        .map(|f| start_url(tenant, loc, f, flow))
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

/// `GET /ui/login/{fallback}?flow=`: the form again after a refused code (Post/Redirect/Get,
/// [`show_step`]). Without the flow cookie (or another flow, an expired one, another step): 303 to
/// the sign-in page with no form state.
async fn show(
    State(state): State<AppState>,
    Extension(fallback): Extension<PasskeyFallback>,
    tenant: ResolvedTenant,
    locale: RequestLocale,
    headers: HeaderMap,
    jar: CookieJar,
    Query(q): Query<UiQuery>,
) -> Response {
    if !fallback.on_in(&tenant.tenant.settings) {
        return not_found(&state, &tenant, &locale.0);
    }
    if let Some(flow) = q.flow_id()
        && let Some(resp) = show_step(
            &state,
            &tenant,
            locale.clone(),
            &headers,
            &jar,
            flow,
            fallback.path(),
        )
        .await
    {
        return resp;
    }
    let location = NavContext::none().url(&tenant, &locale.0, UiPage::Login);
    (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response()
}

/// `POST /ui/login/{fallback}/start?flow=`: the fallback's form in this sign-in. Looks nothing
/// up and records nothing.
#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn start(
    State(state): State<AppState>,
    Extension(fallback): Extension<PasskeyFallback>,
    tenant: ResolvedTenant,
    RequestLocale(loc, _): RequestLocale,
    AuditContext(ctx): AuditContext,
    jar: CookieJar,
    Query(q): Query<UiQuery>,
    form: Result<Form<UiForm>, FormRejection>,
) -> Response {
    if !fallback.on_in(&tenant.tenant.settings) {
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
        FlowInput::PasskeyFallbackStart { fallback },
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

/// `POST /ui/login/{fallback}?flow=`: the email and a code, behind the brute-force gate (module
/// docs).
#[expect(
    clippy::too_many_arguments,
    reason = "axum handler: one argument per extractor"
)]
async fn submit(
    State(state): State<AppState>,
    Extension(fallback): Extension<PasskeyFallback>,
    tenant: ResolvedTenant,
    RequestLocale(loc, _): RequestLocale,
    ClientIp(ip): ClientIp,
    AuditContext(ctx): AuditContext,
    jar: CookieJar,
    Query(q): Query<UiQuery>,
    form: Result<Form<UiForm>, FormRejection>,
) -> Response {
    if !fallback.on_in(&tenant.tenant.settings) {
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
    let throttle = Throttle::PasskeyFallback {
        fallback,
        identifier: &identifier,
        ip,
        captcha: CaptchaAnswer {
            turnstile: form.turnstile_response.as_deref(),
            hcaptcha: form.hcaptcha_response.as_deref(),
        },
    };
    let code = match fallback {
        PasskeyFallback::AuthenticatorCode => form.code.clone(),
        PasskeyFallback::RecoveryCode => form.recovery_code.clone(),
    };
    let input = FlowInput::PasskeyFallbackSignIn {
        fallback,
        identifier: identifier.clone(),
        code: code.unwrap_or_default(),
    };
    // Read before the flow runs: a sign-in deletes the flow and its request link.
    let nav = NavContext::from_flow(&state, &tenant, flow_id).await;
    let binding = FlowBinding::Cookie { jar: &jar, csrf };
    let outcome =
        flow_driver::submit(&state, &tenant, &ctx, flow_id, binding, throttle, input).await;
    match outcome {
        // The recovery code is an emergency: to the security page to add a new passkey.
        DriveOutcome::Flow {
            outcome: FlowOutcome::SignedIn { cookie, .. },
            attempt:
                Some(AuthAttempt::PasskeyFallbackSucceeded {
                    fallback: PasskeyFallback::RecoveryCode,
                    ..
                }),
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
        // Every other outcome, the authenticator-app sign-in included, is answered like any
        // sign-in (resume the request, or show the refused form).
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
