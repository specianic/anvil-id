//! The development mailbox (DX-04): the read side of [`anvil_mail::DevMailbox`].
//!
//! Tenant-relative routes, merged into the tenant router by [`crate::router`] only when
//! [`crate::AppConfig::dev_mailbox`] is set (the binary sets it only with `dev_mailbox` on, which
//! its configuration refuses outside development URLs). Without it none of these paths exist
//! and they answer the normal 404.
//!
//! - `GET /dev/mailbox[?to=]`: a server-rendered page (text parts only, links as escaped
//!   anchors, a warning banner, reloads every 5 seconds), under the standard CSP.
//! - `GET /dev/mailbox/api/messages[?to=]`: `{"messages": [...]}`, newest first.
//! - `GET /dev/mailbox/api/messages/latest[?to=]`: the newest message, or a 404 problem.
//! - `DELETE /dev/mailbox/api/messages`: removes the tenant's messages (`{"deleted": n}`).
//!   API clients only: the page has no form for it.
//!
//! Every route reads only the resolved tenant's mail. Responses are `Cache-Control: no-store`
//! (they carry sign-in codes and links).

use std::sync::Arc;

use anvil_core::error::CoreError;
use anvil_mail::{CapturedMail, DevMailbox};
use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;

use crate::errors::{self, ErrorPage, problem_json};
use crate::i18n::RequestLocale;
use crate::render::PageContext;
use crate::state::AppState;
use crate::tenant::ResolvedTenant;

/// Title (and heading) of the mailbox page.
const TITLE: &str = "dev_mailbox.title";

/// The routes of this module (tenant-relative paths).
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/dev/mailbox", get(page))
        .route(
            "/dev/mailbox/api/messages",
            get(list_messages).delete(clear_messages),
        )
        .route("/dev/mailbox/api/messages/latest", get(latest_message))
}

/// `?to=`: recipient filter (bare address, case-insensitive). Empty means no filter.
#[derive(Debug, Default, Deserialize)]
struct ToFilter {
    to: Option<String>,
}

impl ToFilter {
    fn get(&self) -> Option<&str> {
        self.to.as_deref().map(str::trim).filter(|s| !s.is_empty())
    }
}

/// One message in the JSON API.
#[derive(Debug, Serialize)]
struct MessageDto {
    id: u64,
    /// RFC 3339.
    received_at: String,
    to: String,
    subject: String,
    template: Option<String>,
    text: String,
    links: Vec<String>,
    codes: Vec<String>,
}

impl From<CapturedMail> for MessageDto {
    fn from(m: CapturedMail) -> Self {
        Self {
            id: m.id,
            received_at: m.received_at.format(&Rfc3339).unwrap_or_default(),
            to: m.to,
            subject: m.subject,
            template: m.template,
            text: m.text,
            links: m.links,
            codes: m.codes,
        }
    }
}

#[derive(Debug, Serialize)]
struct MessagesDto {
    messages: Vec<MessageDto>,
}

#[derive(Debug, Serialize)]
struct DeletedDto {
    deleted: usize,
}

fn no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// The configured mailbox and the resolved tenant, for the JSON API. `None` answers a 404 problem
/// (defensive: the routes are merged only when the mailbox is configured).
fn api_context(
    state: &AppState,
    tenant: Option<ResolvedTenant>,
) -> Option<(Arc<DevMailbox>, ResolvedTenant)> {
    Some((state.config().dev_mailbox.clone()?, tenant?))
}

/// `GET /dev/mailbox/api/messages[?to=]`.
async fn list_messages(
    State(state): State<AppState>,
    tenant: Option<ResolvedTenant>,
    Query(filter): Query<ToFilter>,
) -> Response {
    let (mailbox, tenant) = match api_context(&state, tenant) {
        Some(c) => c,
        None => return problem_json(&CoreError::NotFound),
    };
    let messages = mailbox
        .messages(tenant.tenant.id, filter.get())
        .into_iter()
        .map(MessageDto::from)
        .collect();
    no_store(Json(MessagesDto { messages }).into_response())
}

/// `GET /dev/mailbox/api/messages/latest[?to=]`: without `to`, the tenant's newest message.
async fn latest_message(
    State(state): State<AppState>,
    tenant: Option<ResolvedTenant>,
    Query(filter): Query<ToFilter>,
) -> Response {
    let (mailbox, tenant) = match api_context(&state, tenant) {
        Some(c) => c,
        None => return problem_json(&CoreError::NotFound),
    };
    let latest = match filter.get() {
        Some(to) => mailbox.latest(tenant.tenant.id, to),
        None => mailbox.messages(tenant.tenant.id, None).into_iter().next(),
    };
    match latest {
        Some(m) => no_store(Json(MessageDto::from(m)).into_response()),
        None => problem_json(&CoreError::NotFound),
    }
}

/// `DELETE /dev/mailbox/api/messages`.
async fn clear_messages(State(state): State<AppState>, tenant: Option<ResolvedTenant>) -> Response {
    let (mailbox, tenant) = match api_context(&state, tenant) {
        Some(c) => c,
        None => return problem_json(&CoreError::NotFound),
    };
    let deleted = mailbox.clear(tenant.tenant.id);
    no_store(Json(DeletedDto { deleted }).into_response())
}

/// One message on the page. Only `http(s)` links become anchors.
#[derive(Debug, Serialize)]
struct MessageView {
    id: u64,
    received_at: String,
    received_at_iso: String,
    to: String,
    subject: String,
    template: Option<String>,
    text: String,
    links: Vec<String>,
    codes: Vec<String>,
}

fn is_http_link(link: &str) -> bool {
    let lower = link.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

impl From<CapturedMail> for MessageView {
    fn from(m: CapturedMail) -> Self {
        let iso = m.received_at.format(&Rfc3339).unwrap_or_default();
        let utc = m.received_at.to_offset(time::UtcOffset::UTC);
        let shown = format!(
            "{} {:02}:{:02}:{:02} UTC",
            utc.date(),
            utc.hour(),
            utc.minute(),
            utc.second()
        );
        Self {
            id: m.id,
            received_at: shown,
            received_at_iso: iso,
            to: m.to,
            subject: m.subject,
            template: m.template,
            text: m.text,
            links: m.links.into_iter().filter(|l| is_http_link(l)).collect(),
            codes: m.codes,
        }
    }
}

/// `GET /dev/mailbox[?to=]`.
async fn page(
    State(state): State<AppState>,
    tenant: Option<ResolvedTenant>,
    RequestLocale(loc, _): RequestLocale,
    jar: CookieJar,
    Query(filter): Query<ToFilter>,
) -> Response {
    let (Some(mailbox), Some(tenant)) = (state.config().dev_mailbox.clone(), tenant.clone()) else {
        return errors::error_page_for(
            &state,
            tenant.as_ref(),
            &loc,
            &jar,
            ErrorPage {
                status: StatusCode::NOT_FOUND,
                error_key: "not_found",
                detail: "",
            },
        )
        .await;
    };
    let messages: Vec<MessageView> = mailbox
        .messages(tenant.tenant.id, filter.get())
        .into_iter()
        .map(MessageView::from)
        .collect();
    let page = PageContext::for_tenant(&state, &tenant, &loc, TITLE);
    let ctx = minijinja::context! {
        page => page.into_value(),
        messages => minijinja::Value::from(minijinja::value::Serde(messages)),
        filter_to => filter.get().unwrap_or_default(),
        action => format!("{}/dev/mailbox", tenant.base_path()),
        capacity => mailbox.capacity(),
    };
    let resp = match state.renderer().page("dev_mailbox.html", ctx) {
        Ok(html) => (StatusCode::OK, html).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "rendering the dev mailbox page failed");
            errors::core_error_page_in(
                &state,
                Some(&tenant),
                &loc,
                &CoreError::Internal("render".into()),
            )
        }
    };
    no_store(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_http_links_become_anchors() {
        assert!(is_http_link("https://op.test/x"));
        assert!(is_http_link("HTTP://localhost:8080/ui"));
        assert!(!is_http_link("javascript:alert(1)"));
        assert!(!is_http_link("/ui/login"));
        assert!(!is_http_link("data:text/html,x"));
    }

    #[test]
    fn empty_filter_is_no_filter() {
        assert_eq!(ToFilter { to: None }.get(), None);
        assert_eq!(
            ToFilter {
                to: Some("  ".into())
            }
            .get(),
            None
        );
        assert_eq!(
            ToFilter {
                to: Some(" a@b.test ".into())
            }
            .get(),
            Some("a@b.test")
        );
    }
}
