//! The pending email change on the account email page: what is pending, sending the link again,
//! and cancelling it.
//!
//! A pending change is the user's newest unconsumed, unexpired `EmailChange` self-service token
//! ([`crate::ports::UserRepo::pending_email_change`]); the token record already holds the new
//! address and its issue time, so no other state exists. One change is pending at a time
//! ([`AccountService::request_email_change`] withdraws earlier links).
//!
//! - **Resend** is a new request for the pending address: same checks (binding, recent sign-in),
//!   a new link, the earlier one withdrawn, audited `email_change_requested` again.
//! - **Cancel** withdraws every pending email-change link of the user
//!   ([`crate::ports::UserRepo::withdraw_self_service_tokens`]): the emailed link then fails like
//!   a used one. It needs the binding but no recent sign-in (it only stops a change). Audited
//!   `email_change_cancelled` when a link was withdrawn.

use super::{AccountError, AccountFailure, AccountService, SettingsBinding};
use crate::error::CoreError;
use crate::model::{
    AuditAction, AuditActor, AuditDetails, AuditOutcome, BrowserSession, PendingEmailChange,
    RequestContext, SelfServiceKind, Tenant,
};

impl AccountService {
    /// The session user's pending email change, if any.
    pub async fn pending_email_change(
        &self,
        tenant: &Tenant,
        session: &BrowserSession,
    ) -> Result<Option<PendingEmailChange>, CoreError> {
        if session.tenant_id != tenant.id {
            return Err(CoreError::Forbidden);
        }
        Ok(self
            .storage
            .users()
            .pending_email_change(tenant.id, session.user_id, self.clock.now())
            .await?)
    }

    /// Sends the confirmation link for the pending change again (module docs).
    /// [`AccountFailure::EmailChangeNotPending`] when nothing is pending.
    pub async fn resend_email_change(
        &self,
        tenant: &Tenant,
        session: &BrowserSession,
        binding: &SettingsBinding<'_>,
        confirm_url: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        self.open(tenant.id, session, binding).await?;
        let Some(pending) = self.pending_email_change(tenant, session).await? else {
            return Err(AccountFailure::EmailChangeNotPending.into());
        };
        self.request_email_change(tenant, session, binding, &pending.email, confirm_url, ctx)
            .await
    }

    /// Cancels the pending change: its link stops working (module docs). Returns whether a
    /// change was pending.
    pub async fn cancel_email_change(
        &self,
        tenant: &Tenant,
        session: &BrowserSession,
        binding: &SettingsBinding<'_>,
        ctx: &RequestContext,
    ) -> Result<bool, AccountError> {
        self.open_with(tenant.id, session, binding, false).await?;
        let withdrawn = self
            .storage
            .users()
            .withdraw_self_service_tokens(
                tenant.id,
                session.user_id,
                SelfServiceKind::EmailChange,
                self.clock.now(),
            )
            .await?;
        if withdrawn > 0 {
            self.audit()
                .record(
                    tenant.id,
                    AuditActor::user(session.user_id),
                    AuditAction::EmailChangeCancelled,
                    Some(session.user_id.to_string()),
                    AuditOutcome::Success,
                    ctx,
                    AuditDetails::empty(),
                )
                .await?;
        }
        Ok(withdrawn > 0)
    }
}
