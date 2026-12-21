//! A new verification email from the account pages: the way out for a user whose verification
//! link expired or never arrived.
//!
//! The email is the one registration and just-in-time upstream registration send
//! ([`self_service_email`], kind `Verification`: 24 hours, link `{ui_base}/verification?token=…`,
//! sealed payload), stored with its token in one storage call
//! (`UserRepo::issue_self_service_token`). Earlier verification links stay valid until they
//! expire; whichever is used first verifies the address.
//!
//! The submission is bound to a settings flow like every account change (flow cookie + CSRF
//! token, the flow belongs to the session's user); no recent sign-in is needed (it only sends to
//! the account's own current address). A verified address gets nothing and nothing is audited. A
//! send is audited `verification_email_sent` (actor and target the user; never the token). The
//! web layer counts each send against the one rate limiter before calling this.

use super::{AccountError, AccountService, SettingsBinding};
use crate::error::CoreError;
use crate::model::{
    AuditAction, AuditActor, AuditDetails, AuditOutcome, BrowserSession, SelfServiceKind,
    UserStatus,
};
use crate::service::flow::{FlowContext, self_service_email};

/// What a resend did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationResend {
    /// A new verification email was enqueued for the account's current address.
    Sent,
    /// The address is already verified: nothing was sent.
    AlreadyVerified,
}

impl AccountService {
    /// Sends the session's user a new verification email (module docs). `cx` names the tenant,
    /// its UI base (the link) and the request context (the audit event).
    pub async fn resend_verification(
        &self,
        cx: &FlowContext<'_>,
        session: &BrowserSession,
        binding: &SettingsBinding<'_>,
    ) -> Result<VerificationResend, AccountError> {
        let tenant = cx.tenant.id;
        self.open_with(tenant, session, binding, false).await?;
        let user = self.user(tenant, session.user_id).await?;
        if user.status != UserStatus::Active {
            return Err(CoreError::Forbidden.into());
        }
        if user.email_verified {
            return Ok(VerificationResend::AlreadyVerified);
        }
        let (token, mail) = self_service_email(
            &self.kek,
            cx,
            SelfServiceKind::Verification,
            user.id,
            &user.email,
            self.clock.now(),
        )?;
        self.storage
            .users()
            .issue_self_service_token(tenant, &token, Some(&mail))
            .await?;
        self.audit()
            .record(
                tenant,
                AuditActor::user(user.id),
                AuditAction::VerificationEmailSent,
                Some(user.id.to_string()),
                AuditOutcome::Success,
                cx.ctx,
                AuditDetails::empty(),
            )
            .await?;
        Ok(VerificationResend::Sent)
    }
}
