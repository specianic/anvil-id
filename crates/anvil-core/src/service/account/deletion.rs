//! Self-service account deletion from the account pages.
//!
//! The tenant switch [`TenantSettings::allow_account_deletion`](crate::model::TenantSettings)
//! (default on) decides whether the feature exists: when it is off every submission is
//! `CoreError::NotFound`, before anything else is looked at. Otherwise the submission is checked
//! like every credential change: flow cookie and CSRF token, a flow owned by the session's user
//! and a sign-in within the last 15 minutes ([`AccountFailure::ReauthRequired`]).
//!
//! The deletion itself is [`UserService::delete`], the one used by the admin API: the repository
//! removes credentials, sessions, tokens and memberships, revokes the token families and enqueues
//! the back-channel logouts; the `user_deleted` audit event (here with the user as actor) drives
//! the `user.deleted` webhook. Its invariants apply unchanged: the last active administrator of
//! the system tenant cannot delete their account ([`AccountFailure::LastAdministrator`]).

use super::{AccountError, AccountFailure, AccountService, SettingsBinding};
use crate::error::CoreError;
use crate::model::{AuditActor, BrowserSession, RequestContext, Tenant};
use crate::service::role::guard_user_removal;
use crate::service::user::UserService;

impl AccountService {
    /// Checks a deletion submission without changing anything (the confirmation step): the
    /// tenant switch (`NotFound` when off), the binding, the recent sign-in and the
    /// last-administrator rule.
    pub async fn check_deletion(
        &self,
        tenant: &Tenant,
        session: &BrowserSession,
        binding: &SettingsBinding<'_>,
    ) -> Result<(), AccountError> {
        if !tenant.settings.allow_account_deletion {
            return Err(CoreError::NotFound.into());
        }
        self.open(tenant.id, session, binding).await?;
        guard_user_removal(self.storage.as_ref(), tenant.id, session.user_id)
            .await
            .map_err(last_admin)
    }

    /// Deletes the session's user through [`UserService::delete`] (audited `user_deleted` with
    /// the user as actor), after the checks of [`Self::check_deletion`].
    pub async fn delete_account(
        &self,
        tenant: &Tenant,
        session: &BrowserSession,
        binding: &SettingsBinding<'_>,
        users: &UserService,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        self.check_deletion(tenant, session, binding).await?;
        users
            .delete(
                tenant.id,
                session.user_id,
                AuditActor::user(session.user_id),
                ctx,
            )
            .await
            .map_err(last_admin)
    }
}

/// `LastAdministrator` is a refusal shown on the page; every other error stays a core error.
fn last_admin(e: CoreError) -> AccountError {
    match e {
        CoreError::LastAdministrator => AccountFailure::LastAdministrator.into(),
        e => e.into(),
    }
}
