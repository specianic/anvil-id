//! When an authenticator app (TOTP) signs a user in on its own.
//!
//! For a user with a password, TOTP is a second factor only: a code is accepted after the
//! password (or another primary method) and never stands in for it. A user **without** a password
//! who enrolled TOTP may sign in with their email address and a code from the app alone, in a
//! tenant with the setting `authenticator_sign_in` on (the default) ([`signs_in`]). This is the
//! other way back for a user who signs in with passkeys and lost theirs ("Lost your passkey?",
//! next to the recovery codes of `crate::policy::recovery_codes`).
//!
//! That sign-in is **single factor**: `amr = [otp]` with the password ACR, never `mfa`. Unlike
//! the recovery-code sign-in (an emergency that sends the user to add a new passkey), it is a
//! normal sign-in: the authorization request continues, and the MFA policy applies to the session
//! like to any single-factor session.
//!
//! Because the session's only method may have been a TOTP code, a TOTP code (or a recovery code,
//! which backs up the same app) is never the step-up factor of a one-time-code session of a user
//! without a password ([`steps_up`]): one device must not count as two factors. Such a session
//! is stepped up with a passkey.
//!
//! Where TOTP signs the user in, it also counts as a way to sign in for the last-sign-in-method
//! guard (`ports::SignInOptions`): removing the last passkey is allowed, and removing the TOTP
//! credential is refused when nothing else is left.

use crate::model::AMR_OTP;

/// Whether a code from the authenticator app signs this user in on its own: the tenant allows
/// it (`authenticator_sign_in`), the user has no password and has enrolled TOTP. The one rule the
/// sign-in, the account page and the last-sign-in-method guard follow.
pub fn signs_in(tenant_allows: bool, has_password: bool, has_totp: bool) -> bool {
    tenant_allows && !has_password && has_totp
}

/// Whether a TOTP code (or a recovery code) may step up a session with `session_amr` of a user
/// with (`has_password`) or without a password. Refused for a session whose only method is a
/// one-time code (`[otp]`) of a user without a password: it may have been a TOTP sign-in
/// ([`signs_in`]), and the same app must not supply the second factor too. Every other session
/// may be stepped up with TOTP.
pub fn steps_up(session_amr: &[String], has_password: bool) -> bool {
    has_password || !matches!(session_amr, [only] if only == AMR_OTP)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_passwordless_users_with_totp_in_an_allowing_tenant() {
        assert!(signs_in(true, false, true));
        // The tenant switch is off.
        assert!(!signs_in(false, false, true));
        // A TOTP code never stands in for a password.
        assert!(!signs_in(true, true, true));
        // Nothing to sign in with.
        assert!(!signs_in(true, false, false));
    }

    #[test]
    fn a_one_time_code_session_without_a_password_is_not_stepped_up_with_totp() {
        let amr = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        // A TOTP (or email-code, indistinguishable) sign-in of a passwordless user.
        assert!(!steps_up(&amr(&["otp"]), false));
        // A user with a password signed in with an email code: TOTP is a real second factor.
        assert!(steps_up(&amr(&["otp"]), true));
        // Other primary methods.
        for primary in [&["pwd"][..], &["fed"], &["hwk", "user"]] {
            assert!(steps_up(&amr(primary), false), "{primary:?}");
        }
    }
}
