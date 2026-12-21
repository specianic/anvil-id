//! Who may hold recovery codes, and what they are good for.
//!
//! Recovery codes back up a factor the user can lose:
//!
//! - **The authenticator app (TOTP).** Enrolling TOTP creates a set; removing TOTP deletes it. A
//!   code is accepted only as a second factor, in place of a TOTP code
//!   (`flow::login::SecondFactorMethods::recovery`, which requires TOTP).
//! - **The passkey of a passkey-only user** ([`backs_up_passkey`]): a user without a password
//!   and without TOTP who has at least one passkey, in a tenant with the setting
//!   `passkey_recovery_codes` on (the default). Such a user may create a set on the account
//!   security page, and a code signs them in on its own when the passkey is lost
//!   ("Lost your passkey?"). That sign-in is **single factor**: `amr = [otp]` with the password
//!   ACR, never `mfa`, and it never satisfies a second-factor or step-up requirement. The codes
//!   are never offered as a second factor for this user.
//!
//! Removing the user's last passkey while no TOTP is enrolled deletes the codes in the same
//! storage transaction (`ports::UserRepo::delete_passkey_unless_last`,
//! `ports::UserRepo::delete_credential`): codes never outlive the factor they back up. Turning
//! the tenant setting off keeps stored codes but refuses creating them and signing in with them;
//! turning it on again makes them usable again.

/// Whether recovery codes back up the passkey of this user: the tenant allows it
/// (`passkey_recovery_codes`), the user has no password, no TOTP and at least one passkey. The one
/// rule the account page, the code generation and the recovery-code sign-in use.
pub fn backs_up_passkey(
    tenant_allows: bool,
    has_password: bool,
    has_totp: bool,
    has_passkey: bool,
) -> bool {
    tenant_allows && !has_password && !has_totp && has_passkey
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_passkey_only_users_in_an_allowing_tenant() {
        assert!(backs_up_passkey(true, false, false, true));
        // The tenant switch is off.
        assert!(!backs_up_passkey(false, false, false, true));
        // A password is the way back in (and a code alone must never bypass it).
        assert!(!backs_up_passkey(true, true, false, true));
        // TOTP users have their own set, usable as a second factor only.
        assert!(!backs_up_passkey(true, false, true, true));
        // Nothing to back up.
        assert!(!backs_up_passkey(true, false, false, false));
    }
}
