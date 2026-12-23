## AnvilID page catalog: English (en), account overview and wayfinding (plan 09.3-13).

## Page title and navigation entry (account_overview.html, account_base.html)
title-account_overview = Your account
account_nav-overview = Overview
# Account header link to the installation's admin console (system tenant only).
account_header-console = Back to console

## Overview page
account_overview-identity_heading = Personal info
account_overview-no_name = No name set
account_overview-email_verified = Verified
account_overview-email_unverified = Not verified
account_overview-edit_profile = Edit your profile
account_overview-security_heading = 2-step verification
account_overview-two_step_on = On
account_overview-two_step_off = Off
# $count: number of passkeys.
account_overview-passkeys = { $count ->
        [one] 1 passkey
       *[other] { $count } passkeys
    }
account_overview-totp_on = Authenticator app set up
account_overview-totp_off = No authenticator app
# $count: unused recovery codes.
account_overview-recovery_codes = { $count ->
        [one] 1 recovery code left
       *[other] { $count } recovery codes left
    }
account_overview-manage_security = Manage how you sign in
account_overview-sessions_heading = Sessions
# $count: active sessions of the user, this one included.
account_overview-sessions_count = { $count ->
        [one] 1 active session
       *[other] { $count } active sessions
    }
account_overview-manage_sessions = See where you are signed in
account_overview-sections_heading = All settings

## Security page (account_security.html): status line, method rows
security-two_step_label = 2-step verification:
security-status_on = On
security-status_not_set_up = Not set up
security-passkeys_intro = A passkey signs you in with your fingerprint, face or screen lock instead of a password, and it only works on this site.
security-passkey_new = New
security-totp_intro = An authenticator app on your phone gives you a one-time code at sign-in.
security-recovery_codes_heading = Recovery codes
security-recovery_codes_intro = Each code signs you in once if you lose your authenticator app. Keep them somewhere safe.

## 09.3-18: the 2-step set-up action, the console-administrator warning, the passkey name hint
security-two_step_cta = Set up 2-step verification
security-two_step_warning = Console administrators should turn on 2-step verification.
security-passkey_name_hint = Helps you tell your passkeys apart, e.g. Work laptop.
security-passkey_added_named = Passkey “{ $label }” added.
security-passkey_name_new = Name for the new passkey
security-rename = Rename
security-rename_label = New name for passkey { $label }
security-rename_save = Save name

# Recovery codes of a passkey-only user (1.5).
security-passkey_recovery_codes_intro = Each code signs you in once if you lose your passkey. Keep them somewhere safe.
security-create_recovery_codes = Create recovery codes
recovery_codes-help_passkey = If you lose your passkey, each code lets you sign in once. Store them somewhere safe: they are shown only now.
account-signed_in_with_recovery_code = You signed in with a recovery code. Add a new passkey now so you can sign in without one. Each code works only once.
account-recovery_codes_created = Recovery codes created.

# Ways to sign in (1.6).
security-ways_heading = Ways to sign in
security-ways_intro = You can sign in to this account with:
security-way_password = Your password
security-way_passkey = A passkey
security-way_authenticator = A code from your authenticator app
security-way_recovery_codes = A recovery code, if you lose your passkey
security-way_email_code = A sign-in code sent to your email
security-way_magic_link = A sign-in link sent to your email
security-way_linked_account = An account you linked
security-ways_single = This is your only way to sign in. Add another one below, so you can still get in if you lose it.
security-totp_intro_sign_in = An authenticator app on your phone gives you a one-time code. As you have no password, a code from the app also signs you in when you cannot use your passkey.
