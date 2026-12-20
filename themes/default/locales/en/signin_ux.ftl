## AnvilID page catalog: English (en), sign-in side of the end-user pages (plan 09.3-15).

# The name of this catalog's language, in the language itself (language switcher). A locale an
# operator adds should define it; without it the switcher shows the language tag.
language-name = English

## Page frame (base.html)
# The system tenant's name on end-user pages while it keeps its default display name "System".
signin_ux-system_tenant = AnvilID console
# Accessible name of the language switcher (#language-switcher).
signin_ux-languages = Language
# Below the sign-in heading when an application asked for the sign-in. $app: its name.
signin_ux-continue_to = to continue to { $app }
# Divider before the passkey option of the sign-in page.
signin_ux-or = or

## Signed-in page (message.html, login.signed_in)
signin_ux-heading_signed_in = You're signed in
# $email: the signed-in address; $tenant: the tenant's name.
signin_ux-signed_in_as = Signed in as { $email } at { $tenant }.
signin_ux-manage_account = Manage your account

## Sign-out confirmation (logout_confirm.html). $email: the account being signed out.
signin_ux-logout_heading_account = Sign out { $email }?

## Password rule on registration and password reset. $min: PasswordPolicy.min_len.
password-min_length = Use at least { $min } characters.
