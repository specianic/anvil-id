## AnvilID page catalog: German (de), account overview and wayfinding (plan 09.3-13).

## Page title and navigation entry (account_overview.html, account_base.html)
title-account_overview = Ihr Konto
account_nav-overview = Übersicht
# Account header link to the installation's admin console (system tenant only).
account_header-console = Zurück zur Konsole

## Overview page
account_overview-identity_heading = Persönliche Daten
account_overview-no_name = Kein Name angegeben
account_overview-email_verified = Bestätigt
account_overview-email_unverified = Nicht bestätigt
account_overview-edit_profile = Profil bearbeiten
account_overview-security_heading = Bestätigung in zwei Schritten
account_overview-two_step_on = An
account_overview-two_step_off = Aus
# $count: number of passkeys.
account_overview-passkeys = { $count ->
        [one] 1 Passkey
       *[other] { $count } Passkeys
    }
account_overview-totp_on = Authenticator-App eingerichtet
account_overview-totp_off = Keine Authenticator-App
# $count: unused recovery codes.
account_overview-recovery_codes = { $count ->
        [one] 1 Wiederherstellungscode übrig
       *[other] { $count } Wiederherstellungscodes übrig
    }
account_overview-manage_security = Anmeldemethoden verwalten
account_overview-sessions_heading = Sitzungen
# $count: active sessions of the user, this one included.
account_overview-sessions_count = { $count ->
        [one] 1 aktive Sitzung
       *[other] { $count } aktive Sitzungen
    }
account_overview-manage_sessions = Sehen, wo Sie angemeldet sind
account_overview-sections_heading = Alle Einstellungen

## Security page (account_security.html): status line, method rows
security-two_step_label = Bestätigung in zwei Schritten:
security-status_on = An
security-status_not_set_up = Nicht eingerichtet
security-passkeys_intro = Mit einem Passkey melden Sie sich per Fingerabdruck, Gesicht oder Displaysperre statt mit einem Passwort an, und er funktioniert nur auf dieser Website.
security-passkey_new = Neu
security-totp_intro = Eine Authenticator-App auf Ihrem Telefon liefert Ihnen bei der Anmeldung einen Einmalcode.
security-recovery_codes_heading = Wiederherstellungscodes
security-recovery_codes_intro = Jeder Code meldet Sie einmal an, falls Sie Ihre Authenticator-App verlieren. Bewahren Sie sie sicher auf.

## 09.3-18: the 2-step set-up action, the console-administrator warning, the passkey name hint
security-two_step_cta = Bestätigung in zwei Schritten einrichten
security-two_step_warning = Konsolen-Administratoren sollten die Bestätigung in zwei Schritten einschalten.
security-passkey_name_hint = Hilft Ihnen, Ihre Passkeys zu unterscheiden, z. B. Arbeitslaptop.
security-passkey_added_named = Passkey „{ $label }“ hinzugefügt.
security-passkey_name_new = Name des neuen Passkeys
security-rename = Umbenennen
security-rename_label = Neuer Name für Passkey { $label }
security-rename_save = Namen speichern

# Wiederherstellungscodes von Nutzern nur mit Passkey (1.5).
security-passkey_recovery_codes_intro = Jeder Code meldet Sie einmal an, falls Sie Ihren Passkey verlieren. Bewahren Sie sie sicher auf.
security-create_recovery_codes = Wiederherstellungscodes erstellen
recovery_codes-help_passkey = Falls Sie Ihren Passkey verlieren, können Sie sich mit jedem Code einmal anmelden. Bewahren Sie die Codes sicher auf: Sie werden nur jetzt angezeigt.
account-signed_in_with_recovery_code = Sie haben sich mit einem Wiederherstellungscode angemeldet. Fügen Sie jetzt einen neuen Passkey hinzu, damit Sie sich wieder ohne Code anmelden können. Jeder Code funktioniert nur einmal.
account-recovery_codes_created = Wiederherstellungscodes wurden erstellt.

# Anmeldemöglichkeiten (1.6).
security-ways_heading = So melden Sie sich an
security-ways_intro = Sie können sich bei diesem Konto so anmelden:
security-way_password = Mit Ihrem Passwort
security-way_passkey = Mit einem Passkey
security-way_authenticator = Mit einem Code aus Ihrer Authenticator-App
security-way_recovery_codes = Mit einem Wiederherstellungscode, falls Sie Ihren Passkey verlieren
security-way_email_code = Mit einem Anmeldecode per E-Mail
security-way_magic_link = Mit einem Anmeldelink per E-Mail
security-way_linked_account = Mit einem verknüpften Konto
security-ways_single = Dies ist Ihre einzige Anmeldemöglichkeit. Fügen Sie unten eine weitere hinzu, damit Sie sich auch dann anmelden können, wenn Sie diese verlieren.
security-totp_intro_sign_in = Eine Authenticator-App auf Ihrem Telefon liefert Ihnen einen Einmalcode. Da Sie kein Passwort haben, meldet Sie ein Code aus der App auch an, wenn Sie Ihren Passkey nicht verwenden können.
