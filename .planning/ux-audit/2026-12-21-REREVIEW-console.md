# Console re-review (second fix round), 2026-12-21

Scope: console captures 01–53 at both widths. phone/35 was skipped because of the known capture artifact.

## 1. Verdicts on AFTER.md console items

### New findings N6–N14
| # | Verdict | Evidence |
|---|---|---|
| N6 email preview | **Fixed**, with a minor issue | desktop/35: the whole email renders at 600 px, scaled. The frame has a fixed height (`EMAIL_HEIGHT` 800 → about 630 px scaled), so about 260 px under a short email is empty, and the body text is shrunk to about 79 % (about 11 px). |
| N7 attribute type/label | **Fixed** | desktop/28: the seeded attribute opens as Choice with Engineering/Sales/Support, Label = "Department", and the schema shows `title`. |
| N8 form controls | **Fixed** | desktop/10, 16, 23, 28: every checkbox, radio and select is styled (orange checked, grey outline). None is native blue. |
| N9 empty-state CTAs | **Fixed** | desktop/43–46: one centred primary each, the header action is hidden, and Users has no search. Nit: desktop/46 still says "Select an event for its details" when there are no events. |
| N10 table clipping | **Partly, with a regression** | The page no longer clips, but truncation now hides the content. desktop/47: Discovery URL is truncated to **"h…"** next to its Copy button. desktop/13: Target shows "crm-s…", "01a2…", "Acme …" while the Actor column has about 150 px of empty space. See new finding A. |
| N11 mobile cards | **Partly** | Fixed for users and admins (phone/20, phone/51: email, name, badge, about 90 px, no leading "—"). Not fixed for tenants (phone/47: about 200 px cards with 4-line break-all URLs) or audit (phone/13: about 240 px cards that still have a Details button). |
| N12 Getting started count | **Fixed** | desktop/03 "2 of 3 done", desktop/42 "1 of 3". Optional steps have a dotted icon and an "Optional" pill. Nit: "Currently: Open: anyone…" has a double colon. |
| N13 tenant on phone | **Fixed** | phone/20, 22, 14 "Acme Corporation"; phone/51 "System". |
| N14 PageHeader actions | **Fixed** (actions stay on row 1) | desktop/20, 31, 47, 49. A side effect is new finding D. |

### Console minors
- Emails break mid-word: **Partly.** Lists are fine (phone/20), but the audit actor breaks as "…@examp / le.test" (phone/13). URLs break mid-token as "well-k / nown" (phone/03, 23).
- Users Search button offset: **Fixed** (desktop/20).
- Admin API table repeats a label: **Fixed** (desktop/49).
- Sidebar background height: **Fixed** (desktop/16, 23).
- Issuer cut off on phone overview: **Fixed** (phone/03), though it wraps mid-token.
- Branding sample error: **Fixed** (desktop/33 "Enter your password.").
- "Fine-tune" wraps: **Fixed** (desktop/33, 41).
- Webhook delete in a DangerZone: **Fixed** (desktop/32).
- Three file-input styles: **Fixed**. desktop/04, 33 and 41 are identical.
- Tab overflow differs between org and user: **Fixed** (they are consistent now), but both still clip with no affordance: phone/21 shows "A…" and phone/30 shows "SS…". This is the console version of N2.
- Email template rows have no chevron: **Fixed** (desktop/34).
- `linkClass` copies: **Fixed** (0 left in `admin-ui/src`).
- Header actions placed inconsistently: **Not fixed.** desktop/21 has Edit/Block top-right and Export/GDPR export on a separate row under the description. The card text "Edit and Block are at the top of the page" (desktop/21) admits it.
- Cards have an empty band under the title: **Not fixed, and inconsistent.** desktop/11 "Server" and desktop/21 "Account" have the band. desktop/23 "Integration" has its description glued to the title with no band.
- Tour gap (sticky save bar): **Fixed** (desktop/16, phone/16: Save changes is in the flow).

### Console items marked Partly / Not fixed
- Breadcrumbs: **Partly, and now inconsistent.**
  - Audit, Keys, Branding, Tenant settings and Sign-in have an "Overview ›" crumb (desktop/13, 14, 33, 19, 16).
  - Users, Applications, Sessions, Email, Webhooks and Organizations have none (desktop/20, 22, 12, 34, 31, 29).
  - desktop/49 has a non-link "Security ›" crumb.
- System tenant help: **Not fixed** (desktop/51, phone/51: still one sentence that runs over 3–4 lines).
- Jargon: **Partly.**
  - Gone: Leaves JWKS, client_secret_basic, Flags (desktop/14, 22, 23).
  - Still there:
    - NDJSON (desktop/04);
    - MiniJinja (desktop/35);
    - "slug" (desktop/19, 30);
    - `client_credentials` (desktop/49);
    - PAR / RFC 9126 (desktop/16);
    - "(Standard Webhooks)" (desktop/31).
- Tenant name small and muted: **Partly.** It is in the phone bar now. On desktop it is still only the select.
- Email test send in installation mode and on the template page: **Not fixed** (desktop/34, 11, 35).
- SMTP test uses the saved values: **Not fixed** (desktop/11, deferred).
- Roles: **Not fixed** (desktop/26: exact-email assign, and removal only by a hint to go to the user).
- Audit: **Partly.**
  - Targets show names now (desktop/13, phone/13), but they are truncated on desktop.
  - The phone filters take about 490 px before the first event (phone/13).
  - There is still a Details button.
- Branding logo not in the draft: **Not fixed** (desktop/33 says so in the help text).
- Sign-in & sign-up length: **Not fixed** (desktop/16 is 3,029 px).
- Tenant switcher: **Not fixed.**
  - desktop/42 shows "E2E empty-264f3017 (empty-264f3017" truncated.
  - phone/53 drawer shows "(acme-91351c6".
  - It is still a native `<select>` (`TenantSwitcher.tsx:94`).
- Create wording: **Partly.**
  - The buttons are now "Create X" (desktop/20, 22, 31, 45, 47, 49).
  - Page titles still mix "Create application" (05) with "New attribute", "New webhook endpoint" and "New connection" (08, 10, 06).
  - The sidebar says "New tenant" next to a "Create tenant" button (desktop/47).
- Client header metadata: **Fixed** (desktop/23: Type, Authentication, Created, Updated).
- B5/B6 leftovers:
  - The client ID still appears 3 times (desktop/23).
  - The localhost redirect is still added by hand (desktop/23, Quickstart step 1). **Not fixed.**

## 2. New regressions and findings

**A. Major: truncated table cells are unreadable** (desktop/47, desktop/13)
- **What's wrong:** the Tenants Discovery URL shows one character. Audit targets lose their identifying part while the Actor column has space to spare.
- **Cause:** `DataTable.tsx:210/272` gives every `truncate` column `md:w-full md:max-w-0`. With auto table layout, several `max-w-0` columns split only what is left over.
  - In `tenants/index.tsx:102` the Discovery cell also holds a Copy button, so the text gets about 14 px.
  - `audit/index.tsx:449/460` marks both Actor and Target as truncate.
- **Fix:**
  - Drop the Discovery column on Tenants (it is the issuer plus a fixed suffix) and keep a "Copy discovery URL" icon action.
  - Give truncate columns a floor (`md:min-w-40`).
  - On audit, move Target under Action as a subtitle.
  - Extend the gate's clip check to fail when a truncated cell shows fewer than about 12 characters.

**B. Major: the console 404 has the N3 problem and no way back** (desktop/52)
- **What's wrong:** the h1 says "User". A red alert says "Not Found (404)" and then "not found". There is no "Back to users".
- **Cause:** `ProblemAlert.tsx` prints `problem.title (status)` and the raw `detail` for every error. `users/$userId.tsx:459` uses it for a 404.
- **Fix:** a NotFound state for 404: "No user with this ID in Acme Corporation" and a "Back to users" button. Use it on every detail route.

**C. Minor: the email preview wastes space and shrinks the text** (desktop/35)
- **Cause:** `EmailPreview.tsx:31/100-109` uses a fixed 800 px frame height and scales it to about 0.79.
- **Fix:**
  - Cap the frame at its scaled content height, or drop to about 480 px with internal scroll.
  - Add a "100 %" toggle.

**D. Minor: the PageHeader description is squeezed by wide actions** (desktop/51)
- **What's wrong:** the description wraps at about 490 px over 3 lines, beside empty space.
- **Cause:** `PageHeader.tsx:110` keeps the description in grid column 1, next to an `auto` actions column that is 457 px wide.
- **Fix:** `md:col-span-2 max-w-prose` on the description.

**E. Minor: a fieldset legend wraps across its border on phone** (phone/16, Advanced, "Browser apps that may build their own sign-in screens")
- **Fix:** a shorter legend, or a heading in place of the `<legend>`.

**F. Minor: phone form actions are inconsistent**
- **What's wrong:** phone/10 has full-width stacked Create/Cancel buttons, while phone/16, 26 and 28 have an auto-width left-aligned Save.
- **Fix:** one `FormActions` rule.

**G. Minor: two disclosure styles**
- **What's wrong:** "Edit as JSON Schema" uses a native ▶ in its own bordered box (desktop/08, 28). "Customize settings" and "Advanced settings" use a chevron with no box (desktop/05, 23).

**H. Minor: the phone client header stacks 4 label/value pairs**
- **What's wrong:** about 200 px before Integration (phone/23).
- **Fix:** a 2-column grid on phone.

**I. Minor: count wording differs**
- **What's wrong:** "1 item" (desktop/14) and "13 items" (desktop/13), but "6 users" and "3 applications" (desktop/20, 22).
- **Fix:** pass a noun to DataTable on every list.

**J. Minor: audit Actor text is smaller than the other cells**
- **What's wrong:** desktop/13 and phone/13. "Admin: Management API" uses `text-xs` while the other cells are `text-sm`.

**K. Minor: phone detail tabs clip with no affordance**
- **What's wrong:** phone/21 and phone/30.
- **Fix:** use the same fix as end-user N2: a fade edge and scroll the active tab into view.

**L. Minor: Rotate key is the primary orange action on Signing keys** (desktop/14)
- **Fix:** a disruptive action should be secondary, with a confirm.

## Bottom line
- The primitives work landed. N7, N8, N9, N12 and N13 are clean, and most minors are closed.
- N10 was "fixed" by truncating, which swaps clipping for unreadable cells: one character on Tenants. Treat it as an open Major.
- The console 404 (B) repeats the end-user N3 mistake.
- Still untouched:
  - the tenant switcher;
  - test email in the default mode;
  - role assignment by exact email;
  - Sign-in & sign-up length;
  - inconsistent breadcrumbs.
