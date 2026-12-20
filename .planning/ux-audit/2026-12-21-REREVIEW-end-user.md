# End-user re-review (second fix round), 2026-12-21

Scope: 01, 54-71 at 1440 px (d/) and 390 px (p/). I judged only what is on screen; causes come from the theme source.

## 1. Verdicts on AFTER.md items

| Item | Verdict | Evidence |
|---|---|---|
| B4 Signed-in page | **Partly** | p/59 is good. d/59: "Manage your account" wraps onto two lines and both buttons are 68 px tall (see R2). There is still no app list (deferred). |
| N1 Button widths / gap | **Partly** | One `.anvil-actions` row now, with equal widths and a 12 px gap (d/59, d/71, p/71). It traded one defect for another: the primary label wraps on d/59. |
| N2 Phone tabs cut off | **Fixed** (as specified) | p/61-65: the current pill is fully visible, with no sideways scroll. The design itself is judged in section 3. |
| N3 404 says "not found" three times | **Partly** | The red alert is gone (p/58, d/58). The page still says it three times: heading "This page doesn't exist", label "ERROR 404", then "Page not found." The second sentence repeats the heading. "Go to your account" when signed in can't be checked, because the tour is signed out at 58. |
| N4 Security method rows | **Partly** | One macro, and "2-step: Off" now has a "Set up 2-step verification" link (d/64, p/64). The desktop passkey row is broken (R1). Passkey and TOTP still use different button weights: filled "Add a passkey" vs outlined "Set up an authenticator app". |
| N5 Admin 2-step warning | **Fixed**, with a nit | d/69, d/70, p/70 show a warning callout and warn-tone "Off". The nit: on d/70 the passkey "Not set up" stays neutral (circle) while TOTP turns warn (square). Both count as 2-step, so the tones disagree. |
| Minor: emails break mid-word | **Not fixed** (desktop) | d/60 "example.t / est", d/69 "example.te / st" in the Personal info card. Phone is fine. |
| Minor: h1 + near-duplicate h2 | **Fixed** | d/61, d/66 |
| Minor: overview cards misaligned / Overview under Personal info | **Partly** | Overview is first and the cards have equal heights (d/60). The action links still don't share a bottom line: they sit at y 350, 343 and 270. |
| Minor: password guidance differs | **Fixed** | p/56 and p/63 share "Use at least 8 characters."; the password page adds advice. |
| Minor: red Sign out on "This device" | **Fixed** | p/65, d/65: this device is secondary, others are danger. A new inconsistency: "Sign out all other sessions" is a softer outline than a single-session sign-out. |
| Partly: account shell / header height | **Partly** | p/60: the banner plus header take about 115 px, plus 52 px of nav, so the h1 starts at about 190 px. For the admin, the extra "Back to console" row puts it at 225 px (p/69). |
| Partly: way back | **Not fixed** | "Back to console" is still a small underlined text link (d/69, p/69). |
| Partly: brand presence | **Partly** | The account header now has a monogram (d/60). The tenant name in the sign-in card is still 16 px next to a 20 px h1 (d/54). There is no privacy/terms link (deferred). |
| Partly: security passkey row / name context | **Partly** | The name field has a hint now ("Helps you tell your passkeys apart"), but see R1. |
| Partly: linked accounts nav | **Fixed**, side effect R4 | p/67, d/67: the item no longer reappears. |
| Not fixed: "or" divider lone word | **Fixed**, but regressed (R3) | p/54, d/54, d/01 |
| Not fixed: "(verified)" plain text | **Fixed** | A "Verified" chip on p/62 and d/62, matching the overview. |

## 2. New regressions and findings

**R1. Major: desktop passkey row is stretched and the content floats.** (d/64, d/70)
- What's on screen: "Passkeys" at y 245, the description at y 312 and "Not set up" at y 400, with dead bands between them. "Not set up" ends up beside the button instead of under the description. TOTP, directly below, is compact. So "one method-row partial" still renders as two layouts.
- Cause: `.anvil-method-action { grid-row: 1 / span 3; align-self: center }` in anvil.css:1381. The passkey action is a tall form (label, input, hint, button), so the three implicit rows share its height.
- Fix:
  - Give `.anvil-method-row` `grid-template-rows: auto auto 1fr` (or `align-content: start` with the status in the last row).
  - Or, better, put a multi-field action under the text at full width: add an `.anvil-method-action--block` used by passkeys.

**R2. Major (primary CTA): "Manage your account" wraps.** (d/59)
- What's on screen: a two-line, 68 px button next to a one-line "Sign out" of the same height. It looks broken on the most-seen post-login page.
- Cause: `.anvil-actions > a { flex: 1 1 8rem }` (anvil.css:756) splits a 350 px card in half, and the label plus padding is wider than about 169 px.
- Fix: `white-space: nowrap; flex: 1 1 auto` so the row wraps to stacked buttons, or stack message actions at every width, as on the phone.

**R3. Minor: double rule above "or".** (d/54, p/54, d/55, d/01)
- What's on screen: a full-width hairline at y 406 and the divider's own rules 27 px lower (p/54, sampled).
- Cause: `.anvil-passkey { border-top: 1px solid … }` (anvil.css:603-608) was kept when `.anvil-divider` gained `::before`/`::after` rules.
- Fix: drop the border-top and padding-top from `.anvil-passkey` now that the divider draws the separation.

**R4. Minor: /linked and /attributes (when hidden) have no current-location marker.** (p/67, d/67)
- What's on screen: the nav shows no active item anywhere. On phone it is just a lone "Overview" pill, so the page looks orphaned. The empty state, "No other accounts are connected.", has no explanation or action.
- Fix:
  - When the page is opened directly, render the item as current but leave it out of the "All settings" list.
  - Add a one-line explanation.

**R5. Minor: lone "Overview" pill on the phone overview.** (p/60, p/69)
- What's on screen: a 52 px strip that holds only the current page, while the real section list ("All settings") sits at the bottom of the page.
- Fix: hide the nav on the overview at phone width, or show the group pills there.

**R6. Minor: phone nav height jumps between sections.** (p/66, p/68 vs p/61)
- What's on screen: "Apps and data" wraps to a second row, so the nav is 96 px instead of 52 px and the h1 moves 44 px as you navigate.
- Fix: shorten the labels ("Apps", "More info") or let a single group row scroll.

**R7. Minor: empty space after "Add a passkey".** (p/64, p/70)
- What's on screen: about 80 px of blank space before the Authenticator section.
- Cause: the empty `#passkey-register-status` `<p>` (and noscript) still takes a form gap. `.anvil-passkey p:empty { display:none }` only targets the sign-in form.
- Fix: generalise it to `[data-webauthn-status]:empty`.

**R8. Minor: inconsistent text measure on Connected apps.** (d/66)
- What's on screen: the intro runs the full 42 rem, but the empty-state hint is capped at 28 rem.
- Fix: cap the intro as well (`.anvil-account-section > p` misses it because it isn't in a section).

**R9. Minor: copy mismatch on the admin sign-in.** (d/01, p/01)
- What's on screen: "to continue to AnvilID Console" under the brand "AnvilID console".
- Fix: use one casing.

## 3. Design choice: phone nav shows Overview plus the current group

It is acceptable as a no-JS compromise, but not as shipped.

Why it works:
- The current location is always visible (N2 fixed).
- No hidden horizontal scroll.
- Sibling pages within a task (Profile, Email, Password) are one tap apart.

What hurts wayfinding:
1. The group label is visually hidden. "Profile · Email · Password" has no "Personal info" context, and users can't learn that other groups exist.
2. Crossing groups (Password to Sessions) costs two taps plus a scroll to the bottom of the overview, where "All settings" sits below three cards (p/60 y 757; p/69 y 883, below the fold).
3. It fails at the edges: a lone pill on the overview (R5), no marker on /linked (R4), and the height jump (R6).

Recommended changes, still with no JS:
- Show the group heading as a small label before the pills.
- Add a trailing "All settings" pill that links to `overview#all-settings`.
- Move "All settings" above the cards on phone, or anchor it.
- Hide the nav on the overview itself.

With those changes the pattern is fine. Without them, the 8-page account area feels like dead ends on a phone.
