// 07.1-12 (U-H3, U-H4): the account area is reachable and leavable in a real browser.
//
// - Every account page has a header with the signed-in email (#account-identity) and a Sign out
//   button (#form-sign-out, a POST to the end-session endpoint that leads to the CSRF-protected
//   confirmation); it passes axe and does not overflow a phone screen.
// - An account link carrying the client_id of a static client with a home URL shows
//   "Back to <app>" (#link-back-to-app) with the stored URL, and the account navigation keeps it.
// - A signed-out deep link to an account page signs in and lands on that page.
// - 07.1-21: destructive actions ask first (#form-confirm; Cancel changes nothing), the sessions
//   page names devices ("Chrome on Windows"), the TOTP enrolment offers the otpauth:// link at
//   390px, and a refused password change is a GET of the page (Post/Redirect/Get).
// - 09.3-13: /ui/account answers with the overview at /ui/account/ (name, email + verified state,
//   2-step status, sessions count, a link to each section), the landing of the account area; every
//   account page has a way back (expectWayBack) and fits 390px; a system-tenant admin sees
//   "Back to console" (#link-console) leading to /console/.
//
// - 09.3-18: on a 390 px phone the current navigation item is visible on load (no sideways
//   scrolling; Overview plus the current group), the header is at most 96 px high, emails do not
//   break mid-word, no h2 repeats the page heading, and Overview stands above the groups.
// - 09.3-22: on a phone the current group's label is visible above its pills, "All settings"
//   (#account-nav-all) ends the label line and leads to the overview's section list, Overview is
//   hidden and the overview itself has no navigation (its section list comes before the cards);
//   the nav height varies by at most one row between sections. On desktop the email breaks only
//   at "@", "." or "-", the overview cards' links share a bottom line, the passkey row keeps its
//   text together with the action below it and no blank band after "Add a passkey", the
//   Connected apps intro keeps the 28rem measure, and "Back to console" is a secondary button.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test, type Page } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import {
  adminToken,
  anvilUrl,
  createClient,
  createConsoleAdmin,
  createUser,
  login,
  randomEmail,
  randomPassword,
  sharedManagementCredential,
  type ManagementCredential,
} from '../lib/anvil';
import { enrolTotp, signInDirect } from '../lib/account';
import { expectConsoleHome } from '../lib/console';
import {
  expectCurrentNavItemVisible,
  expectNoHorizontalOverflow,
  expectPhoneAccountNav,
  expectWayBack,
} from '../lib/layout';

const account = (path: string) => `${anvilUrl()}/ui/account/${path}`;

let creds: ManagementCredential;

test.beforeAll(async ({ browser }) => {
  creds = await sharedManagementCredential(browser);
});

async function newUser(prefix: string): Promise<{ email: string; password: string }> {
  const email = randomEmail(prefix);
  const password = randomPassword();
  await createUser(await adminToken(creds), { email, password, email_verified: true });
  return { email, password };
}

async function expectHeader(page: Page, email: string): Promise<void> {
  await expect(page.locator('#account-identity')).toHaveText(email);
  await expect(page.locator('#form-sign-out')).toHaveAttribute('method', 'post');
  await expect(page.locator('#sign-out-submit')).toBeVisible();
}

test('every account page shows who is signed in and signs out with a POST', async ({ page }) => {
  const user = await newUser('area-header');
  await signInDirect(page, user.email, user.password);

  for (const path of ['profile', 'email', 'password', 'security', 'sessions', 'apps', 'linked']) {
    await page.goto(account(path));
    await expectHeader(page, user.email);
    await expect(page.locator('#link-back-to-app')).toHaveCount(0);
  }
  await page.goto(account('profile'));
  await expectNoA11yViolations(page);

  // 1.3 layout: on a phone every account page fits 390px, below the header bar, and the heading
  // is inside the content column. 09.3-18 (N2): the navigation never scrolls sideways and its
  // current item is fully visible on load.
  for (const path of ['profile', 'email', 'password', 'security', 'sessions', 'apps', 'linked']) {
    await page.goto(account(path));
    await expectNoHorizontalOverflow(page, 390);
    // Linked accounts and Attributes have no navigation entry (so no current item) when the
    // tenant has no connections or no user-editable attributes.
    if (!['linked', 'attributes'].includes(path) || (await page.locator('#account-nav [aria-current="page"]').count()) > 0) {
      await expectCurrentNavItemVisible(page);
    }
    await expect(page.locator('main #page-heading')).toBeVisible();
    await expect(page.locator('main #account-content')).toHaveCount(1);
  }
  // Desktop: the navigation is a side column next to the content.
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto(account('profile'));
  const nav = await page.locator('#account-nav').boundingBox();
  const main = await page.locator('main#main').boundingBox();
  expect(nav && main && nav.x + nav.width <= main.x).toBe(true);
  const header = await page.locator('#account-header').boundingBox();
  expect(header && header.y < 80).toBe(true);
  await expectNoA11yViolations(page);
  await page.goto(account('profile'));

  // Sign out: the end-session endpoint asks, the confirmation (CSRF-bound) signs out.
  await page.locator('#sign-out-submit').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/logout'));
  await page.locator('#logout-confirm-submit').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/signed-out'));
  await page.goto(account('sessions'));
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/login'));
});

test('an account link from a static app offers "Back to <app>"', async ({ page }) => {
  const home = 'https://area-app.example.test/';
  const client = await createClient(await adminToken(creds), {
    name: 'e2e account area app',
    client_type: 'confidential',
    application_type: 'web',
    auth_method: 'client_secret_basic',
    redirect_uris: ['https://area-app.example.test/cb'],
    grant_types: ['authorization_code'],
    scopes: ['openid'],
    client_uri: home,
  });
  const user = await newUser('area-app');
  await signInDirect(page, user.email, user.password);

  await page.goto(`${account('profile')}?client_id=${encodeURIComponent(client.client_id)}`);
  await expectHeader(page, user.email);
  const back = page.locator('#link-back-to-app');
  await expect(back).toHaveAttribute('href', home);
  await expect(back).toHaveText('Back to e2e account area app');
  await expectNoA11yViolations(page);
  await expectNoHorizontalOverflow(page, 390);

  // The account navigation keeps the app (desktop: on a phone only the current group is shown).
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.locator('#account-nav-sessions').click();
  await expect(page).toHaveURL(
    (url) => url.pathname.endsWith('/ui/account/sessions') && url.searchParams.get('client_id') === client.client_id,
  );
  await expect(page.locator('#link-back-to-app')).toHaveAttribute('href', home);

  // An unknown client id: no link, no error, the id is not carried.
  await page.goto(`${account('profile')}?client_id=no-such-client`);
  await expectHeader(page, user.email);
  await expect(page.locator('#link-back-to-app')).toHaveCount(0);
  await expect(page.locator('#account-nav-sessions')).not.toHaveAttribute('href', /client_id/);
});

test('a signed-out deep link to an account page returns there after sign-in', async ({ page }) => {
  const user = await newUser('area-return');
  await page.context().clearCookies();
  await page.goto(account('security'));
  await expect(page).toHaveURL(
    (url) =>
      url.pathname.endsWith('/ui/login') && url.searchParams.get('return_to') === '/ui/account/security',
  );
  await login(page, user.email, user.password);
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/account/security'));
  await expect(page.locator('#passkeys-heading')).toBeVisible();
  await expectHeader(page, user.email);
});

test('destructive account actions ask first; Cancel changes nothing', async ({ page }) => {
  const user = await newUser('area-confirm');
  await signInDirect(page, user.email, user.password);
  const enrolment = await enrolTotp(page);
  await page.goto(account('security'));
  await expect(page.locator('#recovery-codes-count')).toHaveText('10');

  // New recovery codes: the question first, Cancel goes back with the old set intact.
  await page.locator('#recovery-codes-regenerate-submit').click();
  await expect(page.locator('#account-confirm')).toHaveAttribute('data-action', 'regenerate-recovery-codes');
  await expect(page.locator('#recovery-codes li')).toHaveCount(0);
  await expectHeader(page, user.email);
  await expectNoA11yViolations(page);
  await expectNoHorizontalOverflow(page, 390);
  await page.locator('#link-confirm-cancel').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/account/security'));
  await expect(page.locator('#recovery-codes-count')).toHaveText('10');

  // Confirmed: a new set.
  await page.locator('#recovery-codes-regenerate-submit').click();
  await page.locator('#form-confirm-submit').click();
  await expect(page.locator('#account-msg-1')).toHaveAttribute('data-message-key', 'account.recovery_codes_regenerated');
  const fresh = (await page.locator('#recovery-codes li code').allTextContents()).map((c) => c.trim());
  expect(fresh).toHaveLength(10);
  expect(fresh.some((c) => enrolment.recoveryCodes.includes(c))).toBe(false);

  // Removing the authenticator app asks too.
  await page.goto(account('security'));
  await page.locator('#totp form[id^="credential-delete-"] button').click();
  await expect(page.locator('#account-confirm')).toHaveAttribute('data-action', 'remove-totp');
  await page.locator('#form-confirm-submit').click();
  await expect(page.locator('[data-message-key="account.totp_removed"]')).toBeVisible();
  await expect(page.locator('#totp-begin-submit')).toBeVisible();
});

test('sessions name the device; TOTP enrolment offers the otpauth link on a phone', async ({ page }) => {
  const user = await newUser('area-device');
  await signInDirect(page, user.email, user.password);
  await page.goto(account('sessions'));
  const device = page.locator('tr[data-current] .anvil-session-device bdi');
  await expect(device).toHaveText(/^(Chrome|Edge|Firefox|Safari|Opera) on (Windows|macOS|Linux|Android|iOS)$/);
  await expect(page.locator('#session-list')).not.toContainText('Mozilla/');
  await expect(page.locator('tr[data-current] time').first()).toHaveAttribute('datetime', /Z$/);

  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(account('security'));
  await page.locator('#totp-begin-submit').click();
  const link = page.locator('#link-otpauth');
  await expect(link).toBeVisible();
  await expect(link).toHaveAttribute('href', /^otpauth:\/\/totp\//);
  await expect(page.locator('#totp-qr svg')).toBeVisible();
  await expectNoHorizontalOverflow(page, 390);
  await expectNoA11yViolations(page);
});

test('a refused password change is a GET of the page (Post/Redirect/Get)', async ({ page }) => {
  const user = await newUser('area-prg');
  await signInDirect(page, user.email, user.password);
  await page.goto(account('password'));
  await page.locator('#new_password').fill('short');
  await page.locator('#password-form-submit').click();
  await expect(page.locator('#account-messages [data-message-key="account.password_too_short"]')).toBeVisible();
  await expect(page).toHaveURL(
    (url) => url.pathname.endsWith('/ui/account/password') && url.searchParams.has('flow'),
  );
  await expect(page.locator('#new_password')).toHaveValue('');
  // Reload is a plain GET: no resubmission, the one-shot message is gone, nothing changed.
  await page.reload();
  await expect(page.locator('form#password-form')).toBeVisible();
  await expect(page.locator('[data-message-key="account.password_too_short"]')).toHaveCount(0);
  await page.context().clearCookies();
  await signInDirect(page, user.email, user.password);
});

/** Every account page path below /ui/account/ ('' is the overview). */
const ACCOUNT_PAGES = ['', 'profile', 'email', 'password', 'security', 'sessions', 'apps', 'linked', 'attributes'];

test('the overview is the account landing; every account page has a way back', async ({ page }) => {
  const user = await newUser('area-overview');
  await signInDirect(page, user.email, user.password);
  // The signed-in page's account link is the overview.
  await expect(page.locator('#link-account')).toHaveAttribute('href', `${anvilUrl()}/ui/account/`);

  await page.goto(`${anvilUrl()}/ui/account`);
  await expect(page).toHaveURL((url) => url.pathname === '/ui/account/');
  await expect(page.locator('#account-overview')).toBeVisible();
  await expectHeader(page, user.email);
  // The four facts: name (none set), email + verified, 2-step status, active sessions.
  await expect(page.locator('#overview-name')).toBeVisible();
  await expect(page.locator('#overview-email')).toHaveText(user.email);
  await expect(page.locator('#overview-email-verified')).toBeVisible();
  await expect(page.locator('#overview-two-step')).toHaveAttribute('data-state', 'off');
  await expect(page.locator('#overview-sessions-count')).toHaveAttribute('data-count', /^[1-9]\d*$/);
  // A link to each section; the navigation starts with the current Overview.
  for (const section of ['profile', 'email', 'password', 'security', 'sessions', 'apps']) {
    await expect(page.locator(`#overview-link-${section}`)).toHaveAttribute('href', `/ui/account/${section}`);
  }
  await expect(page.locator('#account-nav a').first()).toHaveAttribute('id', 'account-nav-overview');
  await expect(page.locator('#account-nav-overview')).toHaveAttribute('aria-current', 'page');
  await expectNoA11yViolations(page);

  // The 2-step status follows the security page.
  await enrolTotp(page);
  await page.goto(account(''));
  await expect(page.locator('#overview-two-step')).toHaveAttribute('data-state', 'on');
  await page.locator('#overview-manage-security').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/account/security'));
  await expect(page.locator('#two-step-status')).toHaveAttribute('data-state', 'on');
  await expect(page.locator('#method-recovery-codes')).toBeVisible();

  // Every account page: a visible way back, and it fits a phone.
  for (const path of ACCOUNT_PAGES) {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto(account(path));
    await expectWayBack(page);
    await expectNoHorizontalOverflow(page, 390);
    await expectWayBack(page);
  }
});

test('a system-tenant admin sees "Back to console" on every account page', async ({ page }) => {
  const admin = { email: randomEmail('area-console'), password: randomPassword() };
  await createConsoleAdmin(await adminToken(creds), admin);
  await page.goto(`${anvilUrl()}/t/system/ui/login`);
  await login(page, admin.email, admin.password);
  await expect(page.locator('#message-body')).toHaveAttribute('data-message-key', 'login.signed_in');
  await expect(page.locator('#link-account')).toHaveAttribute('href', `${anvilUrl()}/t/system/ui/account/`);

  for (const path of ACCOUNT_PAGES) {
    await page.goto(`${anvilUrl()}/t/system/ui/account/${path}`);
    const back = page.locator('#account-header #link-console');
    await expect(back).toBeVisible();
    await expect(back).toHaveText('Back to console');
    // 09.3-22: a secondary button like Sign out, not a small text link.
    await expect(back).toHaveClass('anvil-button-secondary');
    await expect(back).toHaveCSS('border-top-style', 'solid');
    await expect(back).toHaveCSS('text-decoration-line', 'none');
    await expect(back).toHaveAttribute('href', `${anvilUrl()}/console/`);
    await expectWayBack(page);
  }
  // 09.3-22: without 2-step verification, both methods' "Not set up" use the warning tone.
  await page.goto(`${anvilUrl()}/t/system/ui/account/security`);
  await expect(page.locator('#passkeys-empty')).toHaveClass('anvil-status-warn');
  await expect(page.locator('#method-totp .anvil-method-status span')).toHaveClass('anvil-status-warn');
  await page.goto(`${anvilUrl()}/t/system/ui/account/`);
  await expectNoA11yViolations(page);
  await expectNoHorizontalOverflow(page, 390);
  await expect(page.locator('#link-console')).toBeVisible();
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.locator('#link-console').click();
  await expectConsoleHome(page);

  // An application tenant's account pages never show it.
  const user = await newUser('area-no-console');
  await signInDirect(page, user.email, user.password);
  await page.goto(account(''));
  await expect(page.locator('#link-console')).toHaveCount(0);
});

test('phone account frame: current item visible, compact header, whole emails, no repeated heading (N2)', async ({
  page,
}) => {
  const user = await newUser('area-phone');
  await signInDirect(page, user.email, user.password);
  const navHeights = new Map<string, number>();
  for (const path of ACCOUNT_PAGES) {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(account(path));
    // Linked accounts and Attributes have no navigation entry (so no current item) when the
    // tenant has no connections or no user-editable attributes.
    if (!['linked', 'attributes'].includes(path) || (await page.locator('#account-nav [aria-current="page"]').count()) > 0) {
      await expectCurrentNavItemVisible(page);
    }
    await expectNoHorizontalOverflow(page, 390);
    // 09.3-22: the current group with its label, "All settings" at the end of the label line, no
    // Overview entry, and no navigation on the overview itself.
    const navHeight = await expectPhoneAccountNav(page);
    if (navHeight > 0) navHeights.set(path, navHeight);
    const header = await page.locator('#account-header').boundingBox();
    expect(header?.height ?? 999, `header height on ${path || 'overview'}`).toBeLessThanOrEqual(96);
    const rects = await page.locator('#account-identity').evaluate((e) => e.getClientRects().length);
    expect(rects, `#account-identity on one line on ${path || 'overview'}`).toBe(1);
    // No h2 repeats the page heading.
    const h1 = ((await page.locator('#page-heading').textContent()) ?? '').trim().toLowerCase();
    for (const h2 of await page.locator('main h2').allTextContents()) {
      expect(h2.trim().toLowerCase(), `h2 repeats the h1 on ${path || 'overview'}`).not.toContain(h1);
    }
  }
  // The nav height does not jump between sections by more than one pill row (36 px + 8 px gap).
  const heights = [...navHeights.values()];
  expect(heights.length).toBeGreaterThan(0);
  expect(Math.max(...heights) - Math.min(...heights), `nav heights ${JSON.stringify([...navHeights])}`).toBeLessThanOrEqual(44);
  // "All settings" leads to the overview's section list, which comes before the cards.
  await page.goto(account('password'));
  await page.locator('#account-nav-all').click();
  await expect(page).toHaveURL((url) => url.pathname === '/ui/account/' && url.hash === '#overview-links');
  await expect(page.locator('#overview-links')).toBeInViewport();
  await expectCurrentNavItemVisible(page);
  await page.goto(account(''));
  // One line (09.3-22: the address holds <wbr> break points, so count line breaks, not boxes).
  expect(await lineBreaks(page, '#overview-email')).toEqual([]);
  await expect(page.locator('#account-header .anvil-brand-row .anvil-tenant')).toHaveCSS('font-weight', '600');
  await expect(page.locator('#account-header #brand-monogram')).toBeVisible();
  await page.goto(account('email'));
  await expect(page.locator('#email-verified')).toHaveClass('anvil-badge');

  // Desktop: the side navigation shows every group, Overview above the first group heading.
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(account('sessions'));
  for (const id of ['#account-nav-overview', '#account-nav-profile', '#account-nav-security', '#account-nav-apps']) {
    await expect(page.locator(id)).toBeVisible();
  }
  const overview = await page.locator('#account-nav-overview').boundingBox();
  const heading = await page.locator('#account-nav-heading-account').boundingBox();
  expect(overview && heading && overview.y + overview.height <= heading.y, 'Overview above Personal info').toBe(true);
});

test('a 64-character address fits a 320 px screen on the account pages', async ({ page }) => {
  const email = `${'long'.repeat(10)}-${randomPassword().slice(0, 8).toLowerCase().replace(/[^a-z0-9]/g, 'x')}`
    .padEnd(51, 'x')
    .slice(0, 51) + '@example.test';
  expect(email).toHaveLength(64);
  const password = randomPassword();
  await createUser(await adminToken(creds), { email, password, email_verified: true });
  await signInDirect(page, email, password);
  for (const path of ['', 'profile', 'email', 'sessions']) {
    await page.setViewportSize({ width: 320, height: 700 });
    await page.goto(account(path));
    await expectNoHorizontalOverflow(page, 320);
  }
});

/** Where the text of `selector` wraps: the characters before and after each line break. */
async function lineBreaks(page: Page, selector: string): Promise<{ before: string; after: string }[]> {
  return page.locator(selector).evaluate((el) => {
    const out: { before: string; after: string }[] = [];
    const text = el.textContent ?? '';
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    const chars: { ch: string; top: number }[] = [];
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      for (let i = 0; i < (n.textContent ?? '').length; i++) {
        const r = document.createRange();
        r.setStart(n, i);
        r.setEnd(n, i + 1);
        chars.push({ ch: n.textContent![i], top: r.getBoundingClientRect().top });
      }
    }
    for (let i = 1; i < chars.length; i++) {
      if (chars[i].top > chars[i - 1].top + 2) out.push({ before: chars[i - 1].ch, after: chars[i].ch });
    }
    if (chars.map((c) => c.ch).join('') !== text) throw new Error('text walk mismatch');
    return out;
  });
}

test('desktop account pages: whole emails, aligned card links, compact passkey row, one measure (09.3-22)', async ({
  page,
}) => {
  const user = await newUser('area-desk');
  await signInDirect(page, user.email, user.password);
  await page.setViewportSize({ width: 1440, height: 900 });

  await page.goto(account(''));
  await expect(page.locator('#overview-email')).toHaveText(user.email);
  for (const b of await lineBreaks(page, '#overview-email')) {
    expect(
      b.before === '@' || b.before === '-' || b.after === '.',
      `the email breaks only after "@" or "-", or before "." (got ${JSON.stringify(b)})`,
    ).toBe(true);
  }
  const links = await Promise.all(
    ['#overview-edit-profile', '#overview-manage-security', '#overview-manage-sessions'].map((id) =>
      page.locator(id).boundingBox(),
    ),
  );
  const bottoms = links.map((b) => (b ? b.y + b.height : NaN));
  expect(Math.max(...bottoms) - Math.min(...bottoms), `card link bottoms ${bottoms}`).toBeLessThanOrEqual(1);
  // The side navigation lists every section: no second list on the overview, no "All settings".
  await expect(page.locator('#overview-links')).toBeHidden();
  await expect(page.locator('#account-nav-all')).toBeHidden();

  await page.goto(account('security'));
  const box = async (sel: string) => {
    const b = await page.locator(sel).boundingBox();
    if (!b) throw new Error(`${sel} not rendered`);
    return b;
  };
  const title = await box('#passkeys-heading');
  const intro = await box('#passkeys-intro');
  const status = await box('#passkeys-status');
  const action = await box('#method-passkeys .anvil-method-action');
  expect(intro.y - (title.y + title.height), 'description right under the title').toBeLessThanOrEqual(8);
  expect(status.y - (intro.y + intro.height), 'status right under the description').toBeLessThanOrEqual(8);
  expect(action.y, 'the multi-field action sits under the text').toBeGreaterThanOrEqual(status.y + status.height);
  // No blank band after "Add a passkey": the empty status line takes no space.
  const add = page.locator('#passkey-register-submit');
  await expect(add).toBeVisible();
  await expect(page.locator('#passkey-register-status')).toBeHidden();
  const addBox = await box('#passkey-register-submit');
  const row = await box('#method-passkeys');
  expect(row.y + row.height - (addBox.y + addBox.height), 'row ends after the button and its padding').toBeLessThanOrEqual(16.5);

  await page.goto(account('apps'));
  const appsIntro = await box('#apps-intro');
  expect(appsIntro.width, 'Connected apps intro keeps the 28rem measure').toBeLessThanOrEqual(448.5);
});
