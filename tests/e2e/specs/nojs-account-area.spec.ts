// 07.1-21 without JavaScript (U-M12, U-L8, UI-01): the confirmation step of destructive account
// actions is a plain HTML page (#form-confirm), a destructive POST changes nothing until it is
// confirmed, Cancel is a link back, a refused account form is a GET of the page, signing out this
// device ends on the signed-out page, and the header's Sign out is a POST form.
// 09.3-13: the account overview and the security page's method rows work without JavaScript, and
// the security page shows no passkey name field without its (JavaScript-only) Add button.
//
// 09.3-18 (N2): on a 390 px phone, without JavaScript, the current navigation item of every account
// page is fully visible on load and the navigation does not scroll sideways.
//
// Runs in the Playwright `nojs` project (JavaScript disabled); each test asserts that it really is off.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test, type Page } from '@playwright/test';
import {
  adminToken,
  anvilUrl,
  createConsoleAdmin,
  createUser,
  login,
  randomEmail,
  randomPassword,
  sharedManagementCredential,
  type ManagementCredential,
} from '../lib/anvil';
import { userSessions } from '../lib/admin';
import { enrolTotp, signInDirect } from '../lib/account';
import { expectCurrentNavItemVisible, expectNoHorizontalOverflow, expectPhoneAccountNav } from '../lib/layout';

const account = (path: string) => `${anvilUrl()}/ui/account/${path}`;

let creds: ManagementCredential;

test.beforeAll(async ({ browser }) => {
  creds = await sharedManagementCredential(browser);
});

async function newUser(prefix: string): Promise<{ id: string; email: string; password: string }> {
  const email = randomEmail(prefix);
  const password = randomPassword();
  const user = await createUser(await adminToken(creds), { email, password, email_verified: true });
  if (!user.id) throw new Error('created user has no id');
  return { id: user.id, email, password };
}

async function expectJavaScriptOff(page: Page): Promise<void> {
  await page.goto(`${anvilUrl()}/ui/login`);
  await page.setContent(
    '<p id="probe">no</p><script>document.getElementById("probe").textContent = "yes"</script>',
  );
  await expect(page.locator('#probe')).toHaveText('no');
}

test('removing the authenticator app asks first, without JavaScript', async ({ page }) => {
  await expectJavaScriptOff(page);
  const user = await newUser('nojs-confirm');
  await signInDirect(page, user.email, user.password);
  await enrolTotp(page);

  await page.goto(account('security'));
  const remove = page.locator('#totp form[id^="credential-delete-"] button');
  await remove.click();
  // The question is its own page; nothing was removed.
  await expect(page.locator('#account-confirm')).toHaveAttribute('data-action', 'remove-totp');
  await expect(page.locator('#form-confirm input[name="confirm"]')).toHaveValue('yes');
  await page.locator('#link-confirm-cancel').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/account/security'));
  await expect(page.locator('#recovery-codes-count')).toHaveText('10');

  // Confirmed: removed.
  await remove.click();
  await page.locator('#form-confirm-submit').click();
  await expect(page.locator('[data-message-key="account.totp_removed"]')).toBeVisible();
  await expect(page.locator('#totp-begin-submit')).toBeVisible();
});

test('sign out other devices asks first; signing out this device shows the signed-out page', async ({
  page,
  browser,
}) => {
  await expectJavaScriptOff(page);
  const user = await newUser('nojs-sessions');
  const other = await browser.newContext({ javaScriptEnabled: false });
  try {
    await signInDirect(await other.newPage(), user.email, user.password);
    await signInDirect(page, user.email, user.password);
    await page.goto(account('sessions'));
    await expect(page.locator('#session-list tbody tr')).toHaveCount(2);

    await page.locator('#sessions-revoke-others-submit').click();
    await expect(page.locator('#account-confirm')).toHaveAttribute('data-action', 'sign-out-others');
    expect(await userSessions(await adminToken(creds), user.id)).toHaveLength(2);
    await page.locator('#form-confirm-submit').click();
    await expect(page.locator('[data-message-key="sessions.revoked_others"]')).toBeVisible();
    await expect(page.locator('#session-list tbody tr')).toHaveCount(1);
  } finally {
    await other.close();
  }

  // This device, from its own row: the signed-out page with a way forward (U-L8).
  await page.locator('tr[data-current] button[id$="-submit"]').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/signed-out'));
  await expect(page.locator('#logout-message')).toHaveAttribute('data-message-key', 'logout.signed_out');
  await expect(page.locator('#link-login')).toBeVisible();
  expect(await userSessions(await adminToken(creds), user.id)).toHaveLength(0);
});

test('a refused account form is a GET of the page and the header signs out with a POST', async ({
  page,
}) => {
  await expectJavaScriptOff(page);
  const user = await newUser('nojs-prg');
  await signInDirect(page, user.email, user.password);

  await page.goto(account('password'));
  await page.locator('#new_password').fill('short');
  await page.locator('#password-form-submit').click();
  await expect(page.locator('[data-message-key="account.password_too_short"]')).toBeVisible();
  await expect(page).toHaveURL(
    (url) => url.pathname.endsWith('/ui/account/password') && url.searchParams.has('flow'),
  );
  await page.reload();
  await expect(page.locator('[data-message-key="account.password_too_short"]')).toHaveCount(0);

  // The 1.3 account layout is plain CSS: header bar, navigation and content render without JS,
  // and the "Sign out on all other devices" checkbox sits on one row with its label.
  await expect(page.locator('body.anvil-layout-account')).toHaveCount(1);
  await expect(page.locator('#account-header #sign-out-submit')).toBeVisible();
  await expect(page.locator('#account-nav #account-nav-password')).toHaveAttribute('aria-current', 'page');
  await expect(page.locator('main #account-content #password-form')).toBeVisible();
  await expect(page.locator('.anvil-check #revoke_others')).toBeVisible();

  // Sign out from the header: a POST form, then the CSRF-bound confirmation.
  await expect(page.locator('#form-sign-out')).toHaveAttribute('method', 'post');
  await page.locator('#sign-out-submit').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/logout'));
  await page.locator('#logout-confirm-submit').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/signed-out'));
  expect(await userSessions(await adminToken(creds), user.id)).toHaveLength(0);
});

test('the overview and the security page work without JavaScript', async ({ page }) => {
  await expectJavaScriptOff(page);
  const user = await newUser('nojs-overview');
  await signInDirect(page, user.email, user.password);

  await page.goto(`${anvilUrl()}/ui/account`);
  await expect(page).toHaveURL((url) => url.pathname === '/ui/account/');
  await expect(page.locator('#account-overview')).toBeVisible();
  await expect(page.locator('#overview-email')).toHaveText(user.email);
  await expect(page.locator('#overview-email-verified')).toBeVisible();
  await expect(page.locator('#overview-two-step')).toHaveAttribute('data-state', 'off');
  await expect(page.locator('#overview-sessions-count')).toBeVisible();
  await expect(page.locator('#account-nav-overview')).toHaveAttribute('aria-current', 'page');

  // The section links are plain links. 09.3-22: the list is the phone's "All settings" (from
  // 48rem the side navigation lists the same sections and the list is hidden).
  await expect(page.locator('#overview-links')).toBeHidden();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.locator('#overview-link-security').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/account/security'));
  await page.setViewportSize({ width: 1280, height: 720 });
  await expect(page.locator('#two-step-status')).toHaveAttribute('data-state', 'off');
  await expect(page.locator('#method-passkeys #passkeys-intro')).toBeVisible();
  await expect(page.locator('#method-totp #totp-begin-submit')).toBeVisible();
  // No orphan field: the passkey name field is hidden with its Add button.
  await expect(page.locator('#passkey-register-submit')).toBeHidden();
  await expect(page.locator('#label')).toBeHidden();
  await expect(page.locator('#passkey-register-nojs')).toBeVisible();

  // TOTP without JS; the status line and the recovery codes row follow.
  await enrolTotp(page);
  await page.goto(account('security'));
  await expect(page.locator('#two-step-status')).toHaveAttribute('data-state', 'on');
  await expect(page.locator('#method-recovery-codes #recovery-codes-count')).toHaveText('10');

  // Sign out from the overview header is still a POST.
  await page.goto(account(''));
  await expect(page.locator('#form-sign-out')).toHaveAttribute('method', 'post');
  await page.locator('#sign-out-submit').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/logout'));
  await page.locator('#logout-confirm-submit').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/signed-out'));
  expect(await userSessions(await adminToken(creds), user.id)).toHaveLength(0);
});

test('on a phone the current account section is visible without JavaScript', async ({ page }) => {
  await expectJavaScriptOff(page);
  const user = await newUser('nojs-phone-nav');
  await signInDirect(page, user.email, user.password);
  await page.setViewportSize({ width: 390, height: 844 });
  for (const path of ['', 'profile', 'email', 'password', 'security', 'sessions', 'apps', 'linked', 'attributes']) {
    await page.goto(account(path));
    // Linked accounts and Attributes have no navigation entry (so no current item) when the
    // tenant has no connections or no user-editable attributes.
    if (!['linked', 'attributes'].includes(path) || (await page.locator('#account-nav [aria-current="page"]').count()) > 0) {
      await expectCurrentNavItemVisible(page);
    }
    await expectNoHorizontalOverflow(page, 390);
    // 09.3-22: the group label, "All settings" and no navigation on the overview, without JavaScript.
    await expectPhoneAccountNav(page);
  }
  // The other sections stay one tap away: "All settings" leads to the overview's section links,
  // which come before the cards.
  await page.goto(account('sessions'));
  await page.locator('#account-nav-all').click();
  await expect(page).toHaveURL((url) => url.pathname === '/ui/account/' && url.hash === '#overview-links');
  for (const section of ['profile', 'email', 'password', 'security', 'sessions', 'apps']) {
    await expect(page.locator(`#overview-link-${section}`)).toBeVisible();
  }
  await expect(page.locator('#overview-links')).toBeInViewport();
});

test('a console administrator without 2-step verification is warned, without JavaScript, on a phone', async ({
  page,
}) => {
  await expectJavaScriptOff(page);
  const admin = { email: randomEmail('nojs-admin-2step'), password: randomPassword() };
  await createConsoleAdmin(await adminToken(creds), admin);
  await page.goto(`${anvilUrl()}/t/system/ui/login`);
  await login(page, admin.email, admin.password);
  await expect(page.locator('#message-body')).toHaveAttribute('data-message-key', 'login.signed_in');
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${anvilUrl()}/t/system/ui/account/security`);
  await expect(page.locator('#two-step-status .anvil-status-warn')).toHaveText('Off');
  await expect(page.locator('#two-step-warning')).toHaveText(
    'Console administrators should turn on 2-step verification.',
  );
  await expect(page.locator('#two-step-warning')).toHaveClass(/anvil-callout-warning/);
  await expectCurrentNavItemVisible(page);
  await expectNoHorizontalOverflow(page, 390);
  // The set-up action is an anchor to the authenticator app row: it works without JavaScript.
  await page.locator('#two-step-cta').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/t/system/ui/account/security') && url.hash === '#totp');
  await expect(page.locator('#totp-begin-submit')).toBeVisible();
  await page.goto(`${anvilUrl()}/t/system/ui/account/`);
  await expect(page.locator('#two-step-warning')).toBeVisible();
  await expect(page.locator('#overview-two-step')).toHaveClass(/anvil-status-warn/);
});
