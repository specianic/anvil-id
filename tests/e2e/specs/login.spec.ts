// Hosted login page: a wrong password gets the generic message, and the page loads nothing from
// any host other than AnvilID itself. The first field has the initial focus, an empty submit
// asks for the address, and with email sign-in on there is one address field (plan 07.1-13).
// 09.3-15: after a failed sign-in the error is above the fields and the password has the focus;
// a sign-in for an app says "to continue to <app>"; the signed-in page names the account.
// 09.3-22: "Manage your account" stays on one line at 1440 and 390 px (R2); one rule above the
// passkey "or" (R3); the console sign-in names the console like its brand (R9).
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test, type Page } from '@playwright/test';
import {
  adminToken,
  anvilUrl,
  createClient,
  createUser,
  login,
  randomEmail,
  randomPassword,
  sharedManagementCredential,
  type ManagementCredential,
} from '../lib/anvil';
import { createEmailSignInTenant, deleteTenant, requestEmailCode } from '../lib/email-code';

let creds: ManagementCredential;

test.beforeAll(async ({ browser }) => {
  creds = await sharedManagementCredential(browser);
});

test('wrong password shows the generic message and the page makes no external requests', async ({
  page,
}) => {
  const email = randomEmail('login');
  const password = randomPassword();
  const token = await adminToken(creds);
  await createUser(token, { email, password, email_verified: true });

  const allowed = new URL(anvilUrl()).host;
  const foreign: string[] = [];
  page.on('request', (req) => {
    const url = new URL(req.url());
    if (url.protocol !== 'data:' && url.host !== allowed) {
      foreign.push(req.url());
    }
  });

  await page.goto(`${anvilUrl()}/ui/login`);
  await expect(page.locator('form#login')).toBeVisible();
  await login(page, email, randomPassword());
  const wrongPassword = page.locator('[data-message-key="login.invalid_credentials"]');
  await expect(wrongPassword).toBeVisible();
  // Post/Redirect/Get: the error page is a GET of the flow, with the identifier kept.
  await expect(page).toHaveURL(/\/ui\/login\?flow=/);
  await expect(page.locator('#identifier')).toHaveValue(email);
  // The error sits above the fields and the password field has the focus (no JavaScript needed:
  // autofocus).
  await expect(page.locator('#password')).toBeFocused();
  const errorBox = await page.locator('#login .anvil-form-error').boundingBox();
  const fieldBox = await page.locator('#identifier').boundingBox();
  expect(errorBox && fieldBox && errorBox.y + errorBox.height <= fieldBox.y, 'error above the fields').toBe(true);
  const wrongText = (await wrongPassword.textContent())?.trim();

  // An unknown account gets the identical message.
  await login(page, randomEmail('nobody'), randomPassword());
  const unknown = page.locator('[data-message-key="login.invalid_credentials"]');
  await expect(unknown).toBeVisible();
  expect((await unknown.textContent())?.trim()).toBe(wrongText);

  // The password is never echoed back into the form.
  await expect(page.locator('#password')).toHaveValue('');

  // The right password signs in.
  await login(page, email, password);
  await expect(page.locator('#message-body')).toHaveAttribute('data-message-key', 'login.signed_in');
  // The signed-in page says who and where, and leads to the account first.
  await expect(page.locator('#page-heading')).toHaveText("You're signed in");
  await expect(page.locator('#message-body')).toHaveText(`Signed in as ${email} at Default.`);
  await expect(page.locator('#link-account')).toHaveText('Manage your account');
  await expect(page.locator('#link-account')).toHaveAttribute('href', /\/ui\/account\/$/);
  await expect(page.locator('#sign-out-submit')).toHaveClass(/anvil-button-secondary/);

  expect(foreign, 'requests to hosts other than AnvilID').toEqual([]);
});

test('a sign-in for an app says "to continue to" that app', async ({ page }) => {
  const token = await adminToken(creds);
  const redirectUri = 'http://localhost:9/cb';
  const client = await createClient(token, {
    name: 'Continue Demo',
    client_type: 'public',
    application_type: 'web',
    auth_method: 'none',
    redirect_uris: [redirectUri],
    grant_types: ['authorization_code'],
    scopes: ['openid'],
  });
  const url = new URL(`${anvilUrl()}/authorize`);
  url.search = new URLSearchParams({
    client_id: client.client_id,
    response_type: 'code',
    scope: 'openid',
    redirect_uri: redirectUri,
    state: 'continue-to',
    code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    code_challenge_method: 'S256',
  }).toString();
  await page.goto(url.href);
  await expect(page.locator('form#login')).toBeVisible();
  await expect(page.locator('#continue-to')).toHaveText('to continue to Continue Demo');
  // Without an app there is nothing to name.
  await page.goto(`${anvilUrl()}/ui/login`);
  await expect(page.locator('#continue-to')).toHaveCount(0);
});

test('sign-in page: initial focus, empty submit asks for the address, one email field', async ({
  page,
  browser,
}) => {
  await page.goto(`${anvilUrl()}/ui/login`);
  // U-L2: the first field has the focus.
  await expect(page.locator('#identifier')).toBeFocused();

  // U-L1: an empty submit asks for the address instead of saying "incorrect".
  await page.locator('#login-submit').click();
  await expect(page).toHaveURL(/\/ui\/login\?flow=/);
  await expect(page.locator('[data-message-key="signin.identifier_required"]')).toBeVisible();
  await expect(page.locator('[data-message-key="login.invalid_credentials"]')).toHaveCount(0);

  // U-M7: with email sign-in on, one address field serves both the password and the email code.
  const tok = await adminToken(await sharedManagementCredential(browser));
  const tenant = await createEmailSignInTenant(tok, 'login-onefield');
  try {
    const signIn = await browser.newPage();
    try {
      await signIn.goto(`${tenant.base}/ui/login`);
      await expect(signIn.locator('input[type=email]')).toHaveCount(1);
      await expect(signIn.locator('#email-code-request-submit')).toBeVisible();
      await expect(signIn.locator('#email-code-email')).toHaveCount(0);
      await requestEmailCode(signIn, randomEmail('onefield'));
    } finally {
      await signIn.close();
    }
  } finally {
    await deleteTenant(tok, tenant.slug);
  }
});

/** The boxes of the visible actions (buttons and button links) of the action row `row`. */
async function actionBoxes(page: Page, row: string): Promise<{ x: number; y: number; width: number; height: number }[]> {
  const actions = page.locator(`${row} > a, ${row} > button, ${row} > form > button`);
  const boxes: { x: number; y: number; width: number; height: number }[] = [];
  for (const action of await actions.all()) {
    const box = await action.boundingBox();
    if (box) boxes.push(box);
  }
  return boxes;
}

/** Every visible link inside `main` has at least the body text size (15 px). */
async function expectBodySizeLinks(page: Page): Promise<void> {
  const small = await page.evaluate(() =>
    Array.from(document.querySelectorAll('main a'))
      .filter((a) => {
        const r = a.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      })
      .map((a) => ({ id: a.id || a.textContent?.trim() || '', size: parseFloat(getComputedStyle(a).fontSize) }))
      .filter((l) => l.size < 15),
  );
  expect(small, `links below 15 px on ${page.url()}`).toEqual([]);
}

test('signed-in page: one action row, equal heights and a gap on desktop, stacked on a phone (N1)', async ({
  page,
}) => {
  const email = randomEmail('actions');
  const password = randomPassword();
  await createUser(await adminToken(creds), { email, password, email_verified: true });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${anvilUrl()}/ui/login`);
  await login(page, email, password);
  await expect(page.locator('#message-body')).toHaveAttribute('data-message-key', 'login.signed_in');
  const row = page.locator('#message-actions');
  await expect(row.locator('#link-account')).toBeVisible();
  await expect(row.locator('#form-sign-out #sign-out-submit')).toBeVisible();

  const desktop = await actionBoxes(page, '#message-actions');
  expect(desktop.length).toBe(2);
  const [first, second] = desktop;
  expect(Math.abs(first.height - second.height), 'same height').toBeLessThanOrEqual(1);
  expect(Math.abs(first.y - second.y), 'one row').toBeLessThanOrEqual(1);
  expect(second.x - (first.x + first.width), 'gap between the buttons').toBeGreaterThanOrEqual(8);
  await expectBodySizeLinks(page);
  await expectOneLineLabel(page, '#link-account', 1440);

  await page.setViewportSize({ width: 390, height: 844 });
  const rowBox = await row.boundingBox();
  const phone = await actionBoxes(page, '#message-actions');
  expect(phone.length).toBe(2);
  expect(phone[1].y, 'stacked').toBeGreaterThanOrEqual(phone[0].y + phone[0].height);
  for (const box of phone) {
    expect(Math.abs(box.width - (rowBox?.width ?? 0)), 'full width').toBeLessThanOrEqual(1);
  }
  await expectOneLineLabel(page, '#link-account', 390);
});

/** 09.3-22 (R2): the label of the button `selector` is one line (one line box, no wrap). */
async function expectOneLineLabel(page: Page, selector: string, width: number): Promise<void> {
  const lines = await page.locator(selector).evaluate((el) => {
    const r = document.createRange();
    r.selectNodeContents(el);
    const tops = new Set(Array.from(r.getClientRects()).map((b) => Math.round(b.top)));
    return { lines: tops.size, height: el.getBoundingClientRect().height };
  });
  expect(lines.lines, `${selector} label on one line at ${width} px`).toBe(1);
  expect(lines.height, `${selector} is one button line high at ${width} px`).toBeLessThanOrEqual(46);
}

test('one rule above the passkey "or" divider (R3)', async ({ page }) => {
  await page.goto(`${anvilUrl()}/ui/login`);
  await expect(page.locator('#login-passkey-or')).toBeVisible();
  // The divider draws its own rules; the passkey form has no rule of its own above it.
  await expect(page.locator('#login-passkey')).toHaveCSS('border-top-style', 'none');
  await expect(page.locator('#login-passkey')).toHaveCSS('padding-top', '0px');
  // The empty status line takes no space.
  await expect(page.locator('#login-passkey-status')).toBeHidden();
});

test('the console sign-in names the console one way (R9)', async ({ page }) => {
  await page.goto(`${anvilUrl()}/console/`);
  await expect(page).toHaveURL((url) => url.pathname.startsWith('/t/system/ui/login'));
  await expect(page.locator('.anvil-brand-row .anvil-tenant')).toHaveText('AnvilID console');
  await expect(page.locator('#continue-to')).toHaveText('to continue to AnvilID console');
  await expect(page.locator('main')).not.toContainText('AnvilID Console');
});

test('help and way-forward links use the body text size on the sign-in side', async ({ page }) => {
  for (const path of ['/ui/login', '/ui/registration', '/ui/recovery', '/e2e-no-such-page']) {
    await page.goto(`${anvilUrl()}${path}`);
    await expect(page.locator('h1')).toHaveCount(1);
    await expectBodySizeLinks(page);
  }
});
