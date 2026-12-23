// UI-02 checks axe cannot make (research Pitfall 15): keyboard operation, visible and unobscured
// focus (WCAG 2.4.7, 2.4.11), autocomplete purposes (1.3.5), paste allowed into credential fields
// (3.3.8 accessible authentication), target size (2.5.8) and errors that are programmatically
// linked and announced (3.3.1, 4.1.3).
//
// 0.2 pages (plan 03-27): second factor (one-time-code autocomplete, paste, recovery-code disclosure
// by keyboard), consent buttons, account security / TOTP enrolment / recovery codes, sessions and
// connected apps (tab order follows the DOM, visible unobscured focus, 24 px targets).
//
// 07.1-18: the console's keyboard order (skip link, tenant switcher, Sign out, navigation; C-L8).
// 09.3-06: Sign out moved into the account menu; the order is skip link, tenant switcher, account
// menu trigger, navigation.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:net';
import { expect, test, type Browser, type Page } from '@playwright/test';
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
} from '../lib/anvil';
import { consoleSignIn } from '../lib/console-ux';
import { totp } from '../lib/totp';

/** The account navigation, in DOM order (themes/default/templates/account_base.html, 09.3-13):
 * Overview first; Linked accounts only when the tenant has upstream connections, Attributes only
 * when it defines user-editable attributes (both are optional below). */
const ACCOUNT_NAV = [
  'account-nav-overview',
  'account-nav-profile',
  'account-nav-email',
  'account-nav-password',
  'account-nav-security',
  'account-nav-sessions',
  'account-nav-apps',
  'account-nav-organizations',
];
const ACCOUNT_NAV_OPTIONAL = ['account-nav-linked', 'account-nav-attributes'];

/** What every signed-in account page starts with, in DOM order: the account header
 * (#account-header: #link-console "Back to console" in the system tenant only, then the sign-out
 * button; no back-to-app link without a client_id), then the account navigation (09.3-03 layout:
 * header and navigation sit before <main>). 09.3-18: below 48rem the navigation shows only the
 * current section's group, so on the mobile viewport the hidden items are no tab stops (the
 * desktop sequence keeps every item, in the same DOM order). 09.3-22: the navigation ends with
 * "All settings" (#account-nav-all): the phone's last navigation stop, hidden on desktop; on a
 * phone Overview is hidden ("All settings" leads there) and the overview has no navigation. */
async function accountChrome(page: Page): Promise<string[]> {
  const present = async (id: string) => (await page.locator(`[id="${id}"]`).count()) > 0;
  const shown = async (id: string) => page.locator(`[id="${id}"]`).isVisible();
  const chrome = (await present('link-console')) ? ['link-console'] : [];
  chrome.push('sign-out-submit');
  const desktop = (page.viewportSize()?.width ?? 1280) >= 768;
  for (const id of [...ACCOUNT_NAV, ...ACCOUNT_NAV_OPTIONAL]) {
    if (!(await present(id))) continue;
    if (desktop) {
      expect(await shown(id), `#${id} is shown on desktop`).toBe(true);
      chrome.push(id);
    } else if (await shown(id)) {
      chrome.push(id);
    }
  }
  if (desktop) {
    expect(await shown('account-nav-all'), '#account-nav-all is hidden on desktop').toBe(false);
  } else {
    const marked = page.locator('#account-nav [aria-current="page"]');
    const current = (await marked.count()) > 0 ? await marked.getAttribute('id') : null;
    if (await present('account-overview')) {
      // The overview's own section list comes first instead.
      expect(chrome, 'no navigation on the phone overview').toEqual(chrome.slice(0, chrome.indexOf('sign-out-submit') + 1));
    } else {
      expect(chrome, 'Overview is hidden on a phone').not.toContain('account-nav-overview');
      if (current) expect(chrome).toContain(current);
      expect(await shown('account-nav-all'), '#account-nav-all is shown on a phone').toBe(true);
      chrome.push('account-nav-all');
    }
  }
  return chrome;
}

test.beforeAll(async ({ browser }) => {
  // Make sure the instance is installed (setup completed once for the whole run).
  await sharedManagementCredential(browser);
});

/** The id of the focused element (or its tag name when it has no id). */
function focusedId(page: Page): Promise<string> {
  return page.evaluate(() => {
    const el = document.activeElement;
    return el ? el.id || el.tagName.toLowerCase() : '';
  });
}

/** Asserts the focused element shows a focus indicator and is not hidden behind other content. */
async function expectVisibleFocus(page: Page): Promise<void> {
  const info = await page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null;
    if (!el || el === document.body) return null;
    const style = getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    const top = document.elementFromPoint(cx, cy);
    return {
      id: el.id,
      outlineStyle: style.outlineStyle,
      outlineWidth: Number.parseFloat(style.outlineWidth),
      boxShadow: style.boxShadow,
      // A multi-line text field is the exception: on focus the browser scrolls its caret into
      // view, not the whole box, so a tall textarea near the bottom edge may extend past it. Its
      // top edge and first line (where the caret lands) must then be in view.
      inViewport:
        rect.top >= 0 &&
        rect.left >= 0 &&
        rect.right <= innerWidth &&
        (rect.bottom <= innerHeight ||
          (el instanceof HTMLTextAreaElement &&
            rect.top +
              Number.parseFloat(style.borderTopWidth) +
              Number.parseFloat(style.paddingTop) +
              (Number.parseFloat(style.lineHeight) || 1.2 * Number.parseFloat(style.fontSize)) <=
              innerHeight)),
      geometry: `rect ${JSON.stringify(rect)}, viewport ${innerWidth}x${innerHeight}, scrollY ${scrollY}, page height ${document.documentElement.scrollHeight}`,
      unobscured: top !== null && (top === el || el.contains(top)),
    };
  });
  expect(info, 'an element has focus').not.toBeNull();
  const indicator =
    (info!.outlineStyle !== 'none' && info!.outlineWidth > 0) || info!.boxShadow !== 'none';
  expect(indicator, `focus indicator on #${info!.id}`).toBe(true);
  expect(info!.inViewport, `#${info!.id} scrolled into view (${info!.geometry})`).toBe(true);
  expect(info!.unobscured, `#${info!.id} not obscured`).toBe(true);
}

/** The page loads with initial focus (autofocus) on `id`, shown with a visible indicator. */
async function expectInitialFocus(page: Page, id: string): Promise<void> {
  await expect.poll(() => focusedId(page), `initial focus on #${id}`).toBe(id);
  await expectVisibleFocus(page);
}

/** Tabs from the current focus and returns the ids of the next `n` focused elements. */
async function tabSequence(page: Page, n: number): Promise<string[]> {
  const ids: string[] = [];
  for (let i = 0; i < n; i += 1) {
    await page.keyboard.press('Tab');
    await expectVisibleFocus(page);
    ids.push(await focusedId(page));
  }
  return ids;
}

/** Interactive controls are at least 24x24 CSS px (WCAG 2.5.8). */
async function expectTargetSizes(page: Page): Promise<void> {
  const small = await page.evaluate(() =>
    Array.from(
      document.querySelectorAll<HTMLElement>('main a, main button, main input:not([type=hidden])'),
    )
      .map((el) => ({ id: el.id || el.tagName, rect: el.getBoundingClientRect() }))
      .filter(({ rect }) => rect.width < 24 || rect.height < 24)
      .map(({ id, rect }) => `${id} ${rect.width}x${rect.height}`),
  );
  expect(small, 'controls smaller than 24x24 CSS px').toEqual([]);
}

/** Pasting into the field is not cancelled by the page. */
async function expectPasteAllowed(page: Page, selector: string): Promise<void> {
  const prevented = await page.locator(selector).evaluate((el) => {
    const data = new DataTransfer();
    data.setData('text/plain', 'pasted-secret');
    const event = new ClipboardEvent('paste', {
      clipboardData: data,
      bubbles: true,
      cancelable: true,
    });
    return !el.dispatchEvent(event);
  });
  expect(prevented, `paste into ${selector} is not prevented`).toBe(false);
  await expect(page.locator(selector)).not.toHaveAttribute('onpaste', /.*/);
}

for (const vp of [
  { name: 'desktop', width: 1280, height: 800 },
  { name: 'mobile', width: 375, height: 812 },
]) {
  test.describe(`${vp.name} viewport`, () => {
    test.use({ viewport: { width: vp.width, height: vp.height } });

    test('login: tab order, visible focus, autocomplete, paste, Enter submits, announced error', async ({
      page,
    }) => {
      await page.goto(`${anvilUrl()}/ui/login`);
      await expect(page.locator('form#login')).toBeVisible();

      const links = await page.locator('main nav a').evaluateAll((els) => els.map((e) => e.id));
      // The passkey button (03-20) is revealed only when webauthn.js finds WebAuthn support, so it
      // is in the tab order in the JS project and absent in the no-JS one.
      const passkey = (await page.locator('#login-passkey-submit').isVisible())
        ? ['login-passkey-submit']
        : [];
      // "Lost your passkey? Sign in with a code" (1.5, both fallbacks since 1.6) follows the passkey
      // button while the tenant allows the authenticator app or recovery codes (on by default).
      const recovery = (await page.locator('#login-recovery-code-start-submit').isVisible())
        ? ['login-recovery-code-start-submit']
        : [];
      // The first field has initial focus (U-L2); Tab then walks the rest in DOM order.
      await expectInitialFocus(page, 'identifier');
      const order = await tabSequence(page, 2 + passkey.length + recovery.length + links.length);
      expect(order).toEqual(['password', 'login-submit', ...passkey, ...recovery, ...links]);

      await expect(page.locator('#identifier')).toHaveAttribute('autocomplete', 'username');
      await expect(page.locator('#password')).toHaveAttribute('autocomplete', 'current-password');
      await expect(page.locator('label[for="identifier"]')).toBeVisible();
      await expect(page.locator('label[for="password"]')).toBeVisible();
      await expectPasteAllowed(page, '#identifier');
      await expectPasteAllowed(page, '#password');
      await expectTargetSizes(page);

      // Keyboard only: type into the fields and submit with Enter.
      await page.locator('#identifier').focus();
      await page.keyboard.type(randomEmail('kbd'));
      await page.keyboard.press('Tab');
      await page.keyboard.type(randomPassword());
      await page.keyboard.press('Enter');
      const error = page.locator('[data-message-key="login.invalid_credentials"]');
      await expect(error).toBeVisible();
      await expect(error).toHaveAttribute('role', 'alert');

      // After the round trip the identifier is kept and the password field has initial focus
      // (09.3-15); the form stays operable by keyboard.
      await expectInitialFocus(page, 'password');
      const again = await tabSequence(page, 1);
      expect(again).toEqual(['login-submit']);
    });

    test('registration: tab order, autocomplete, paste, field errors linked and announced', async ({
      page,
    }) => {
      await page.goto(`${anvilUrl()}/ui/registration`);
      await expect(page.locator('form#registration')).toBeVisible();

      const links = await page.locator('main nav a').evaluateAll((els) => els.map((e) => e.id));
      // The fields in form order (the theme decides whether name or email comes first), then submit.
      const fields = await page
        .locator('form#registration input:not([type=hidden])')
        .evaluateAll((els) => els.map((e) => e.id));
      expect([...fields].sort()).toEqual(['email', 'name', 'password']);
      const order = await tabSequence(page, 4 + links.length);
      expect(order).toEqual([...fields, 'registration-submit', ...links]);

      await expect(page.locator('#email')).toHaveAttribute('autocomplete', 'email');
      await expect(page.locator('#name')).toHaveAttribute('autocomplete', 'name');
      await expect(page.locator('#password')).toHaveAttribute('autocomplete', 'new-password');
      await expectPasteAllowed(page, '#email');
      await expectPasteAllowed(page, '#password');
      await expectTargetSizes(page);

      // Submit the empty form with Enter from the email field: errors are linked to their fields.
      await page.locator('#email').focus();
      await page.keyboard.press('Enter');
      const invalid = page.locator('form#registration input[aria-invalid="true"]');
      await expect(invalid.first()).toBeVisible();
      for (const input of await invalid.all()) {
        const describedBy = (await input.getAttribute('aria-describedby')) ?? '';
        expect(describedBy, 'invalid input has aria-describedby').not.toBe('');
        // Every linked message is shown; at least one is the announced error (a field may also
        // link a hint, e.g. the password length rule, which is not an alert).
        let alerts = 0;
        for (const id of describedBy.split(/\s+/)) {
          const msg = page.locator(`[id="${id}"]`);
          await expect(msg).toBeVisible();
          if ((await msg.getAttribute('role')) === 'alert') alerts += 1;
        }
        expect(alerts, `an announced error among ${describedBy}`).toBeGreaterThan(0);
      }
      // Tabbing from the top lands on the form's first field again.
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
      await page.locator('body').focus();
      const first = await tabSequence(page, 1);
      expect(first).toEqual([fields[0]]);
    });

    test('recovery: autocomplete and keyboard submit', async ({ page }) => {
      await page.goto(`${anvilUrl()}/ui/recovery`);
      const order = await tabSequence(page, 2);
      expect(order).toEqual(['email', 'recovery-submit']);
      await expect(page.locator('#email')).toHaveAttribute('autocomplete', 'email');
      await expectTargetSizes(page);
      await page.locator('#email').focus();
      await page.keyboard.type(randomEmail('kbd-rec'));
      await page.keyboard.press('Enter');
      await expect(page.locator('#message-body')).toHaveAttribute('data-message-key', 'recovery.sent');
      await expectTargetSizes(page);
    });
  });
}

// ---------------------------------------------------------------------------------------------
// Helpers for the 0.2 pages.

/** The ids (or tag names) of the visible focusable controls inside `root` (default <main>), in
 * DOM order. Account pages pass `body`: their header and navigation sit outside <main>. */
function domFocusOrder(page: Page, root = 'main'): Promise<string[]> {
  return page.evaluate((root) => {
    const container = document.querySelector(root);
    if (!container) return [];
    return Array.from(
      container.querySelectorAll<HTMLElement>(
        'a[href], button, input:not([type=hidden]), textarea, select, summary',
      ),
    )
      .filter((el) => el.checkVisibility() && el.tabIndex >= 0)
      .map((el) => el.id || el.tagName.toLowerCase());
  }, root);
}

/** Tabbing from the top of the page visits exactly the visible controls, in DOM order. */
async function expectDomTabOrder(page: Page, root = 'main'): Promise<string[]> {
  const expected = await domFocusOrder(page, root);
  expect(expected.length, 'page has focusable controls').toBeGreaterThan(0);
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  const order = await tabSequence(page, expected.length);
  expect(order).toEqual(expected);
  return order;
}

/** <summary> disclosures are also targets of at least 24x24 CSS px. */
async function expectSummaryTargetSizes(page: Page): Promise<void> {
  const small = await page.evaluate(() =>
    Array.from(document.querySelectorAll<HTMLElement>('main summary'))
      .map((el) => el.getBoundingClientRect())
      .filter((r) => r.width < 24 || r.height < 24)
      .map((r) => `${r.width}x${r.height}`),
  );
  expect(small, 'summaries smaller than 24x24 CSS px').toEqual([]);
}

async function newUser(browser: Browser, prefix: string): Promise<{ email: string; password: string }> {
  const creds = await sharedManagementCredential(browser);
  const email = randomEmail(prefix);
  const password = randomPassword();
  await createUser(await adminToken(creds), { email, password, email_verified: true });
  return { email, password };
}

async function signIn(page: Page, email: string, password: string): Promise<void> {
  await page.goto(`${anvilUrl()}/ui/login`);
  await login(page, email, password);
  await expect(page.locator('form#login')).toHaveCount(0);
}

/** Enrols an authenticator app for the signed-in user of `page`; returns its base32 secret. */
async function enrolTotp(page: Page): Promise<string> {
  await page.goto(`${anvilUrl()}/ui/account/security`);
  await page.locator('#totp-begin-submit').click();
  const secret = ((await page.locator('#totp-secret').textContent()) ?? '').replace(/\s+/g, '');
  await page.locator('#code').fill(totp(secret));
  await page.locator('#totp-confirm-submit').click();
  await expect(page.locator('#recovery-codes li')).toHaveCount(10);
  return secret;
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => {
        if (addr && typeof addr === 'object') resolve(addr.port);
        else reject(new Error('no port'));
      });
    });
  });
}

const PHASE3_VIEWPORTS = [
  { name: 'desktop', width: 1280, height: 800 },
  { name: 'mobile', width: 375, height: 812 },
] as const;

for (const vp of PHASE3_VIEWPORTS) {
  test.describe(`${vp.name} viewport, 0.2 pages`, () => {
    test.use({ viewport: { width: vp.width, height: vp.height } });

    test('second factor: tab order, one-time-code, paste, disclosure by keyboard, announced error', async ({
      page,
      browser,
    }) => {
      const user = await newUser(browser, 'kbd-2fa');
      const setup = await browser.newContext();
      let secret = '';
      try {
        const p = await setup.newPage();
        await signIn(p, user.email, user.password);
        secret = await enrolTotp(p);
      } finally {
        await setup.close();
      }

      await page.goto(`${anvilUrl()}/ui/login`);
      await login(page, user.email, user.password);
      await expect(page.locator('form#second-factor')).toBeVisible();

      const order = await expectDomTabOrder(page);
      expect(order).toEqual(['code', 'summary', 'second-factor-submit', 'link-login']);
      // WCAG 3.3.8: the code field supports autofill of one-time codes and allows paste.
      await expect(page.locator('#code')).toHaveAttribute('autocomplete', 'one-time-code');
      await expect(page.locator('#code')).toHaveAttribute('inputmode', 'numeric');
      await expectPasteAllowed(page, '#code');
      await expectTargetSizes(page);
      await expectSummaryTargetSizes(page);

      // The recovery-code disclosure opens with the keyboard and its field joins the tab order.
      await page.locator('#recovery-code-toggle > summary').focus();
      await page.keyboard.press('Enter');
      await expect(page.locator('#recovery-code-toggle')).toHaveAttribute('open', '');
      await page.keyboard.press('Tab');
      expect(await focusedId(page)).toBe('recovery_code');
      await expectVisibleFocus(page);
      await expectPasteAllowed(page, '#recovery_code');
      await page.keyboard.press('Shift+Tab');
      await page.keyboard.press('Space');
      await expect(page.locator('#recovery-code-toggle')).not.toHaveAttribute('open', '');

      // A wrong code typed and submitted with Enter: the error is linked and announced.
      const now = Date.now() / 1000;
      const valid = new Set([totp(secret, now - 30), totp(secret, now), totp(secret, now + 30)]);
      let wrong = '000000';
      for (let n = 1; valid.has(wrong); n += 1) wrong = String(n).padStart(6, '0');
      await page.locator('#code').focus();
      await page.keyboard.type(wrong);
      await page.keyboard.press('Enter');
      const error = page.locator('[data-message-key="login.second_factor_invalid"]');
      await expect(error).toBeVisible();
      await expect(error).toHaveAttribute('role', 'alert');
      const describedBy = (await page.locator('#code').getAttribute('aria-describedby')) ?? '';
      expect(describedBy.split(/\s+/)).toContain((await error.getAttribute('id')) ?? '?');

      // The right code by keyboard signs in.
      await page.locator('#code').focus();
      await page.keyboard.type(totp(secret, Date.now() / 1000 + 30));
      await page.keyboard.press('Enter');
      await expect(page.locator('form#second-factor')).toHaveCount(0);
    });

    test('consent: Allow and Deny reachable in order, Enter submits', async ({ page, browser }) => {
      const user = await newUser(browser, 'kbd-consent');
      const creds = await sharedManagementCredential(browser);
      const redirectUri = `http://localhost:${await freePort()}/cb`;
      const client = await createClient(
        await adminToken(creds),
        {
          name: 'keyboard consent client',
          client_type: 'confidential',
          application_type: 'web',
          auth_method: 'client_secret_basic',
          redirect_uris: [redirectUri],
          grant_types: ['authorization_code'],
          scopes: ['openid', 'email'],
        },
        'default',
        'required',
      );
      await signIn(page, user.email, user.password);
      const authorize = new URL(`${anvilUrl()}/authorize`);
      authorize.search = new URLSearchParams({
        client_id: client.client_id,
        response_type: 'code',
        scope: 'openid email',
        redirect_uri: redirectUri,
        state: randomBytes(12).toString('base64url'),
        code_challenge: createHash('sha256').update(randomBytes(32)).digest('base64url'),
        code_challenge_method: 'S256',
      }).toString();
      await page.goto(authorize.href);
      await expect(page.locator('form#consent-form')).toBeVisible();

      const order = await expectDomTabOrder(page);
      expect(order).toEqual(['consent-other', 'consent-allow', 'consent-deny']);
      await expectTargetSizes(page);

      // Deny with the keyboard: the browser is sent to the redirect URI with access_denied.
      const redirected = page.waitForRequest((req) => req.url().startsWith(redirectUri));
      await page.locator('#consent-deny').focus();
      await page.keyboard.press('Enter');
      expect(new URL((await redirected).url()).searchParams.get('error')).toBe('access_denied');
    });

    test('account security, TOTP enrolment and recovery codes: tab order, focus, targets', async ({
      page,
      browser,
    }) => {
      const user = await newUser(browser, 'kbd-sec');
      await signIn(page, user.email, user.password);

      await page.goto(`${anvilUrl()}/ui/account/security`);
      const ACCOUNT_CHROME = await accountChrome(page);
      // A default-tenant user: no way back to the console.
      expect(ACCOUNT_CHROME).not.toContain('link-console');
      const overview = await expectDomTabOrder(page, 'body');
      expect(overview.slice(0, ACCOUNT_CHROME.length)).toEqual(ACCOUNT_CHROME);
      expect(overview).toContain('totp-begin-submit');
      // 09.3-18: "2-step verification: Off" has its set-up action first in the content, and it
      // moves the keyboard user to the authenticator app row.
      expect(overview[ACCOUNT_CHROME.length], `tab stops: ${overview.join(' > ')}`).toBe('two-step-cta');
      await page.locator('#two-step-cta').focus();
      await page.keyboard.press('Enter');
      await expect(page).toHaveURL((url) => url.hash === '#totp');
      await expectTargetSizes(page);

      // Start enrolment by keyboard.
      await page.locator('#totp-begin-submit').focus();
      await page.keyboard.press('Enter');
      await expect(page.locator('#totp-qr')).toBeVisible();
      const enrol = await expectDomTabOrder(page, 'body');
      expect(enrol.slice(ACCOUNT_CHROME.length)).toEqual([
        'link-otpauth',
        'code',
        'totp-confirm-submit',
        'link-account-security',
      ]);
      await expect(page.locator('#code')).toHaveAttribute('autocomplete', 'one-time-code');
      await expectPasteAllowed(page, '#code');
      await expectTargetSizes(page);

      const secret = ((await page.locator('#totp-secret').textContent()) ?? '').replace(/\s+/g, '');
      await page.locator('#code').focus();
      await page.keyboard.type(totp(secret));
      await page.keyboard.press('Enter');
      await expect(page.locator('#recovery-codes li')).toHaveCount(10);
      const codes = await expectDomTabOrder(page, 'body');
      expect(codes.slice(ACCOUNT_CHROME.length)).toEqual(['recovery-codes-text', 'link-account-security']);
      await expectTargetSizes(page);

      await page.locator('#link-account-security').focus();
      await page.keyboard.press('Enter');
      await expect(page.locator('#recovery-codes-count')).toHaveText('10');
      const enrolled = await expectDomTabOrder(page, 'body');
      expect(enrolled).toContain('recovery-codes-regenerate-submit');
      // 09.3-13 method rows: the authenticator app's Remove comes before regenerating recovery codes.
      const removeTotp = enrolled.findIndex((id) => /^credential-delete-.+-submit$/.test(id));
      expect(removeTotp, `tab stops: ${enrolled.join(' > ')}`).toBeGreaterThan(-1);
      expect(removeTotp).toBeLessThan(enrolled.indexOf('recovery-codes-regenerate-submit'));
      await expectTargetSizes(page);
    });

    test('sessions and connected apps: table actions in order, visible focus, targets', async ({
      page,
      browser,
    }) => {
      const user = await newUser(browser, 'kbd-sess');
      const other = await browser.newContext();
      try {
        await signIn(await other.newPage(), user.email, user.password);
        await signIn(page, user.email, user.password);
        await page.goto(`${anvilUrl()}/ui/account/sessions`);
        await expect(page.locator('#session-list tbody tr')).toHaveCount(2);
        const ACCOUNT_CHROME = await accountChrome(page);
        const order = await expectDomTabOrder(page, 'body');
        expect(order.slice(0, ACCOUNT_CHROME.length)).toEqual(ACCOUNT_CHROME);
        // 09.3-14: "Sign out all other sessions" sits above the table, before the per-session buttons.
        const perSession = order.filter((id) => /^session-revoke-.+-submit$/.test(id));
        expect(perSession).toHaveLength(2);
        expect(order.indexOf('sessions-revoke-others-submit'), `tab stops: ${order.join(' > ')}`).toBeGreaterThan(-1);
        expect(order.indexOf('sessions-revoke-others-submit')).toBeLessThan(order.indexOf(perSession[0]));
        await expectTargetSizes(page);

        // Sign out the other session with the keyboard.
        const otherButton = page.locator('#session-list tbody tr:not([data-current]) button');
        await otherButton.focus();
        await expectVisibleFocus(page);
        await page.keyboard.press('Enter');
        await expect(page.locator('[data-message-key="sessions.revoked"]')).toBeVisible();
        await expect(page.locator('#session-list tbody tr')).toHaveCount(1);
      } finally {
        await other.close();
      }

      await page.goto(`${anvilUrl()}/ui/account/apps`);
      await expect(page.locator('#apps-empty')).toBeVisible();
      const apps = await expectDomTabOrder(page, 'body');
      expect(apps.slice(0, (await accountChrome(page)).length)).toEqual(await accountChrome(page));
      await expectTargetSizes(page);
    });
  });
}

// C-L8 (the admin review's "works well" list, kept): the console's keyboard order starts with the
// skip link, then the tenant switcher, then the account menu (Sign out lives in it since 09.3-06),
// then the main navigation.
test('console: skip link, tenant switcher, account menu, then the navigation', async ({ page, browser }) => {
  const token = await adminToken(await sharedManagementCredential(browser));
  const admin = { email: randomEmail('kbd-console'), password: randomPassword() };
  await createConsoleAdmin(token, admin);
  await page.setViewportSize({ width: 1280, height: 800 });
  await consoleSignIn(page, admin);
  await expect(page.getByTestId('tenant-overview')).toBeVisible();
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());

  const stops: string[] = [];
  for (let i = 0; i < 12; i++) {
    await page.keyboard.press('Tab');
    stops.push(
      await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el) return '';
        if (el.id === 'tenant-switcher-select') return 'tenant-switcher';
        if (el.dataset.testid === 'console-admin') return 'account-menu';
        if (el.closest('nav[aria-label="Main"]')) return 'nav';
        return (el.textContent ?? '').trim() || el.tagName.toLowerCase();
      }),
    );
  }
  const at = (name: string) => stops.indexOf(name);
  expect(at('Skip to content'), `tab stops: ${stops.join(' > ')}`).toBe(0);
  expect(at('tenant-switcher')).toBeGreaterThan(at('Skip to content'));
  expect(at('account-menu')).toBeGreaterThan(at('tenant-switcher'));
  expect(at('nav')).toBeGreaterThan(at('account-menu'));
  // Sign out is not a tab stop of its own until the account menu is opened.
  expect(stops).not.toContain('Sign out');

  // The menu opens with Enter; Tab walks its entries, Sign out last; Escape returns to the trigger.
  const trigger = page.getByTestId('console-admin');
  await trigger.focus();
  await page.keyboard.press('Enter');
  await expect(trigger).toHaveAttribute('aria-expanded', 'true');
  const entries: string[] = [];
  for (let i = 0; i < 3; i++) {
    await page.keyboard.press('Tab');
    entries.push(await page.evaluate(() => (document.activeElement?.textContent ?? '').trim()));
  }
  expect(entries).toEqual(['Your account', 'Security', 'Sign out']);
  await page.keyboard.press('Escape');
  await expect(trigger).toHaveAttribute('aria-expanded', 'false');
  await expect(trigger).toBeFocused();
});
