// 09.3-19 (re-review 2026-12-20 N8, N11, N13, N14, N9, N10; UI-09, UI-10, UI-11): the console
// primitives cover the cases pages used to work around.
//
// - N8: every checkbox, radio and select of the application's Advanced settings form and of the
//   new webhook form is a styled form.tsx control (lib/ux-gate.ts unstyledControls).
// - N13: at 390 px the phone bar names the current tenant (`phone-bar-tenant`, its display name with
//   the full name in the title); on the tenant list there is no tenant and nothing is shown.
// - N14: at 1440 px the PageHeader's primary action sits on the h1's row, also under a long
//   description (the tenant list).
// - N11: at 390 px a user card starts with the email and is at most 120 px high; no administrator
//   card starts with "—"; tenant and audit cards (09.3-23) are at most 140 px high, and an audit
//   card's details button is the corner chevron.
// - N10: at 1440 px the tenants table does not scroll sideways; the tenants and audit tables pass
//   the gate's clipped check, so no cut cell shows fewer than 12 characters (09.3-23, re-review A),
//   and the tenant list has no discovery URL column, only its copy action.
// - N9: an empty list shows one primary button and no search (empty Users), and the empty
//   Organizations list one "Create organization" button.
//
// - 09.3-23 (re-review 2026-12-21):
//   - K: at 390 px the user page's tab strip shows an overflow cue (a faded edge,
//     `data-more-end` / `data-more-start` on [data-tab-strip-fade]) that follows scrolling.
//   - D: at 1440 px a wide header action row does not squeeze the description below 60ch.
//   - I: the count under a one-page list names the list's own noun ("1 signing key", "N events").
//
// Seeds a tenant of its own (deleted afterwards) with a user and an application, and a second,
// empty tenant. Nothing is stubbed; no screenshots.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test, type Page } from '@playwright/test';
import {
  adminToken,
  createClient,
  createConsoleAdmin,
  createUser,
  randomEmail,
  randomPassword,
  sharedManagementCredential,
  type AdminAccount,
} from '../lib/anvil';
import { consoleLogin, consoleUrl } from '../lib/console';
import { deleteTenant } from '../lib/email-code';
import { createTenant, randomSlug } from '../lib/upstream';
import { clippedTables, emptyStateViolations, unstyledControls } from '../lib/ux-gate';

let token: string;
let slug: string;
let emptySlug: string;
let admin: AdminAccount;
let clientId: string;
let userEmail: string;

test.beforeAll(async ({ browser }) => {
  token = await adminToken(await sharedManagementCredential(browser));
  slug = randomSlug('prim');
  emptySlug = randomSlug('prim-empty');
  await createTenant(token, slug);
  await createTenant(token, emptySlug);
  admin = { email: randomEmail('prim-admin'), password: randomPassword() };
  await createConsoleAdmin(token, admin);
  userEmail = randomEmail('prim-user');
  await createUser(token, { email: userEmail, password: randomPassword(), claims: { name: 'Primitive Tester' } }, slug);
  const client = await createClient(
    token,
    {
      name: 'primitives app',
      client_type: 'public',
      application_type: 'web',
      auth_method: 'none',
      redirect_uris: ['https://primitives.example.test/callback'],
      grant_types: ['authorization_code'],
      scopes: ['openid'],
    },
    slug,
  );
  clientId = client.client_id;
});

test.afterAll(async () => {
  await deleteTenant(token, slug);
  await deleteTenant(token, emptySlug);
});

async function signIn(page: Page, width: number, height = 900): Promise<void> {
  await page.setViewportSize({ width, height });
  await consoleLogin(page, admin);
  // The landing page's lookups finish before the next full page load: back-to-back loads would
  // spend the admin API's per-IP burst (the suite keeps rate limiting on).
  await page.waitForLoadState('networkidle');
}

test('N8: checkboxes, radios and selects are the styled form controls', async ({ page }) => {
  await signIn(page, 1440);

  await test.step('application Advanced settings', async () => {
    await page.goto(consoleUrl(`t/${slug}/clients/${encodeURIComponent(clientId)}`));
    const form = page.getByRole('form', { name: 'Edit application' });
    const toggle = form.getByTestId('client-advanced-toggle');
    await expect(toggle).toBeVisible();
    if ((await toggle.getAttribute('aria-expanded')) !== 'true') await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
    // Not vacuous: the form has checkboxes and selects.
    expect(await page.locator('main input[type=checkbox]').count()).toBeGreaterThan(0);
    expect(await page.locator('main select').count()).toBeGreaterThan(0);
    expect(await unstyledControls(page)).toEqual([]);
  });

  await test.step('new webhook form', async () => {
    await page.goto(consoleUrl(`t/${slug}/webhooks/new`));
    await expect(page.getByTestId('webhook-form')).toBeVisible();
    expect(await page.locator('main input[type=checkbox]').count()).toBeGreaterThan(0);
    expect(await unstyledControls(page)).toEqual([]);
  });
});

test('N13: the phone bar names the current tenant, and nothing outside a tenant', async ({ page }) => {
  await signIn(page, 390, 844);
  await page.goto(consoleUrl(`t/${slug}/users`));
  const name = page.getByTestId('phone-bar-tenant');
  await expect(name).toHaveText(`E2E ${slug}`);
  await expect(name).toHaveAttribute('title', `E2E ${slug}`);
  // In the bar, between the wordmark and Menu.
  const bar = page.locator('header').first();
  await expect(bar.getByTestId('phone-bar-tenant')).toBeVisible();
  expect((await bar.boundingBox())?.height).toBe(56);

  await page.goto(consoleUrl('tenants'));
  await expect(page.getByRole('heading', { level: 1, name: 'Tenants' })).toBeVisible();
  await expect(page.getByTestId('phone-bar-tenant')).toHaveCount(0);
});

/** The primary header action's top lies within the h1's vertical span. */
async function expectActionOnTitleRow(page: Page): Promise<void> {
  const h1 = await page.locator('main h1').first().boundingBox();
  const action = await page.getByTestId('page-header-actions').locator('a, button').first().boundingBox();
  expect(h1, 'h1').not.toBeNull();
  expect(action, 'header action').not.toBeNull();
  if (!h1 || !action) return;
  expect(action.y).toBeGreaterThanOrEqual(h1.y - 1);
  expect(action.y).toBeLessThanOrEqual(h1.y + h1.height);
}

test('N14: header actions stay on the h1 row at desktop width', async ({ page }) => {
  await signIn(page, 1440);

  await test.step('users list', async () => {
    await page.goto(consoleUrl(`t/${slug}/users`));
    await expect(page.getByRole('heading', { level: 1, name: 'Users' })).toBeVisible();
    await expect(page.getByTestId('page-header-actions')).toBeVisible();
    await expectActionOnTitleRow(page);
  });

  await test.step('tenant list (long description)', async () => {
    await page.goto(consoleUrl('tenants'));
    await expect(page.getByRole('heading', { level: 1, name: 'Tenants' })).toBeVisible();
    await expect(page.getByTestId('page-header-actions')).toBeVisible();
    await expectActionOnTitleRow(page);
  });
});

test('N11: phone cards follow the column roles', async ({ page }) => {
  await signIn(page, 390, 844);

  await test.step('a user card starts with the email and is at most 120 px high', async () => {
    await page.goto(consoleUrl(`t/${slug}/users`));
    const card = page.locator('main table tbody tr').first();
    await expect(card.getByRole('link', { name: userEmail, exact: true })).toBeVisible();
    const first = card.locator('td:visible').first();
    await expect(first).toHaveAttribute('data-mobile', 'title');
    await expect(first).toHaveText(userEmail);
    const box = await card.boundingBox();
    expect(box?.height ?? 999).toBeLessThanOrEqual(120);
  });

  await test.step('tenant cards are at most 140 px high', async () => {
    await page.goto(consoleUrl('tenants'));
    const cards = page.locator('main table tbody tr');
    await expect(cards.first()).toBeVisible();
    const heights = await cards.evaluateAll((rows) => rows.map((r) => r.getBoundingClientRect().height));
    expect(heights.length).toBeGreaterThan(0);
    for (const h of heights) expect(h).toBeLessThanOrEqual(140);
  });

  await test.step('audit cards are at most 140 px high; Details is the corner chevron', async () => {
    await page.goto(consoleUrl(`t/${slug}/audit`));
    const cards = page.locator('main table tbody tr');
    await expect(cards.first()).toBeVisible();
    const heights = await cards.evaluateAll((rows) => rows.map((r) => r.getBoundingClientRect().height));
    expect(heights.length).toBeGreaterThan(0);
    for (const h of heights) expect(h).toBeLessThanOrEqual(140);
    const card = cards.filter({ hasText: userEmail });
    const details = card.getByRole('button', { name: /^Details of User created/ });
    await expect(details).toBeVisible();
    const [cardBox, buttonBox] = [await card.boundingBox(), await details.boundingBox()];
    expect(cardBox && buttonBox).toBeTruthy();
    if (cardBox && buttonBox) {
      expect(buttonBox.y - cardBox.y).toBeLessThanOrEqual(12);
      expect(cardBox.x + cardBox.width - (buttonBox.x + buttonBox.width)).toBeLessThanOrEqual(12);
    }
    await details.click();
    await expect(page.getByRole('dialog', { name: 'Audit event' })).toBeVisible();
  });

  await test.step('no administrator card starts with "—"', async () => {
    await page.goto(consoleUrl('t/system/users'));
    await expect(page.getByRole('heading', { level: 1, name: 'Administrators' })).toBeVisible();
    const cards = page.locator('main table tbody tr');
    await expect(cards.first()).toBeVisible();
    const texts = await cards.evaluateAll((rows) => rows.map((r) => (r as HTMLElement).innerText.trim()));
    expect(texts.length).toBeGreaterThan(0);
    for (const text of texts) expect(text.startsWith('—'), text).toBe(false);
  });
});

test('N10: the tenants table does not scroll sideways at 1440 px', async ({ page }) => {
  await signIn(page, 1440);
  await page.goto(consoleUrl('tenants'));
  const container = page.getByRole('region', { name: 'Tenants' });
  await expect(container.locator('tbody tr').first()).toBeVisible();
  const { scroll, client } = await container.evaluate((el) => ({ scroll: el.scrollWidth, client: el.clientWidth }));
  expect(scroll).toBeLessThanOrEqual(client + 1);
  // The discovery URL is a copy action (the issuer plus a fixed suffix), not a cut column.
  await expect(container.getByRole('columnheader', { name: 'Discovery URL' })).toHaveCount(1);
  await expect(container.locator('[data-testid^="tenant-discovery-"]')).toHaveCount(0);
  const copy = container.getByTestId(`copy-discovery-${slug}`);
  await expect(copy).toHaveAccessibleName(`Copy discovery URL of ${slug}`);
  await expect(copy).toHaveAttribute('data-url', /\/\.well-known\/openid-configuration$/);
  // Cut values carry a title and show a readable part.
  expect(await clippedTables(page)).toEqual([]);
});

test('N10: the audit table shows readable actors and targets at 1440 px', async ({ page }) => {
  await signIn(page, 1440);
  await page.goto(consoleUrl(`t/${slug}/audit`));
  const table = page.getByRole('table', { name: 'Audit events' });
  await expect(table.locator('tbody tr').first()).toBeVisible();
  // Not vacuous: the seeded user's creation is listed with its email as the target.
  await expect(table.getByRole('row').filter({ hasText: userEmail })).toHaveCount(1);
  expect(await clippedTables(page)).toEqual([]);
  // The actor is as large as the other cells (re-review J).
  const sizes = await table.locator('tbody tr').first().evaluate((row) =>
    Array.from(row.querySelectorAll('[data-testid="audit-ref"]')).map((el) => getComputedStyle(el).fontSize),
  );
  expect(sizes.length).toBeGreaterThan(0);
  const timeSize = await table.locator('tbody tr td').first().evaluate((el) => getComputedStyle(el).fontSize);
  for (const size of sizes) expect(size).toBe(timeSize);
});

test('N9: an empty list shows one create action and no search', async ({ page }) => {
  await signIn(page, 1440);

  await test.step('empty Users: one primary button, no search box', async () => {
    await page.goto(consoleUrl(`t/${emptySlug}/users`));
    await expect(page.getByTestId('users-empty')).toBeVisible();
    await expect(page.locator('main [data-slot=button][data-variant=default]:visible')).toHaveCount(1);
    await expect(page.getByTestId('users-empty').getByRole('button', { name: 'Create user' })).toBeVisible();
    await expect(page.getByRole('search')).toHaveCount(0);
    await expect(page.getByTestId('user-search')).toHaveCount(0);
    expect(await emptyStateViolations(page)).toEqual([]);
  });

  await test.step('empty Organizations: one "Create organization" button', async () => {
    await page.goto(consoleUrl(`t/${emptySlug}/organizations`));
    await expect(page.getByTestId('orgs-empty')).toBeVisible();
    await expect(page.locator('main').getByRole('link', { name: 'Create organization' })).toHaveCount(1);
    await expect(page.locator('main').getByRole('button', { name: 'Create organization' })).toHaveCount(0);
    expect(await emptyStateViolations(page)).toEqual([]);
  });
});

test('K: phone tab strips show an overflow cue that follows scrolling', async ({ page }) => {
  await signIn(page, 390, 844);
  await page.goto(consoleUrl(`t/${slug}/users`));
  await page.locator('main table tbody tr').first().getByRole('link', { name: userEmail, exact: true }).click();
  const strip = page.getByRole('tablist', { name: 'User sections' });
  await expect(strip).toBeVisible();
  const fade = page.locator('[data-tab-strip-fade]').filter({ has: strip });
  // Not vacuous: the strip is wider than the phone.
  const widths = await strip.evaluate((el) => ({ scroll: el.scrollWidth, client: el.clientWidth }));
  expect(widths.scroll).toBeGreaterThan(widths.client);
  await expect(fade).toHaveAttribute('data-more-end', 'true');
  await expect(fade).toHaveAttribute('data-more-start', 'false');
  // The cue is painted: the end edge's pseudo element is opaque.
  await expect.poll(() => fade.evaluate((el) => getComputedStyle(el, '::after').opacity)).toBe('1');
  await strip.evaluate((el) => el.scrollTo({ left: el.scrollWidth }));
  await expect(fade).toHaveAttribute('data-more-end', 'false');
  await expect(fade).toHaveAttribute('data-more-start', 'true');
  // The current tab stays reachable: choosing the last tab keeps it inside the strip.
  await page.getByRole('tab', { name: 'Attributes' }).click();
  const [tab, box] = [await page.getByRole('tab', { name: 'Attributes' }).boundingBox(), await strip.boundingBox()];
  expect(tab && box).toBeTruthy();
  if (tab && box) expect(tab.x + tab.width).toBeLessThanOrEqual(box.x + box.width + 1);
});

test('D: a wide header action row does not squeeze the description', async ({ page }) => {
  await signIn(page, 1440);
  await page.goto(consoleUrl('t/system/users'));
  await expect(page.getByRole('heading', { level: 1, name: 'Administrators' })).toBeVisible();
  const description = page.getByTestId('page-header-description');
  await expect(description).toBeVisible();
  const { width, sixtyCh } = await description.evaluate((el) => {
    const probe = document.createElement('span');
    probe.textContent = '0'.repeat(60);
    el.appendChild(probe);
    const w = probe.getBoundingClientRect().width;
    probe.remove();
    return { width: el.getBoundingClientRect().width, sixtyCh: w };
  });
  expect(width).toBeGreaterThanOrEqual(sixtyCh);
});

test('I: list counts name the list noun', async ({ page }) => {
  await signIn(page, 1440);
  await page.goto(consoleUrl(`t/${slug}/keys`));
  await expect(page.getByTestId('data-table-count')).toHaveText(/^\d+ signing keys?$/);
  await page.goto(consoleUrl(`t/${slug}/audit`));
  await expect(page.getByTestId('data-table-count')).toHaveText(/^\d+ events?$/);
  await page.goto(consoleUrl(`t/${slug}/users`));
  await expect(page.getByTestId('data-table-count')).toHaveText('1 user');
});
