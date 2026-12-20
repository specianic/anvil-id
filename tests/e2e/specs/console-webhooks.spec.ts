// ADM-05 from the console (05-24, guided in 09.3-11): an operator creates a webhook endpoint
// pointing at a local sink, choosing events in groups (User, Session, Organization) with a
// select-all per group; the "Endpoint created" step shows the signing secret once, the signature
// verification snippet of docs/WEBHOOKS.md and "Send test event", whose delivery shows Delivered
// inline; the sink verifies the Standard Webhooks signature with node:crypto (lib/webhook-sink.ts).
// Redelivery, secret rotation (the new secret signs; the old one is gone from the page),
// disable/enable and deletion (in the page's Danger zone) are driven from the same pages.
//
// The e2e instance runs in development mode (loopback public URL), so the outbound policy lets
// the endpoint point at http://127.0.0.1. Runs in a tenant of its own, deleted afterwards.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import {
  allowClipboard,
  openTenantPage,
  setUpConsoleTenant,
  takeOneTimeSecret,
  type ConsoleTenant,
} from '../lib/console-v04';
import { startWebhookSink, type WebhookSink } from '../lib/webhook-sink';

/** The Node.js verification snippet of docs/WEBHOOKS.md ("Verifying signatures"). */
function docsSnippet(): string {
  const docs = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../../docs/WEBHOOKS.md'), 'utf8');
  const start = docs.indexOf('```js\n') + '```js\n'.length;
  return docs.slice(start, docs.indexOf('```', start)).trimEnd();
}

let tenant: ConsoleTenant | undefined;
let sink: WebhookSink | undefined;

test.afterAll(async () => {
  await sink?.stop();
  await tenant?.cleanup();
});

test('console: webhook endpoint, signed test delivery, redelivery, rotation and removal', async ({
  page,
  browser,
}) => {
  test.setTimeout(150_000);
  sink = await startWebhookSink();
  tenant = await setUpConsoleTenant(browser, page, 'chooks');
  const { slug } = tenant;
  await allowClipboard(page);
  const testDeliveries = () => sink!.deliveries().filter((d) => d.payload?.type === 'test');

  await test.step('the Webhooks page is in the navigation and starts empty', async () => {
    await openTenantPage(page, slug, 'users');
    await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Webhooks' }).click();
    await expect(page).toHaveURL((url) => url.pathname === `/console/t/${slug}/webhooks`);
    await expect(page.getByText('No webhook endpoints yet.')).toBeVisible();
    await expectNoA11yViolations(page);
  });

  await test.step('the form refuses an endpoint without events', async () => {
    await page.getByTestId('new-webhook').click();
    await expect(page.getByRole('heading', { level: 1, name: 'New webhook endpoint' })).toBeVisible();
    await page.getByTestId('webhook-name').fill('sink');
    await page.getByTestId('webhook-url').fill(sink!.url);
    await page.getByTestId('webhook-submit').click();
    await expect(page.getByTestId('webhook-form')).toContainText('Choose at least one event.');
    await expectNoA11yViolations(page);
  });

  await test.step('events are grouped with a select-all per group', async () => {
    const events = page.getByTestId('webhook-events');
    for (const group of ['User events', 'Session events', 'Organization events']) {
      await expect(events.getByRole('group', { name: group })).toBeVisible();
    }
    const user = events.getByRole('group', { name: 'User events' });
    const allUser = page.getByTestId('webhook-events-all-user');
    // Each event has a one-line description.
    await expect(page.getByRole('checkbox', { name: 'user.created' })).toHaveAccessibleDescription(/registers/);
    await allUser.check();
    for (const box of await user.getByRole('checkbox').all()) await expect(box).toBeChecked();
    await expect(events.getByRole('group', { name: 'Session events' }).getByRole('checkbox', { checked: true })).toHaveCount(0);
    // One unchecked: the group's select-all is neither checked nor unchecked.
    await page.getByRole('checkbox', { name: 'user.deleted' }).uncheck();
    await expect(allUser).not.toBeChecked();
    expect(await allUser.evaluate((el) => (el as HTMLInputElement).indeterminate)).toBe(true);
    // Select-all on a partial group selects the rest; again clears the group.
    await allUser.check();
    await expect(page.getByRole('checkbox', { name: 'user.deleted' })).toBeChecked();
    await allUser.uncheck();
    await expect(user.getByRole('checkbox', { checked: true })).toHaveCount(0);
    await expectNoA11yViolations(page);
  });

  let secret = '';
  await test.step('create the endpoint; the secret is shown once, with the verification snippet', async () => {
    await page.getByRole('checkbox', { name: 'user.created' }).check();
    await page.getByRole('checkbox', { name: 'session.created' }).check();
    await page.getByTestId('webhook-submit').click();
    await expect(page.getByRole('heading', { level: 1, name: 'Endpoint created' })).toBeVisible();
    await expectNoA11yViolations(page);
    secret = await takeOneTimeSecret(page, 'webhook-secret');
    expect(secret).toMatch(/^whsec_/);
    sink!.setSecret(secret);
    const snippet = page.getByTestId('webhook-verify-snippet').locator('code');
    expect(await snippet.textContent()).toBe(docsSnippet());
  });

  await test.step('send a test event right after create: Delivered inline, signature verified', async () => {
    await page.getByTestId('send-webhook-test').click();
    await expect(page.getByRole('status').filter({ hasText: 'Test event queued.' })).toBeVisible();
    const row = page.getByTestId('delivery-log').locator('tr[data-event="test"]').first();
    await expect(row).toHaveAttribute('data-status', 'delivered', { timeout: 30_000 });
    await expect(row).toContainText('Delivered');
    await expect(row).toContainText('HTTP 204');
    const delivery = await sink!.waitFor((d) => d.payload?.type === 'test');
    expect(delivery.verified).toBe(true);
    await expectNoA11yViolations(page);
  });

  await test.step('the endpoint page lists the delivered test event', async () => {
    await page.getByTestId('open-webhook').click();
    await expect(page.getByRole('heading', { level: 1, name: 'sink' })).toBeVisible();
    await expect(page.getByRole('navigation', { name: 'Breadcrumb' }).getByRole('link', { name: 'Webhooks' })).toBeVisible();
    await expect(page.getByTestId('webhook-status')).toContainText('Enabled');
    expect(await page.content()).not.toContain(secret);
    const row = page.getByTestId('delivery-log').locator('tr[data-event="test"]').first();
    await expect(row).toHaveAttribute('data-status', 'delivered', { timeout: 30_000 });
    await expectNoA11yViolations(page);
  });

  await test.step('redeliver the test event', async () => {
    const row = page.getByTestId('delivery-log').locator('tr[data-event="test"]').first();
    await row.getByRole('button', { name: /^Redeliver/ }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Redelivery queued.' })).toBeVisible();
    await expect.poll(() => testDeliveries().length, { timeout: 30_000 }).toBeGreaterThanOrEqual(2);
    expect(testDeliveries().every((d) => d.verified)).toBe(true);
    await expect(page.getByTestId('delivery-log').locator('tr[data-event="test"][data-status="delivered"]')).toHaveCount(
      2,
      { timeout: 30_000 },
    );
  });

  await test.step('rotate the secret; the new one signs the next delivery', async () => {
    await page.getByTestId('rotate-webhook-secret').click();
    await page.getByRole('alertdialog', { name: 'Rotate the signing secret?' }).getByRole('button', { name: 'Rotate secret' }).click();
    const rotated = await takeOneTimeSecret(page, 'webhook-secret');
    expect(rotated).toMatch(/^whsec_/);
    expect(rotated).not.toBe(secret);
    expect(await page.content()).not.toContain(secret);
    sink!.setSecret(rotated);
    const before = testDeliveries().length;
    await page.getByTestId('send-webhook-test').click();
    await expect.poll(() => testDeliveries().length, { timeout: 30_000 }).toBeGreaterThan(before);
    expect(testDeliveries().at(-1)?.verified).toBe(true);
  });

  await test.step('disable and enable the endpoint', async () => {
    await page.getByTestId('toggle-webhook').click();
    await expect(page.getByTestId('webhook-status')).toContainText('Disabled');
    await page.getByTestId('toggle-webhook').click();
    await expect(page.getByTestId('webhook-status')).toContainText('Enabled');
  });

  await test.step('delete the endpoint from the Danger zone at the end of the page', async () => {
    // Deletion moved into the shared Danger zone (2026-12-20 re-review), as on the other detail
    // pages: the last section of the page, confirmed by typing the endpoint's name.
    const zone = page.getByTestId('danger-zone');
    await expect(zone.getByRole('heading', { name: 'Danger zone' })).toBeVisible();
    expect(await zone.evaluate((el) => el.nextElementSibling === null), 'the Danger zone is the last section').toBe(true);
    // Rotating the secret stays outside it, in the main section.
    await expect(zone.getByTestId('rotate-webhook-secret')).toHaveCount(0);
    await expect(page.getByTestId('rotate-webhook-secret')).toBeVisible();
    await zone.getByRole('button', { name: 'Delete endpoint' }).click();
    const dialog = page.getByRole('alertdialog', { name: 'Delete this endpoint?' });
    await expect(dialog.getByRole('button', { name: 'Delete endpoint' })).toBeDisabled();
    await dialog.getByTestId('danger-zone-confirm-input').fill('sink');
    await expectNoA11yViolations(page);
    await dialog.getByRole('button', { name: 'Delete endpoint' }).click();
    await expect(page).toHaveURL((url) => url.pathname === `/console/t/${slug}/webhooks`);
    await expect(page.getByText('No webhook endpoints yet.')).toBeVisible();
  });
});
