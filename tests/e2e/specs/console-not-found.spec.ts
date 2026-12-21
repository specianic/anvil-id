// 09.3-23 (re-review 2026-12-21 B): a console detail page for an item that does not exist shows a
// not-found state, not the raw problem ("Not Found (404)" / "not found"): a heading that names the
// kind, a sentence that names the tenant, a breadcrumb to the list and a "Back to <list>" button
// that opens the list. Other errors keep the problem alert (not exercised here: they need a broken
// server).
//
// Console test ids (admin-ui, 09.3-23): `not-found` (`org-not-found` on organizations),
// `not-found-back`.
//
// Runs in a fresh tenant of its own, deleted afterwards. Nothing is stubbed; no screenshots.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import { openTenantPage, setUpConsoleTenant, type ConsoleTenant } from '../lib/console-v10';

let tenant: ConsoleTenant | undefined;

test.afterAll(async () => {
  await tenant?.cleanup();
});

/** A well-formed id that names no item (UUID v7 layout). */
const MISSING_ID = '01a295c3-04c6-7129-9676-00000000e2e0';

const CASES = [
  { path: `users/${MISSING_ID}`, kind: 'User', list: 'Users', listPath: 'users', testId: 'not-found' },
  { path: `clients/no-such-client-e2e`, kind: 'Application', list: 'Applications', listPath: 'clients', testId: 'not-found' },
  { path: 'roles/no-such-role-e2e', kind: 'Role', list: 'Roles', listPath: 'roles', testId: 'not-found' },
  { path: `organizations/${MISSING_ID}`, kind: 'Organization', list: 'Organizations', listPath: 'organizations', testId: 'org-not-found' },
  { path: `webhooks/${MISSING_ID}`, kind: 'Webhook endpoint', list: 'Webhooks', listPath: 'webhooks', testId: 'not-found' },
  { path: 'attributes/no_such_attribute_e2e', kind: 'Attribute', list: 'Attributes', listPath: 'attributes', testId: 'not-found' },
  {
    path: `connections/${MISSING_ID}`,
    kind: 'Connection',
    list: 'Social & enterprise login',
    listPath: 'connections',
    testId: 'not-found',
  },
] as const;

test('console: a missing item shows a not-found state with a way back to its list', async ({ page, browser }) => {
  test.setTimeout(120_000);
  tenant = await setUpConsoleTenant(browser, page, 'cnf');
  const { slug } = tenant;

  for (const c of CASES) {
    await test.step(`${c.kind}: ${c.path}`, async () => {
      await openTenantPage(page, slug, c.path);
      const state = page.getByTestId(c.testId);
      await expect(state).toBeVisible();
      await expect(page.getByRole('heading', { level: 1, name: `${c.kind} not found`, exact: true })).toBeVisible();
      // The sentence names the tenant by its display name.
      await expect(state).toContainText(`There is no such ${c.kind.toLowerCase()} in E2E ${slug}.`);
      // Not the raw problem.
      await expect(page.getByRole('alert')).toHaveCount(0);
      await expect(page.locator('main')).not.toContainText('(404)');
      // A breadcrumb to the list and a "Back to <list>" button.
      const crumbs = page.getByRole('navigation', { name: 'Breadcrumb' });
      await expect(crumbs.getByRole('link', { name: c.list, exact: true })).toHaveAttribute('href', `/console/t/${slug}/${c.listPath}`);
      const back = state.getByTestId('not-found-back');
      await expect(back).toHaveText(`Back to ${c.list.toLowerCase()}`);
      await expect(back).toHaveAttribute('href', `/console/t/${slug}/${c.listPath}`);
      await expect(back).toHaveAttribute('data-slot', 'button');
      await expectNoA11yViolations(page);
    });
  }

  await test.step('the button opens the list', async () => {
    await openTenantPage(page, slug, `users/${MISSING_ID}`);
    await page.getByTestId('not-found-back').click();
    await expect(page).toHaveURL((url) => url.pathname === `/console/t/${slug}/users`);
    await expect(page.getByRole('heading', { level: 1, name: 'Users' })).toBeVisible();
  });
});
