// ADM-13 (09.2-04): admin API clients from the console. In the system tenant, Security -> "Admin API
// access" creates a client (Read only preset), shows its secret once next to a token request that
// uses the $CLIENT_SECRET placeholder, rotates it (old secret refused, new one works) and deletes it
// (secret and earlier access tokens refused). The environment admin client that tests/e2e/run.sh
// configures (E2E_ENV_ADMIN_CLIENT_ID) is listed read-only, here and on the generic client page.
// Application tenants do not show the page. An administrator whose roles grant only admin:read sees
// create, rotate and delete disabled with the hint.
//
// Console test ids (admin-ui, plan 09.2-04):
// - list: `api-client-create`, `api-client-scope-missing`, `api-client-rotate-{client_id}`,
//   `api-client-delete-{client_id}`, `api-client-environment-{client_id}`, one-time secret
//   `rotated-api-client-secret` (+ `-panel`, `-copy`, `-done`), `token-request`, `token-request-text`
// - create: `api-client-form`, `api-client-name`, `api-client-preset-{full|read|custom}` (the preset
//   cards, 09.3-07),
//   `api-client-scope-list`, `api-client-submit`, `created-api-client-id`, one-time secret
//   `created-api-client-secret`
// - client page: `environment-client`, `environment-client-note`, `built-in-client`
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE, E2E_ENV_ADMIN_CLIENT_ID (see tests/e2e/run.sh).

import { expect, test, type Page } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import { auditEvents } from '../lib/account';
import { adminCall, tenantPath } from '../lib/admin-api';
import {
  adminToken,
  anvilUrl,
  createUser,
  randomEmail,
  randomPassword,
  requireEnv,
  sharedManagementCredential,
} from '../lib/anvil';
import { consoleLogin } from '../lib/console';
import { allowClipboard, takeOneTimeSecret } from '../lib/console-v04';
import { openSectionFromNav, openTenantPage, setUpConsoleTenant, type ConsoleTenant } from '../lib/console-v10';

let tenant: ConsoleTenant | undefined;
const cleanups: (() => Promise<unknown>)[] = [];

test.afterAll(async () => {
  for (const c of cleanups.reverse()) await c().catch(() => undefined);
  await tenant?.cleanup();
});

interface TokenResult {
  status: number;
  accessToken?: string;
  scope?: string;
}

/** client_credentials at the system tenant's token endpoint. */
async function requestToken(clientId: string, secret: string, scope?: string): Promise<TokenResult> {
  const basic = Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(secret)}`).toString('base64');
  const body = new URLSearchParams({ grant_type: 'client_credentials' });
  if (scope) body.set('scope', scope);
  const res = await fetch(`${anvilUrl()}/t/system/token`, {
    method: 'POST',
    headers: {
      authorization: `Basic ${basic}`,
      'content-type': 'application/x-www-form-urlencoded',
      accept: 'application/json',
    },
    body: body.toString(),
  });
  const json = (await res.json().catch(() => ({}))) as { access_token?: string; scope?: string };
  return { status: res.status, accessToken: json.access_token, scope: json.scope };
}

/** Status of an admin API read with `token`. */
async function adminStatus(token: string): Promise<number> {
  const res = await fetch(`${anvilUrl()}/api/admin/v1/tenants?limit=1`, {
    headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
  });
  await res.body?.cancel();
  return res.status;
}

const nav = (page: Page) => page.getByRole('navigation', { name: 'Main' });

/** The client ids listed on Admin API access (the rows' Client ID cells). */
async function listedClientIds(page: Page): Promise<string[]> {
  const table = page.getByRole('table', { name: 'Admin API clients' });
  await expect(table).toHaveAttribute('aria-busy', 'false');
  await expect(table.getByTestId('api-client-id').first()).toBeVisible();
  return table.getByTestId('api-client-id').evaluateAll((els) => els.map((e) => (e.textContent ?? '').trim()));
}

test('console: admin API clients are created, rotated and deleted in Admin API access', async ({ page, browser }) => {
  test.setTimeout(180_000);
  const envClientId = requireEnv('E2E_ENV_ADMIN_CLIENT_ID');
  tenant = await setUpConsoleTenant(browser, page, 'apic');
  const { token, slug } = tenant;
  await allowClipboard(page);
  const name = `e2e api client ${slug}`;
  let clientId = '';
  let firstSecret = '';
  let firstAccessToken = '';
  let rotatedSecret = '';

  await test.step('the system tenant shows Admin API access under Security; application tenants do not', async () => {
    await openTenantPage(page, 'system', '');
    await expect(nav(page).getByRole('link', { name: 'Admin API access', exact: true })).toBeVisible();
    // The system tenant's navigation is about administering the installation.
    await expect(nav(page).getByRole('heading', { level: 2, name: 'Administration' })).toBeVisible();
    for (const name of ['Administrators', 'Admin sign-in', 'Tenant settings']) {
      await expect(nav(page).getByRole('link', { name, exact: true })).toBeVisible();
    }
    for (const name of ['Applications', 'Users', 'Organizations', 'Sign-in & sign-up', 'Password import']) {
      await expect(nav(page).getByRole('link', { name, exact: true })).toHaveCount(0);
    }
    await openSectionFromNav(page, 'system', 'Admin API access', 'api-clients');
    await expect(page.getByRole('table', { name: 'Admin API clients' })).toBeVisible();
    await expectNoA11yViolations(page);

    // The tenant switcher falls back to the Overview: the page does not exist in application tenants.
    await page.getByTestId('tenant-switcher').getByRole('combobox').selectOption(slug);
    await expect(page).toHaveURL((url) => url.pathname.replace(/\/+$/, '') === `/console/t/${slug}`);
    await expect(nav(page).getByRole('link', { name: 'Applications', exact: true })).toBeVisible();
    await expect(nav(page).getByRole('link', { name: 'Admin API access', exact: true })).toHaveCount(0);
  });

  await test.step('the environment client is read-only; the console client is not listed', async () => {
    await openTenantPage(page, 'system', 'api-clients');
    await expect(page.getByTestId(`api-client-environment-${envClientId}`)).toHaveText('Managed by the environment');
    const listed = await listedClientIds(page);
    expect(listed).toContain(envClientId);
    expect(listed).not.toContain('anvil-console');
    await expect(page.getByTestId(`api-client-rotate-${envClientId}`)).toHaveCount(0);
    await expect(page.getByTestId(`api-client-delete-${envClientId}`)).toHaveCount(0);

    await openTenantPage(page, 'system', `clients/${encodeURIComponent(envClientId)}`);
    await expect(page.getByTestId('environment-client')).toBeVisible();
    await expect(page.getByTestId('environment-client-note')).toContainText('ANVILID_ADMIN_CLIENT_ID');
    await expect(page.getByRole('heading', { name: 'Settings' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Rotate secret' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Delete application' })).toHaveCount(0);
    await expectNoA11yViolations(page);

    // The built-in console client is recognised by managed_by too.
    await openTenantPage(page, 'system', 'clients/anvil-console');
    await expect(page.getByTestId('built-in-client')).toBeVisible();
    await expect(page.getByTestId('environment-client-note')).toHaveCount(0);
  });

  await test.step('create with Read only: the secret is shown once next to a token request', async () => {
    await openTenantPage(page, 'system', 'api-clients');
    await page.getByTestId('api-client-create').click();
    await expect(page.getByRole('heading', { level: 1, name: 'Create admin API client' })).toBeVisible();
    // 09.3-07: an Admin API access breadcrumb and a Cancel back to the list; 09.3-23: the crumbs
    // start at the list (no unlinked "Security" group crumb).
    const crumbs = page.getByRole('navigation', { name: 'Breadcrumb' });
    await expect(crumbs).not.toContainText('Security');
    await expect(crumbs.getByRole('listitem').first().getByRole('link', { name: 'Admin API access' })).toHaveAttribute(
      'href',
      '/console/t/system/api-clients',
    );
    await expect(page.getByTestId('api-client-form').getByRole('link', { name: 'Cancel' })).toHaveAttribute(
      'href',
      '/console/t/system/api-clients',
    );
    await page.getByTestId('api-client-preset-custom').check();
    await expect(page.getByTestId('api-client-scope-list')).toContainText('admin:users:export');
    await expect(page.getByTestId('api-client-submit')).toBeDisabled();
    // 09.3-16: the disabled button is described by the hint that says why.
    await expect(page.getByTestId('api-client-submit')).toHaveAccessibleDescription('Choose at least one scope.');
    await expectNoA11yViolations(page);
    await page.getByTestId('api-client-preset-read').check();
    await expect(page.getByTestId('api-client-submit')).not.toHaveAttribute('aria-describedby');
    await expect(page.getByTestId('api-client-scope-list')).toHaveCount(0);
    await page.getByTestId('api-client-name').fill(name);
    await page.getByTestId('api-client-submit').click();

    await expect(page.getByRole('heading', { level: 1, name: 'Admin API client created' })).toBeVisible();
    clientId = ((await page.getByTestId('created-api-client-id').textContent()) ?? '').trim();
    expect(clientId).not.toBe('');
    cleanups.push(() =>
      adminCall(token, 'DELETE', tenantPath('system', `/clients/${encodeURIComponent(clientId)}`), undefined, [204, 404]),
    );
    const secret = ((await page.getByTestId('created-api-client-secret').textContent()) ?? '').trim();
    expect(secret).not.toBe('');
    const curl = (await page.getByTestId('token-request-text').textContent()) ?? '';
    expect(curl).toContain(`-u "${clientId}:$CLIENT_SECRET"`);
    expect(curl).toContain('scope=admin:read');
    expect(curl).toContain(`${anvilUrl()}/t/system/token`);
    expect(curl).not.toContain(secret);
    await expectNoA11yViolations(page);
    firstSecret = await takeOneTimeSecret(page, 'created-api-client-secret');
    expect(firstSecret).toBe(secret);

    const stored = await adminCall<{
      client_type: string;
      auth_method: string;
      grant_types: string[];
      redirect_uris: string[];
      scopes: string[];
      managed_by: string | null;
    }>(token, 'GET', tenantPath('system', `/clients/${encodeURIComponent(clientId)}`));
    expect(stored).toMatchObject({
      client_type: 'confidential',
      auth_method: 'client_secret_basic',
      grant_types: ['client_credentials'],
      redirect_uris: [],
      scopes: ['admin:read'],
      managed_by: null,
    });

    const issued = await requestToken(clientId, firstSecret);
    expect(issued.status).toBe(200);
    expect(issued.scope).toBe('admin:read');
    firstAccessToken = issued.accessToken ?? '';
    expect(await adminStatus(firstAccessToken)).toBe(200);
  });

  await test.step('leaving the page loses the secret', async () => {
    await page.getByRole('link', { name: 'Back to Admin API access' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Admin API access' })).toBeVisible();
    expect(await listedClientIds(page)).toContain(clientId);
    await expect(page.getByTestId(`api-client-rotate-${clientId}`)).toBeEnabled();
    await page.goBack();
    await expect(page.getByRole('heading', { level: 1, name: 'Create admin API client' })).toBeVisible();
    expect(await page.content()).not.toContain(firstSecret);
  });

  await test.step('rotate: the new secret is shown once, the old one is refused', async () => {
    await openTenantPage(page, 'system', 'api-clients');
    await page.getByTestId(`api-client-rotate-${clientId}`).click();
    const dialog = page.getByRole('alertdialog', { name: 'Rotate the secret?' });
    await expect(dialog).toContainText(name);
    await dialog.getByRole('button', { name: 'Rotate secret' }).click();
    await expect(dialog).toBeHidden();
    const panel = page.getByTestId('rotated-api-client-secret-panel');
    await expect(panel.getByTestId('token-request-text')).toContainText('$CLIENT_SECRET');
    const shown = ((await page.getByTestId('rotated-api-client-secret').textContent()) ?? '').trim();
    expect(await panel.getByTestId('token-request-text').textContent()).not.toContain(shown);
    await expectNoA11yViolations(page);
    rotatedSecret = await takeOneTimeSecret(page, 'rotated-api-client-secret');
    expect(rotatedSecret).not.toBe(firstSecret);

    expect((await requestToken(clientId, firstSecret)).status).toBe(401);
    expect((await requestToken(clientId, rotatedSecret)).status).toBe(200);
  });

  await test.step('delete: the secret and earlier access tokens are refused', async () => {
    const fresh = await requestToken(clientId, rotatedSecret);
    expect(fresh.status).toBe(200);
    await page.getByTestId(`api-client-delete-${clientId}`).click();
    const dialog = page.getByRole('alertdialog', { name: `Delete ${name}?` });
    await expect(dialog).toContainText(clientId);
    await dialog.getByRole('button', { name: 'Delete client' }).click();
    await expect(dialog).toBeHidden();
    await expect(page.getByRole('status').filter({ hasText: `Admin API client ${name} deleted.` })).toBeVisible();
    await expect(page.getByTestId(`api-client-delete-${clientId}`)).toHaveCount(0);
    expect(await listedClientIds(page)).not.toContain(clientId);

    await adminCall(token, 'GET', tenantPath('system', `/clients/${encodeURIComponent(clientId)}`), undefined, 404);
    expect((await requestToken(clientId, rotatedSecret)).status).toBe(401);
    expect(await adminStatus(fresh.accessToken ?? '')).toBe(401);
    expect(await adminStatus(firstAccessToken)).toBe(401);
  });

  await test.step('the audit log of the system tenant records create, rotate and delete', async () => {
    for (const action of ['client_created', 'client_secret_rotated', 'client_deleted']) {
      const events = await auditEvents(token, { action, target: clientId }, 'system');
      expect(events.filter((e) => e.target === clientId && e.outcome === 'success'), action).toHaveLength(1);
    }
  });
});

test('console: without admin:write the Admin API access actions are disabled with a hint', async ({ page, browser }) => {
  test.setTimeout(120_000);
  const envClientId = requireEnv('E2E_ENV_ADMIN_CLIENT_ID');
  const token = await adminToken(await sharedManagementCredential(browser));
  const suffix = randomPassword().replace(/[^a-z0-9]/gi, '').slice(0, 8).toLowerCase();
  const role = `api-readonly-${suffix}`;

  // A system administrator whose only role grants admin:read.
  await adminCall(
    token,
    'POST',
    tenantPath('system', '/roles'),
    { name: role, description: 'Reads the admin API', permissions: ['admin:read'] },
    201,
  );
  cleanups.push(() => adminCall(token, 'DELETE', tenantPath('system', `/roles/${role}`), undefined, [204, 404]));
  const reader = { email: randomEmail('apic-reader'), password: randomPassword() };
  const user = await createUser(token, { ...reader, email_verified: true }, 'system');
  if (!user.id) throw new Error('POST /tenants/system/users returned no user id');
  cleanups.push(() => adminCall(token, 'DELETE', tenantPath('system', `/users/${user.id}`), undefined, [204, 404]));
  await adminCall(token, 'PUT', tenantPath('system', `/users/${user.id}/roles/${role}`));

  // A client the reader may see but not rotate or delete.
  const other = await adminCall<{ client_id: string }>(
    token,
    'POST',
    tenantPath('system', '/clients'),
    {
      name: `e2e api reader target ${suffix}`,
      client_type: 'confidential',
      auth_method: 'client_secret_basic',
      grant_types: ['client_credentials'],
      redirect_uris: [],
      scopes: ['admin:read'],
    },
    201,
  );
  cleanups.push(() =>
    adminCall(token, 'DELETE', tenantPath('system', `/clients/${encodeURIComponent(other.client_id)}`), undefined, [
      204, 404,
    ]),
  );

  await consoleLogin(page, reader);
  await openTenantPage(page, 'system', 'api-clients');
  await expect(page.getByRole('heading', { level: 1, name: 'Admin API access' })).toBeVisible();
  const create = page.getByTestId('api-client-create');
  await expect(create).toBeDisabled();
  await expect(create).toHaveAccessibleDescription('Needs the admin:write scope');
  await expect(page.getByTestId('api-client-scope-missing')).toHaveText('Needs the admin:write scope');
  await expect(page.getByTestId(`api-client-rotate-${other.client_id}`)).toBeDisabled();
  await expect(page.getByTestId(`api-client-delete-${other.client_id}`)).toBeDisabled();
  await expect(page.getByTestId(`api-client-environment-${envClientId}`)).toBeVisible();
  await expectNoA11yViolations(page);

  // The create page refuses too (the server would answer 403 insufficient_scope).
  await openTenantPage(page, 'system', 'api-clients/new');
  await page.getByTestId('api-client-name').fill('should not be created');
  await expect(page.getByTestId('api-client-submit')).toBeDisabled();
  await expect(page.getByTestId('api-client-submit-hint')).toHaveText('Needs the admin:write scope');
});
