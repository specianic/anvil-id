// ORG-05 from the console (05-24): an operator defines a role with permissions, assigns it to a
// user on the user page, maps the roles claim in Sign-in & sign-up, and the user's ID token carries
// the role. Removing the assignment works from the same page. Client-side permission syntax
// checks refuse bad input before anything is sent. 09.3-08: the role page assigns the role by exact
// email too, and deletes it in the Danger zone (the role name typed to confirm).
//
// The sample RP shows no tokens and requests a fixed scope, so the user signs in through the
// authorization-code client of lib/account.ts (signInForIdToken) with the `roles` scope added by
// lib/authorize.ts. Runs in a tenant of its own, deleted afterwards.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import { signInForIdToken } from '../lib/account';
import { anvilUrl, createClient, createUser, login, randomEmail, randomPassword } from '../lib/anvil';
import { addAuthorizeParams } from '../lib/authorize';
import { openTenantPage, setUpConsoleTenant, type ConsoleTenant } from '../lib/console-v04';
import { tenantIssuer } from '../lib/upstream';

let tenant: ConsoleTenant | undefined;

test.afterAll(async () => {
  await tenant?.cleanup();
});

test('console: define a role, assign it, map the claim and see it in the ID token', async ({ page, browser }) => {
  test.setTimeout(120_000);
  tenant = await setUpConsoleTenant(browser, page, 'croles');
  const { token, slug } = tenant;

  await test.step('the Roles page is in the navigation and starts empty', async () => {
    await openTenantPage(page, slug, 'users');
    await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Roles' }).click();
    await expect(page).toHaveURL((url) => url.pathname === `/console/t/${slug}/roles`);
    await expect(page.getByRole('heading', { level: 1, name: 'Roles' })).toBeVisible();
    await expect(page.getByTestId('roles-empty').getByRole('heading', { name: 'No roles yet' })).toBeVisible();
    await expectNoA11yViolations(page);
  });

  await test.step('bad permission syntax is refused in the form', async () => {
    await page.getByTestId('new-role').click();
    await expect(page.getByRole('heading', { level: 1, name: 'Create role' })).toBeVisible();
    await page.getByTestId('role-permission-input').fill('docs:read bad#perm');
    await page.getByTestId('role-permission-add').click();
    await expect(page.getByTestId('role-form')).toContainText('“bad#perm” is not a valid permission');
    await expect(page.getByTestId('role-permissions')).toHaveCount(0);
    // A bad name is refused before anything is sent.
    await page.getByTestId('role-name').fill('Editor!');
    await page.getByTestId('role-submit').click();
    await expect(page.getByTestId('role-form')).toContainText('starting with a letter or digit');
    await expect(page).toHaveURL((url) => url.pathname === `/console/t/${slug}/roles/new`);
  });

  await test.step('create the editor role with two permissions', async () => {
    await page.getByTestId('role-name').fill('editor');
    await page.getByLabel('Description').fill('Edits documents');
    await page.getByTestId('role-permission-input').fill('docs:write docs:read');
    await page.getByTestId('role-permission-input').press('Enter');
    const tags = page.getByTestId('role-permissions');
    await expect(tags).toContainText('docs:read');
    await expect(tags).toContainText('docs:write');
    await expectNoA11yViolations(page);
    await page.getByTestId('role-submit').click();
    await expect(page).toHaveURL((url) => url.pathname === `/console/t/${slug}/roles/editor`);
    await expect(page.getByRole('heading', { level: 1, name: 'editor' })).toBeVisible();
    await expect(page.getByTestId('role-holders-empty')).toContainText('No user holds this role');
    await expectNoA11yViolations(page);
  });

  const email = randomEmail('croles-user');
  const password = randomPassword();
  const user = await createUser(token, { email, password, email_verified: true }, slug);
  if (!user.id) throw new Error('created user has no id');

  await test.step('assign the role on the user page', async () => {
    await openTenantPage(page, slug, `users/${user.id}`);
    await page.getByRole('tab', { name: 'Roles' }).click();
    await expect(page.getByTestId('user-roles-empty')).toContainText('No roles assigned');
    await page.getByTestId('assign-role-select').selectOption('editor');
    await page.getByTestId('assign-role').click();
    await expect(page.getByRole('status').filter({ hasText: 'Role editor assigned.' })).toBeVisible();
    await expect(page.getByTestId('user-role-editor')).toContainText('docs:read docs:write');
    await expectNoA11yViolations(page);

    const res = await fetch(`${anvilUrl()}/api/admin/v1/tenants/${slug}/users/${user.id}/roles`, {
      headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
    });
    expect(res.status).toBe(200);
    const roles = (await res.json()) as { items: { name: string }[] };
    expect(roles.items.map((r) => r.name)).toEqual(['editor']);
  });

  const second = randomEmail('croles-second');
  const secondUser = await createUser(token, { email: second, password: randomPassword(), email_verified: true }, slug);

  await test.step('the role page lists the holder and assigns the role by exact email', async () => {
    await openTenantPage(page, slug, 'roles/editor');
    await expect(page.getByRole('navigation', { name: 'Breadcrumb' }).getByRole('link', { name: 'Roles' })).toBeVisible();
    const holders = page.getByRole('table', { name: 'Users with this role' });
    await expect(holders.getByRole('link', { name: email, exact: true })).toBeVisible();

    const form = page.getByTestId('role-assign-form');
    await form.getByTestId('role-assign-email').fill(randomEmail('croles-nobody'));
    await form.getByTestId('role-assign-submit').click();
    await expect(form).toContainText('No user in this tenant has the email');

    await form.getByTestId('role-assign-email').fill(second.toUpperCase());
    await form.getByTestId('role-assign-submit').click();
    await expect(page.getByRole('status').filter({ hasText: `Role editor assigned to ${second}.` })).toBeVisible();
    await expect(holders.getByRole('link', { name: second, exact: true })).toBeVisible();
    await expectNoA11yViolations(page);

    const res = await fetch(`${anvilUrl()}/api/admin/v1/tenants/${slug}/users/${secondUser.id}/roles`, {
      headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
    });
    expect(((await res.json()) as { items: { name: string }[] }).items.map((r) => r.name)).toEqual(['editor']);
  });

  await test.step('map roles into the app_roles claim in Sign-in & sign-up', async () => {
    await openTenantPage(page, slug, 'settings');
    const rule = page.getByTestId('claim-rule-roles');
    await expect(rule.getByLabel('Put roles into tokens')).toBeChecked();
    await rule.getByLabel('Claim name').fill('app_roles');
    // 07.1-17: Sign-in & sign-up has one Save for all its sections.
    await page.getByTestId('save-login-settings').click();
    await expect(page.getByTestId('login-settings-save-bar').getByRole('status')).toHaveText('Sign-in settings saved.');
    await expectNoA11yViolations(page);
  });

  await test.step('the user signs in and the ID token carries the role', async () => {
    const redirectUri = 'https://croles-rp.example.test/callback';
    const client = await createClient(
      token,
      {
        name: 'console roles RP',
        client_type: 'confidential',
        application_type: 'web',
        auth_method: 'client_secret_basic',
        redirect_uris: [redirectUri],
        grant_types: ['authorization_code'],
        scopes: ['openid', 'email', 'roles'],
      },
      slug,
    );
    const context = await browser.newContext();
    try {
      const userPage = await context.newPage();
      const issuer = tenantIssuer(slug);
      await addAuthorizeParams(userPage, { scope: 'openid email roles' }, issuer);
      const claims = await signInForIdToken(
        userPage,
        { client_id: client.client_id, client_secret: client.client_secret ?? '', redirect_uri: redirectUri },
        (p) => login(p, email, password),
        issuer,
      );
      expect(claims.app_roles).toEqual(['editor']);
      expect(claims).not.toHaveProperty('roles');
    } finally {
      await context.close();
    }
  });

  await test.step('remove the role from the user', async () => {
    await openTenantPage(page, slug, `users/${user.id}?tab=roles`);
    await page.getByRole('button', { name: 'Remove role editor' }).click();
    const dialog = page.getByRole('alertdialog', { name: 'Remove role?' });
    await dialog.getByRole('button', { name: 'Remove role' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Role editor removed.' })).toBeVisible();
    await expect(page.getByTestId('user-roles-empty')).toContainText('No roles assigned');
  });

  await test.step('delete the role in the Danger zone (the name typed to confirm)', async () => {
    await openTenantPage(page, slug, 'roles/editor');
    const zone = page.getByTestId('danger-zone');
    await zone.getByRole('button', { name: 'Delete role' }).click();
    const dialog = page.getByRole('alertdialog', { name: 'Delete this role?' });
    const submit = dialog.getByRole('button', { name: 'Delete role' });
    await dialog.getByTestId('danger-zone-confirm-input').fill('Editor');
    await expect(submit).toBeDisabled();
    await dialog.getByTestId('danger-zone-confirm-input').fill('editor');
    await submit.click();
    await expect(page).toHaveURL((url) => url.pathname === `/console/t/${slug}/roles`);
    await expect(page.getByTestId('roles-empty')).toBeVisible();
    const res = await fetch(`${anvilUrl()}/api/admin/v1/tenants/${slug}/roles/editor`, {
      headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
    });
    expect(res.status).toBe(404);
  });
});
