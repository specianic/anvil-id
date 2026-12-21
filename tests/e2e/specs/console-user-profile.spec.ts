// Console gaps for users, roles and organizations: an administrator sets profile claims when
// creating a user and edits them on the user page (the other claims, set through the API, are
// kept: the API replaces the whole claims object), removes a role holder from the role page
// behind a confirmation, adds the user to an organization and removes them again from the user's
// Organizations card, and edits an organization's metadata (anything but a JSON object is refused
// in the form before anything is sent).
//
// Runs in a tenant of its own, deleted afterwards.
//
// Console test ids: UserForm `user-form-name`, `user-form-given-name`, `user-form-family-name`,
// `user-form-locale`; user page `user-profile`, `user-profile-edit` (dialog "Edit user"),
// `user-organizations`, `user-org-open-add` (dialog "Add to organization"), `user-org-select`,
// `user-org-add`, `user-org-{slug}`; role page `role-holder-remove-{email}` (confirm "Remove
// role?"); OrgForm `org-metadata`.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import { adminCall, tenantPath } from '../lib/admin-api';
import { createUser, findUserByEmail, randomEmail, randomPassword } from '../lib/anvil';
import { createOrg, findOrg, openTenantPage, setUpConsoleTenant, type ConsoleTenant } from '../lib/console-v10';

let tenant: ConsoleTenant | undefined;

test.afterAll(async () => {
  await tenant?.cleanup();
});

interface Claims {
  name: string | null;
  given_name: string | null;
  family_name: string | null;
  locale: string | null;
  nickname: string | null;
}

test('console: profile claims, role holder removal, org membership and org metadata', async ({ page, browser }) => {
  test.setTimeout(120_000);
  tenant = await setUpConsoleTenant(browser, page, 'cprof');
  const { token, slug } = tenant;
  const email = randomEmail('cprof-user');

  await test.step('create a user with a given name, family name and locale', async () => {
    await openTenantPage(page, slug, 'users');
    await page.getByTestId('create-user').click();
    const dialog = page.getByRole('dialog', { name: 'Create user' });
    await dialog.getByTestId('user-form-email').fill(email);
    await dialog.getByTestId('user-form-password').fill(randomPassword());
    await dialog.getByTestId('user-form-given-name').fill('Ada');
    await dialog.getByTestId('user-form-family-name').fill('Lovelace');
    await dialog.getByTestId('user-form-locale').fill('en-GB');
    await expectNoA11yViolations(page);
    await dialog.getByTestId('user-form-save').click();
    await expect(dialog).toBeHidden();
    await expect(page.getByTestId('user-created-status')).toContainText(`User created: ${email}`);
  });

  const user = await findUserByEmail(token, email, slug);
  if (!user) throw new Error(`created user ${email} not found`);
  const userPath = tenantPath(slug, `/users/${user.id}`);
  const created = await adminCall<{ claims: Claims }>(token, 'GET', userPath);
  expect(created.claims).toMatchObject({ name: null, given_name: 'Ada', family_name: 'Lovelace', locale: 'en-GB' });
  // A claim the form does not edit, set through the API: editing the profile must keep it.
  await adminCall(token, 'PATCH', userPath, { claims: { ...created.claims, nickname: 'countess' } });

  await test.step('edit the profile on the user page; the other claims are kept', async () => {
    await openTenantPage(page, slug, `users/${user.id}`);
    const profile = page.getByTestId('user-profile');
    await expect(profile).toContainText('Lovelace');
    await profile.getByTestId('user-profile-edit').click();
    const dialog = page.getByRole('dialog', { name: 'Edit user' });
    await expect(dialog.getByTestId('user-form-given-name')).toHaveValue('Ada');
    await dialog.getByTestId('user-form-name').fill('Ada Lovelace');
    await dialog.getByTestId('user-form-locale').fill('');
    await expectNoA11yViolations(page);
    await dialog.getByTestId('user-form-save').click();
    await expect(dialog).toBeHidden();
    await expect(page.getByRole('status').filter({ hasText: 'User saved.' })).toBeVisible();
    // The page title follows the name claim.
    await expect(page.getByRole('heading', { level: 1, name: 'Ada Lovelace' })).toBeVisible();
    const saved = await adminCall<{ claims: Claims }>(token, 'GET', userPath);
    expect(saved.claims).toMatchObject({
      name: 'Ada Lovelace',
      given_name: 'Ada',
      family_name: 'Lovelace',
      locale: null,
      nickname: 'countess',
    });
  });

  await test.step('remove a role holder from the role page', async () => {
    await adminCall(token, 'POST', tenantPath(slug, '/roles'), { name: 'auditor', permissions: ['reports:read'] }, 201);
    const other = await createUser(token, { email: randomEmail('cprof-other'), password: randomPassword() }, slug);
    if (!other.id) throw new Error('created user has no id');
    for (const id of [user.id, other.id]) {
      await adminCall(token, 'PUT', tenantPath(slug, `/users/${id}/roles/auditor`), undefined, [200, 201]);
    }
    await openTenantPage(page, slug, 'roles/auditor');
    const holders = page.getByRole('table', { name: 'Users with this role' });
    await expect(holders.locator('tbody tr')).toHaveCount(2);
    await page.getByTestId(`role-holder-remove-${email}`).click();
    const confirm = page.getByRole('alertdialog', { name: 'Remove role?' });
    await expect(confirm).toContainText(email);
    await expectNoA11yViolations(page);
    // Cancel changes nothing.
    await confirm.getByRole('button', { name: 'Cancel' }).click();
    await expect(confirm).toBeHidden();
    await expect(holders.locator('tbody tr')).toHaveCount(2);

    await page.getByTestId(`role-holder-remove-${email}`).click();
    await page.getByRole('alertdialog', { name: 'Remove role?' }).getByRole('button', { name: 'Remove role' }).click();
    await expect(page.getByRole('status').filter({ hasText: `Role auditor removed from ${email}.` })).toBeVisible();
    await expect(holders.locator('tbody tr')).toHaveCount(1);
    await expect(holders).not.toContainText(email);
    const roles = await adminCall<{ items: { name: string }[] }>(token, 'GET', `${userPath}/roles`);
    expect(roles.items.map((r) => r.name)).not.toContain('auditor');
  });

  await test.step("add the user to an organization and remove them from the user's page", async () => {
    const org = await createOrg(token, slug, { slug: 'globex', display_name: 'Globex' });
    await openTenantPage(page, slug, `users/${user.id}`);
    const card = page.getByTestId('user-organizations');
    await expect(card).toContainText('Not a member of any organization.');
    await card.getByTestId('user-org-open-add').click();
    const dialog = page.getByRole('dialog', { name: 'Add to organization' });
    await dialog.getByTestId('user-org-select').selectOption({ label: 'Globex' });
    await expectNoA11yViolations(page);
    await dialog.getByTestId('user-org-add').click();
    await expect(dialog).toBeHidden();
    await expect(page.getByRole('status').filter({ hasText: 'Added to Globex.' })).toBeVisible();
    await expect(card.getByTestId('user-org-globex')).toContainText('No roles');
    const members = await adminCall<{ items: { user_id: string }[] }>(token, 'GET', tenantPath(slug, `/organizations/${org.id}/members`));
    expect(members.items.map((m) => m.user_id)).toContain(user.id);

    // Every organization is joined: the dialog says so instead of offering an empty choice.
    await card.getByTestId('user-org-open-add').click();
    await expect(page.getByTestId('no-addable-orgs')).toBeVisible();
    await page.getByRole('dialog', { name: 'Add to organization' }).getByRole('button', { name: 'Cancel' }).click();

    await card.getByRole('button', { name: 'Remove from Globex' }).click();
    const confirm = page.getByRole('alertdialog', { name: 'Remove from organization?' });
    await expectNoA11yViolations(page);
    await confirm.getByRole('button', { name: 'Remove from organization' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Removed from Globex.' })).toBeVisible();
    await expect(card).toContainText('Not a member of any organization.');
    const after = await adminCall<{ items: { user_id: string }[] }>(token, 'GET', tenantPath(slug, `/organizations/${org.id}/members`));
    expect(after.items.map((m) => m.user_id)).not.toContain(user.id);
  });

  await test.step('edit the organization metadata; anything but a JSON object is refused', async () => {
    const org = await findOrg(token, slug, 'globex');
    if (!org) throw new Error('organization globex not found');
    await openTenantPage(page, slug, `organizations/${org.id}`);
    const field = page.getByTestId('org-metadata');
    await expect(field).toHaveValue('');
    for (const [bad, message] of [
      ['{"plan": ', 'Not valid JSON.'],
      ['["enterprise"]', 'Must be a JSON object'],
    ] as const) {
      await field.fill(bad);
      await page.getByTestId('org-submit').click();
      await expect(page.getByTestId('org-form')).toContainText(message);
    }
    expect((await findOrg(token, slug, 'globex'))?.metadata).toEqual({});

    await field.fill('{"plan": "enterprise", "seats": 25}');
    await expectNoA11yViolations(page);
    await page.getByTestId('org-submit').click();
    await expect(page.getByRole('status').filter({ hasText: 'Organization saved.' })).toBeVisible();
    expect((await findOrg(token, slug, 'globex'))?.metadata).toEqual({ plan: 'enterprise', seats: 25 });
    await page.reload();
    await expect(page.getByTestId('org-metadata')).toHaveValue(/"seats": 25/);
  });
});
