// Custom user attributes (AUTH-14, plans 05-19/05-23): an administrator defines a user-editable
// enum attribute and an admin-only attribute through the admin API; the user edits the editable
// one on /ui/account/attributes (with and without JavaScript), an invalid value is refused with a
// field error, and the value reaches the relying party's ID token through the attribute's claim
// rule.
//
// Each test runs in a tenant of its own, deleted afterwards.
//
// 09.3-08: in the console an administrator creates a Choice and a Yes/No attribute through the type
// picker (no JSON written); the server accepts the generated schemas and the account page renders
// a select and a checkbox for them. A schema written under "Edit as JSON Schema" that the picker
// cannot express (a pattern) switches the picker to "Custom (JSON Schema)" and is saved as written.
// N7 (2026-12-20 re-review): a schema's string `title` is the attribute's Label (the account page's
// field label), not a custom keyword: a titled enum opens as Choice with its Label, and saving
// through the picker keeps the title. Other unknown keywords still make the schema Custom.
// Console test ids: `attribute-label`, `attribute-type-select`, `attribute-choices`, `attribute-schema-preview`,
// `attribute-schema-editor` (the <details>), `attribute-schema`, `attribute-submit`.
//
// Selectors (themes/default/templates/account_attributes.html): form attributes-form, inputs
// attr-{name}, field errors attr-{name}-error, submit attributes-form-submit, messages
// account-msg-N (data-message-key), nav entry account-nav-attributes (on every account page).
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test, type Page } from '@playwright/test';
import {
  adminToken,
  createClient,
  createUser,
  randomEmail,
  randomPassword,
  sharedManagementCredential,
  type ManagementCredential,
} from '../lib/anvil';
import { adminCall, tenantPath } from '../lib/admin-api';
import { authorizationCodeFlow, jwtClaims } from '../lib/code-flow';
import { deleteTenant } from '../lib/email-code';
import { createTenant, randomSlug, signInAtTenant, tenantIssuer } from '../lib/upstream';
import { expectNoA11yViolations } from '../fixtures/axe';
import { openTenantPage, setUpConsoleTenant, type ConsoleTenant } from '../lib/console-v10';

let creds: ManagementCredential;

test.beforeAll(async ({ browser }) => {
  creds = await sharedManagementCredential(browser);
});

const DEPARTMENTS = ['engineering', 'sales', 'support'];

interface AttributeTenant {
  slug: string;
  userId: string;
  email: string;
  password: string;
}

/**
 * A tenant with `department` (user-editable enum, mapped to the `department` ID-token claim) and
 * `cost_center` (admin-only), and one verified user whose cost center the administrator set.
 */
async function attributeTenant(token: string): Promise<AttributeTenant> {
  const slug = randomSlug('attr');
  await createTenant(token, slug);
  await adminCall(token, 'PUT', tenantPath(slug, '/attributes/department'), {
    schema: { type: 'string', title: 'Department', enum: DEPARTMENTS },
    required: false,
    user_editable: true,
    claim: { claim: 'department', tokens: ['id_token'], scope: null },
    position: 0,
  });
  await adminCall(token, 'PUT', tenantPath(slug, '/attributes/cost_center'), {
    schema: { type: 'string', title: 'Cost center', maxLength: 32 },
    required: false,
    user_editable: false,
    position: 1,
  });
  const email = randomEmail('attr');
  const password = randomPassword();
  const user = await createUser(token, { email, password, email_verified: true }, slug);
  if (!user.id) throw new Error('created user has no id');
  await adminCall(token, 'PUT', tenantPath(slug, `/users/${user.id}/attributes`), {
    values: { cost_center: 'CC-1042' },
  });
  return { slug, userId: user.id, email, password };
}

async function storedValues(token: string, t: AttributeTenant): Promise<Record<string, unknown>> {
  const body = await adminCall<{ values: Record<string, unknown> }>(
    token,
    'GET',
    tenantPath(t.slug, `/users/${t.userId}/attributes`),
  );
  return body.values;
}

async function openAttributes(page: Page, slug: string): Promise<void> {
  await page.goto(`${tenantIssuer(slug)}/ui/account/attributes`);
  await expect(page.locator('#attributes-form')).toBeVisible();
}

async function save(page: Page): Promise<void> {
  await page.locator('#attributes-form-submit').click();
}

test('the user edits an editable attribute, invalid values are refused and the claim reaches the ID token', async ({
  page,
}) => {
  const token = await adminToken(creds);
  const t = await attributeTenant(token);
  try {
    await signInAtTenant(page, t.slug, t.email, t.password);

    // Every account page carries the Attributes entry (05-33): from the profile page it opens the
    // attributes page.
    await page.goto(`${tenantIssuer(t.slug)}/ui/account/profile`);
    const navEntry = page.locator('#account-nav-attributes');
    await expect(navEntry).toBeVisible();
    await navEntry.click();
    await expect(page).toHaveURL(/\/ui\/account\/attributes$/);
    await expect(page.locator('#attributes-form')).toBeVisible();
    await expect(page.locator('#account-nav-attributes')).toHaveAttribute('aria-current', 'page');

    await openAttributes(page, t.slug);

    // Only the user-editable attribute is offered; the admin-only one is not shown at all.
    await expect(page.locator('#account-nav-attributes')).toBeVisible();
    await expect(page.locator('#attr-department')).toBeVisible();
    await expect(page.locator('#attr-cost_center')).toHaveCount(0);
    await expect(page.locator('#attr-cost_center-value')).toHaveCount(0);

    await page.locator('#attr-department').selectOption('sales');
    await save(page);
    await expect(page.locator('#account-msg-1')).toHaveAttribute('data-message-key', 'attributes.saved');
    await expect(page.locator('#attr-department')).toHaveValue('sales');
    expect(await storedValues(token, t)).toEqual({ cost_center: 'CC-1042', department: 'sales' });

    // A value outside the enum (an option added to the page, as a tampered form would send) is
    // refused with a field error, and nothing changes.
    await page.locator('#attr-department').evaluate((el) => {
      const select = el as HTMLSelectElement;
      const option = document.createElement('option');
      option.value = 'marketing';
      option.textContent = 'marketing';
      select.append(option);
      select.value = 'marketing';
    });
    await save(page);
    await expect(page.locator('#account-msg-1')).toHaveAttribute('data-message-key', 'attributes.invalid');
    await expect(page.locator('#attr-department-error')).toBeVisible();
    await expect(page.locator('#attr-department')).toHaveAttribute('aria-invalid', 'true');
    expect((await storedValues(token, t)).department).toBe('sales');
    // Post/Redirect/Get (07.1-21): the refusal is a GET; reloading it shows the plain form.
    await expect(page).toHaveURL(
      (url) => url.pathname.endsWith('/ui/account/attributes') && url.searchParams.has('flow'),
    );
    await page.reload();
    await expect(page.locator('#attr-department-error')).toHaveCount(0);
    await expect(page.locator('#attr-department')).toHaveValue('sales');

    // The mapped claim is in the relying party's ID token (the session already exists).
    const redirectUri = 'https://attributes-rp.example.test/callback';
    const client = await createClient(
      token,
      {
        name: 'attributes RP',
        client_type: 'confidential',
        application_type: 'web',
        auth_method: 'client_secret_basic',
        redirect_uris: [redirectUri],
        grant_types: ['authorization_code'],
        scopes: ['openid', 'email'],
      },
      t.slug,
    );
    if (!client.client_secret) throw new Error('client created without a secret');
    const tokens = await authorizationCodeFlow(
      page,
      { client_id: client.client_id, client_secret: client.client_secret, redirect_uri: redirectUri },
      'openid email',
      async () => {},
      tenantIssuer(t.slug),
    );
    if (!tokens.id_token) throw new Error('no id_token');
    const claims = jwtClaims(tokens.id_token);
    expect(claims.department).toBe('sales');
    expect(claims).not.toHaveProperty('cost_center');
  } finally {
    await deleteTenant(token, t.slug);
  }
});

test('the attributes page works without JavaScript', async ({ browser }) => {
  const token = await adminToken(creds);
  const t = await attributeTenant(token);
  const context = await browser.newContext({ javaScriptEnabled: false });
  try {
    const page = await context.newPage();
    await signInAtTenant(page, t.slug, t.email, t.password);
    await openAttributes(page, t.slug);
    await page.locator('#attr-department').selectOption('support');
    await save(page);
    await expect(page.locator('#account-msg-1')).toHaveAttribute('data-message-key', 'attributes.saved');
    await expect(page.locator('#attr-department')).toHaveValue('support');
    expect((await storedValues(token, t)).department).toBe('support');

    // Clearing the optional value removes it.
    await page.locator('#attr-department').selectOption('');
    await save(page);
    await expect(page.locator('#account-msg-1')).toHaveAttribute('data-message-key', 'attributes.saved');
    expect(await storedValues(token, t)).toEqual({ cost_center: 'CC-1042' });
  } finally {
    await context.close();
    await deleteTenant(token, t.slug);
  }
});

async function newAttributeForm(page: Page, slug: string, name: string): Promise<void> {
  await openTenantPage(page, slug, 'attributes/new');
  await expect(page.getByRole('heading', { level: 1, name: 'Create attribute' })).toBeVisible();
  await page.getByTestId('attribute-name').fill(name);
  await page.getByLabel('Editable by the user').check();
}

async function createdAttribute(page: Page, slug: string, name: string): Promise<void> {
  await page.getByTestId('attribute-submit').click();
  await expect(page).toHaveURL((url) => url.pathname === `/console/t/${slug}/attributes/${name}`);
  await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
}

test.describe('console attribute type picker', () => {
  const consoleTenants: ConsoleTenant[] = [];
  test.afterAll(async () => {
    for (const t of consoleTenants) await t.cleanup();
  });

  test('Choice and Yes/No attributes from the picker render as a select and a checkbox on the account page', async ({
    page,
    browser,
  }) => {
    test.setTimeout(120_000);
    const tenant = await setUpConsoleTenant(browser, page, 'cattr');
    consoleTenants.push(tenant);
    const { token, slug } = tenant;

    await test.step('the empty list offers to create the first attribute', async () => {
      await openTenantPage(page, slug, 'attributes');
      await expect(page.getByTestId('attributes-empty')).toBeVisible();
      await expectNoA11yViolations(page);
    });

    await test.step('Choice: the choices become a string enum', async () => {
      await newAttributeForm(page, slug, 'team');
      await page.getByTestId('attribute-type-select').selectOption({ label: 'Choice' });
      await page.getByTestId('attribute-choices').fill('red\nblue\n\nred\ngreen');
      const preview = page.getByTestId('attribute-schema-preview');
      await expect(preview).toContainText('"enum"');
      await expect(preview).toContainText('"green"');
      // The raw editor stays closed and holds the same generated schema.
      await expect(page.getByTestId('attribute-schema-editor')).not.toHaveAttribute('open', '');
      await expectNoA11yViolations(page);
      await createdAttribute(page, slug, 'team');
      const saved = await adminCall<{ schema: unknown }>(token, 'GET', tenantPath(slug, '/attributes/team'));
      expect(saved.schema).toEqual({ type: 'string', enum: ['red', 'blue', 'green'] });
      // The saved definition opens with its type picked.
      await expect(page.getByTestId('attribute-type-select')).toHaveValue('choice');
      await expect(page.getByTestId('attribute-name')).toBeDisabled();
    });

    await test.step('Yes/No: a boolean', async () => {
      await newAttributeForm(page, slug, 'newsletter');
      await page.getByTestId('attribute-type-select').selectOption({ label: 'Yes/No' });
      await expect(page.getByTestId('attribute-schema-preview')).toContainText('"boolean"');
      await createdAttribute(page, slug, 'newsletter');
      const saved = await adminCall<{ schema: unknown }>(token, 'GET', tenantPath(slug, '/attributes/newsletter'));
      expect(saved.schema).toEqual({ type: 'boolean' });
    });

    await test.step('the account page renders a select and a checkbox', async () => {
      const email = randomEmail('cattr-user');
      const password = randomPassword();
      await createUser(token, { email, password, email_verified: true }, slug);
      const context = await browser.newContext();
      try {
        const user = await context.newPage();
        await signInAtTenant(user, slug, email, password);
        await openAttributes(user, slug);
        await expect(user.locator('select#attr-team')).toBeVisible();
        expect(await user.locator('select#attr-team option').allTextContents()).toEqual(
          expect.arrayContaining(['red', 'blue', 'green']),
        );
        await expect(user.locator('input#attr-newsletter[type="checkbox"]')).toBeVisible();
      } finally {
        await context.close();
      }
    });
  });

  test('a titled Choice attribute opens as Choice with its Label, and the Label is saved as the title', async ({
    page,
    browser,
  }) => {
    test.setTimeout(90_000);
    const tenant = await setUpConsoleTenant(browser, page, 'cattr-title');
    consoleTenants.push(tenant);
    const { token, slug } = tenant;
    // The same definition the UX tour seeds (lib/ux-tour.ts).
    await adminCall(token, 'PUT', tenantPath(slug, '/attributes/department'), {
      schema: { type: 'string', title: 'Department', enum: ['Engineering', 'Sales', 'Support'] },
      required: false,
      user_editable: true,
      claim: null,
      position: 0,
    });

    await openTenantPage(page, slug, 'attributes/department');
    await expect(page.getByRole('heading', { level: 1, name: 'department' })).toBeVisible();
    await expect(page.getByTestId('attribute-type-select')).toHaveValue('choice');
    await expect(page.getByTestId('attribute-type-select').locator('option:checked')).toHaveText('Choice');
    await expect(page.getByTestId('attribute-label')).toHaveValue('Department');
    await expect(page.getByTestId('attribute-choices')).toHaveValue('Engineering\nSales\nSupport');
    // The raw editor is closed (not Custom) and its schema keeps the title.
    await expect(page.getByTestId('attribute-schema-editor')).not.toHaveAttribute('open', '');
    await expect(page.getByTestId('attribute-schema-preview')).toContainText('"title": "Department"');
    await expectNoA11yViolations(page);

    await page.getByTestId('attribute-label').fill('Team department');
    await expect(page.getByTestId('attribute-schema-preview')).toContainText('"title": "Team department"');
    await page.getByTestId('attribute-submit').click();
    await expect(page.getByText('Attribute saved.')).toBeVisible();
    const saved = await adminCall<{ schema: unknown }>(token, 'GET', tenantPath(slug, '/attributes/department'));
    expect(saved.schema).toEqual({ type: 'string', title: 'Team department', enum: ['Engineering', 'Sales', 'Support'] });

    // An empty Label removes the title.
    await page.getByTestId('attribute-label').fill('');
    await expect(page.getByTestId('attribute-schema-preview')).not.toContainText('"title"');

    // A title next to another keyword the picker cannot express is still Custom, and the title is kept.
    await page.getByTestId('attribute-schema-editor').locator('summary').click();
    const raw = { type: 'string', title: 'Department', pattern: '^[A-Z]' };
    await page.getByTestId('attribute-schema').fill(JSON.stringify(raw));
    await expect(page.getByTestId('attribute-type-select')).toHaveValue('custom');
    await expect(page.getByTestId('attribute-label')).toHaveValue('Department');
  });

  test('a raw JSON Schema the picker cannot express is saved as written', async ({ page, browser }) => {
    test.setTimeout(90_000);
    const tenant = await setUpConsoleTenant(browser, page, 'cattr-raw');
    consoleTenants.push(tenant);
    const { token, slug } = tenant;

    await newAttributeForm(page, slug, 'employee_id');
    await page.getByTestId('attribute-schema-editor').locator('summary').click();
    const raw = { type: 'string', pattern: '^E[0-9]{4}$', maxLength: 5 };
    await page.getByTestId('attribute-schema').fill(JSON.stringify(raw));
    await expect(page.getByTestId('attribute-type-select')).toHaveValue('custom');
    await expect(page.getByTestId('attribute-schema-preview')).toHaveCount(0);
    await expectNoA11yViolations(page);
    // Invalid JSON is caught before anything is sent.
    await page.getByTestId('attribute-schema').fill('{"type": ');
    await expect(page.getByTestId('attribute-schema-feedback')).toContainText('Not valid JSON');
    await page.getByTestId('attribute-schema').fill(JSON.stringify(raw));
    await createdAttribute(page, slug, 'employee_id');
    const saved = await adminCall<{ schema: unknown }>(token, 'GET', tenantPath(slug, '/attributes/employee_id'));
    expect(saved.schema).toEqual(raw);
    // A custom schema opens in the raw editor.
    await expect(page.getByTestId('attribute-type-select')).toHaveValue('custom');
    await expect(page.getByTestId('attribute-schema-editor')).toHaveAttribute('open', '');

    // The Danger zone deletes it after the name is typed.
    await page.getByTestId('danger-zone').getByRole('button', { name: 'Delete attribute' }).click();
    const dialog = page.getByRole('alertdialog', { name: 'Delete this attribute?' });
    await dialog.getByTestId('danger-zone-confirm-input').fill('employee_id');
    await dialog.getByRole('button', { name: 'Delete attribute' }).click();
    await expect(page).toHaveURL((url) => url.pathname === `/console/t/${slug}/attributes`);
    await adminCall(token, 'GET', tenantPath(slug, '/attributes/employee_id'), undefined, 404);
  });
});
