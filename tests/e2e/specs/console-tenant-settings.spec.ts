// Tenant identity and settings gaps closed in the console: renaming a tenant and setting, changing
// and clearing its custom host (Tenant settings page; a host change asks first because the issuer
// moves, an invalid host is refused next to the field), enabling ES256 / Ed25519 next to RS256
// (Signing keys page; RS256 cannot be turned off, the rotate dialog then offers the new algorithm,
// and turning off an algorithm an application uses is refused with 409), and on the Sign-in &
// sign-up page: "require a verified email", CAPTCHA (the secret is write-only: never echoed back,
// required again to change the site key, "off" deletes it) and the organization claim rules.
//
// Runs in a tenant of its own, deleted afterwards. Every state change is checked through the admin
// API, and the pages pass the axe audit.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import { adminCall, tenantPath } from '../lib/admin-api';
import { createClient } from '../lib/anvil';
import { listTenantKeys, openTenantPage, setUpConsoleTenant, type ConsoleTenant } from '../lib/console-v10';

interface TenantView {
  display_name: string;
  host?: string | null;
  issuer: string;
  settings: {
    require_verified_email: boolean;
    signing_algs: string[];
    captcha?: { provider: string; site_key: string; configured: boolean } | null;
    claims: Record<string, { claim: string; tokens: string[]; scope?: string | null } | null | undefined>;
  };
}

const tenants: ConsoleTenant[] = [];

test.afterAll(async () => {
  for (const t of tenants) await t.cleanup();
});

const getTenant = (token: string, slug: string) => adminCall<TenantView>(token, 'GET', tenantPath(slug));

test('console: rename a tenant and set, change and clear its custom host', async ({ page, browser }) => {
  test.setTimeout(120_000);
  const tenant = await setUpConsoleTenant(browser, page, 'ctset');
  tenants.push(tenant);
  const { token, slug } = tenant;
  const form = page.getByTestId('tenant-identity-form');
  const host = `${slug}.login.example.test`;

  await test.step('rename the tenant', async () => {
    await openTenantPage(page, slug, 'tenant');
    await expect(page.getByRole('heading', { level: 1, name: 'Tenant settings' })).toBeVisible();
    await expect(page.getByTestId('tenant-slug')).toHaveText(slug);
    await expect(form.getByLabel('Custom host')).toHaveValue('');
    await expectNoA11yViolations(page);

    // An empty name is refused before any request.
    await form.getByLabel('Display name').fill('  ');
    await form.getByTestId('save-tenant').click();
    await expect(form.getByLabel('Display name')).toHaveAttribute('aria-invalid', 'true');

    await form.getByLabel('Display name').fill(`Renamed ${slug}`);
    await form.getByTestId('save-tenant').click();
    await expect(form.getByRole('status').filter({ hasText: 'Tenant saved.' })).toBeVisible();
    expect((await getTenant(token, slug)).display_name).toBe(`Renamed ${slug}`);
    // No host change: no confirmation.
    await expect(page.getByRole('alertdialog')).toHaveCount(0);
  });

  await test.step('an invalid host is refused next to the field', async () => {
    await form.getByLabel('Custom host').fill('https://bad.example.test/path');
    await expect(form.getByTestId('tenant-host-warning')).toBeVisible();
    await form.getByTestId('save-tenant').click();
    const dialog = page.getByRole('alertdialog', { name: "Change the tenant's host?" });
    await dialog.getByRole('button', { name: 'Change host' }).click();
    await expect(dialog).toBeHidden();
    await expect(form.getByLabel('Custom host')).toHaveAttribute('aria-invalid', 'true');
    expect((await getTenant(token, slug)).host ?? null).toBeNull();
  });

  await test.step('set a host: the page asks first, then the issuer is the host', async () => {
    await form.getByLabel('Custom host').fill(host);
    await form.getByTestId('save-tenant').click();
    const dialog = page.getByRole('alertdialog', { name: "Change the tenant's host?" });
    await expect(dialog.getByTestId('tenant-host-confirm')).toContainText(host);
    await expectNoA11yViolations(page);
    // Cancel keeps everything as it was.
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog).toBeHidden();
    expect((await getTenant(token, slug)).host ?? null).toBeNull();

    await form.getByTestId('save-tenant').click();
    await dialog.getByRole('button', { name: 'Change host' }).click();
    await expect(form.getByRole('status').filter({ hasText: 'Tenant saved.' })).toBeVisible();
    const saved = await getTenant(token, slug);
    expect(saved.host).toBe(host);
    expect(new URL(saved.issuer).host).toBe(host);
    await expect(form.getByLabel('Issuer', { exact: true })).toHaveValue(saved.issuer);
    await page.reload();
    await expect(form.getByLabel('Custom host')).toHaveValue(host);
  });

  await test.step('clearing the host sends null and the issuer goes back to the path', async () => {
    await form.getByLabel('Custom host').fill('');
    await form.getByTestId('save-tenant').click();
    const dialog = page.getByRole('alertdialog', { name: "Change the tenant's host?" });
    await expect(dialog).toContainText('is removed');
    await dialog.getByRole('button', { name: 'Change host' }).click();
    await expect(form.getByRole('status').filter({ hasText: 'Tenant saved.' })).toBeVisible();
    const saved = await getTenant(token, slug);
    expect(saved.host ?? null).toBeNull();
    expect(saved.issuer).toMatch(new RegExp(`/t/${slug}$`));
  });
});

test('console: enable ES256 and Ed25519 signing; RS256 stays on; an algorithm in use cannot be turned off', async ({
  page,
  browser,
}) => {
  test.setTimeout(120_000);
  const tenant = await setUpConsoleTenant(browser, page, 'ctalg');
  tenants.push(tenant);
  const { token, slug } = tenant;
  const card = page.getByTestId('signing-algorithms');

  await test.step('RS256 is on and locked; enabling ES256 creates its key', async () => {
    await openTenantPage(page, slug, 'keys');
    await expect(card.getByTestId('signing-alg-RS256')).toBeChecked();
    await expect(card.getByTestId('signing-alg-RS256')).toBeDisabled();
    await expect(card.getByTestId('signing-alg-ES256')).not.toBeChecked();
    await expectNoA11yViolations(page);

    await card.getByTestId('signing-alg-ES256').check();
    await card.getByTestId('save-signing-algs').click();
    await expect(card.getByRole('status').filter({ hasText: 'Signing algorithms saved.' })).toBeVisible();
    expect((await getTenant(token, slug)).settings.signing_algs).toEqual(['RS256', 'ES256']);
    expect((await listTenantKeys(token, slug)).some((k) => k.alg === 'ES256' && k.state === 'active')).toBe(true);
    await expect(page.getByRole('table', { name: 'Signing keys' }).getByRole('row').filter({ hasText: 'ES256' })).not.toHaveCount(0);
  });

  await test.step('the rotate dialog now offers ES256', async () => {
    await page.getByTestId('rotate-key').click();
    const dialog = page.getByRole('alertdialog', { name: 'Rotate signing key?' });
    await expect(dialog.getByTestId('rotate-key-alg').locator('option')).toHaveText(['RS256', 'ES256']);
    await dialog.getByRole('button', { name: 'Cancel' }).click();
  });

  await test.step('turning off an algorithm an application uses is refused', async () => {
    await createClient(
      token,
      {
        name: 'es256 app',
        client_type: 'confidential',
        application_type: 'web',
        auth_method: 'client_secret_basic',
        redirect_uris: ['https://rp.example.test/callback'],
        grant_types: ['authorization_code'],
        scopes: ['openid'],
        id_token_signed_response_alg: 'ES256',
      },
      slug,
    );
    await card.getByTestId('signing-alg-ES256').uncheck();
    await card.getByTestId('signing-alg-Ed25519').check();
    await card.getByTestId('save-signing-algs').click();
    await expect(card.getByRole('alert')).toContainText('ES256');
    expect((await getTenant(token, slug)).settings.signing_algs).toEqual(['RS256', 'ES256']);

    // Keeping ES256 and adding Ed25519 is fine.
    await card.getByTestId('signing-alg-ES256').check();
    await card.getByTestId('save-signing-algs').click();
    await expect(card.getByRole('status').filter({ hasText: 'Signing algorithms saved.' })).toBeVisible();
    expect((await getTenant(token, slug)).settings.signing_algs).toEqual(['RS256', 'ES256', 'Ed25519']);
  });
});

test('console: verified email, CAPTCHA with a write-only secret, and organization claim rules', async ({
  page,
  browser,
}) => {
  test.setTimeout(120_000);
  const tenant = await setUpConsoleTenant(browser, page, 'ctcap');
  tenants.push(tenant);
  const { token, slug } = tenant;
  const form = page.getByTestId('login-settings-form');
  const section = page.getByTestId('captcha-section');
  const save = form.getByTestId('save-login-settings');
  const saved = form.getByTestId('login-settings-save-bar').getByRole('status');
  const secret = `e2e-captcha-secret-${slug}`;

  await openTenantPage(page, slug, 'settings');

  await test.step('require a verified email address', async () => {
    await form.getByTestId('require-verified-email').check();
    await save.click();
    await expect(saved).toHaveText('Sign-in settings saved.');
    expect((await getTenant(token, slug)).settings.require_verified_email).toBe(true);
  });

  await test.step('turning CAPTCHA on needs a site key and a secret (checked before any request)', async () => {
    await section.getByTestId('captcha-enabled').check();
    await save.click();
    await expect(section.getByTestId('captcha-site-key')).toHaveAttribute('aria-invalid', 'true');
    await expect(section.getByTestId('captcha-secret')).toHaveAttribute('aria-invalid', 'true');
    expect((await getTenant(token, slug)).settings.captcha ?? null).toBeNull();
    await expectNoA11yViolations(page);
  });

  await test.step('save CAPTCHA: the secret is stored but never shown again', async () => {
    await section.getByLabel('Provider').selectOption('hcaptcha');
    await section.getByTestId('captcha-site-key').fill('e2e-site-key');
    await section.getByTestId('captcha-secret').fill(secret);
    await save.click();
    await expect(saved).toHaveText('Sign-in settings saved.');
    const captcha = (await getTenant(token, slug)).settings.captcha;
    expect(captcha).toEqual({ provider: 'hcaptcha', site_key: 'e2e-site-key', configured: true });
    await expect(section.getByTestId('captcha-secret')).toHaveValue('');

    await page.reload();
    await expect(section.getByTestId('captcha-enabled')).toBeChecked();
    await expect(section.getByTestId('captcha-site-key')).toHaveValue('e2e-site-key');
    await expect(section.getByTestId('captcha-secret')).toHaveValue('');
    await expect(section).toContainText('A secret key is stored and cannot be shown.');
    expect(await page.content()).not.toContain(secret);
  });

  await test.step('changing the site key asks for the secret again', async () => {
    await section.getByTestId('captcha-site-key').fill('e2e-site-key-2');
    await save.click();
    await expect(section.getByTestId('captcha-secret')).toHaveAttribute('aria-invalid', 'true');
    expect((await getTenant(token, slug)).settings.captcha?.site_key).toBe('e2e-site-key');
    await section.getByTestId('captcha-site-key').fill('e2e-site-key');
  });

  await test.step('organization claim rules: rename one, turn the other off', async () => {
    const orgRoles = form.getByTestId('claim-rule-org_roles');
    const orgPermissions = form.getByTestId('claim-rule-org_permissions');
    await expect(orgRoles.getByLabel('Put organization roles into tokens')).toBeChecked();
    await orgRoles.getByLabel('Claim name').fill('tenant_org_roles');
    await orgPermissions.getByLabel('Put organization permissions into tokens').uncheck();
    await save.click();
    await expect(saved).toHaveText('Sign-in settings saved.');
    const claims = (await getTenant(token, slug)).settings.claims;
    expect(claims.org_roles?.claim).toBe('tenant_org_roles');
    expect(claims.org_permissions ?? null).toBeNull();
    // The tenant-wide rules are untouched.
    expect(claims.roles?.claim).toBe('roles');
    expect(claims.permissions?.claim).toBe('permissions');
    // The CAPTCHA (unchanged in the form) was not sent: still configured.
    expect((await getTenant(token, slug)).settings.captcha?.configured).toBe(true);
  });

  await test.step('turning CAPTCHA off deletes it', async () => {
    await section.getByTestId('captcha-enabled').uncheck();
    await expect(section).toContainText('deletes the stored secret key');
    await save.click();
    await expect(saved).toHaveText('Sign-in settings saved.');
    expect((await getTenant(token, slug)).settings.captcha ?? null).toBeNull();
    await expectNoA11yViolations(page);
  });
});
