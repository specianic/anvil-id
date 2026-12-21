// Console edits of records whose other fields are fixed: a password hash profile is renamed (its
// hash settings stay; a name another profile has is refused), and an initial access token's
// description is edited (its expiry and uses stay; for other limits it is revoked and reissued).
//
// Runs in a tenant of its own, deleted afterwards.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import { allowClipboard, openTenantPage, setUpConsoleTenant, takeOneTimeSecret, type ConsoleTenant } from '../lib/console-v04';

let tenant: ConsoleTenant | undefined;

test.afterAll(async () => {
  await tenant?.cleanup();
});

/** The published Firebase scrypt test parameters (firebase/scrypt README); not a secret. */
const FB_SIGNER_KEY =
  'jxspr8Ki0RYycVU8zykbdLGjFQ3McFUH0uiiTvC8pVMXAn210wjLNmdZJzxUECKbm0QsEmYUSDzZvpjeJ9WmXA==';

test('console: rename a password hash profile and edit an initial access token description', async ({ page, browser }) => {
  test.setTimeout(120_000);
  tenant = await setUpConsoleTenant(browser, page, 'cren');
  const { slug } = tenant;
  await allowClipboard(page);

  await test.step('create two profiles', async () => {
    await openTenantPage(page, slug, 'password-profiles');
    for (const name of ['firebse-prod', 'firebase-staging']) {
      await page.getByTestId('new-profile').first().click();
      const dialog = page.getByRole('dialog', { name: 'Create profile' });
      await dialog.getByTestId('profile-name').fill(name);
      await dialog.getByTestId('profile-signer-key').fill(FB_SIGNER_KEY);
      await dialog.getByTestId('profile-submit').click();
      await expect(dialog).toBeHidden();
      await expect(page.locator(`[data-testid="profile-row"][data-name="${name}"]`)).toBeVisible();
    }
  });

  await test.step('a name another profile has is refused; the typo is then fixed', async () => {
    await page.getByRole('button', { name: 'Rename firebse-prod' }).click();
    const dialog = page.getByRole('dialog', { name: 'Rename profile' });
    await expect(dialog.getByTestId('profile-rename-name')).toHaveValue('firebse-prod');
    await expectNoA11yViolations(page);
    await dialog.getByTestId('profile-rename-name').fill('firebase-staging');
    await dialog.getByTestId('profile-rename-submit').click();
    await expect(dialog).toContainText('Another profile in this tenant has this name.');
    await dialog.getByTestId('profile-rename-name').fill('firebase-prod');
    await dialog.getByTestId('profile-rename-submit').click();
    await expect(dialog).toBeHidden();
    await expect(page.getByRole('status')).toHaveText('Profile renamed to firebase-prod.');
    const row = page.getByRole('row').filter({ has: page.locator('[data-testid="profile-row"][data-name="firebase-prod"]') });
    await expect(row).toContainText('Firebase (scrypt)');
    await expect(page.locator('[data-testid="profile-row"][data-name="firebse-prod"]')).toHaveCount(0);
  });

  await test.step('edit an initial access token description; expiry and uses stay', async () => {
    await openTenantPage(page, slug, 'settings/registration');
    await page.getByTestId('iat-description').fill('partnr onboarding');
    await page.getByTestId('iat-uses').fill('2');
    await page.getByTestId('create-iat').click();
    await takeOneTimeSecret(page, 'iat-value');
    const before = page.getByRole('row').filter({ hasText: 'partnr onboarding' });
    await expect(before).toContainText('Usable');

    await page.getByRole('button', { name: 'Edit description of token partnr onboarding' }).click();
    const dialog = page.getByRole('dialog', { name: 'Edit token description' });
    await expect(dialog.getByTestId('iat-edit-description')).toHaveValue('partnr onboarding');
    await expect(dialog).toContainText('revoke it and create a new one');
    await expectNoA11yViolations(page);
    await dialog.getByTestId('iat-edit-description').fill('partner onboarding');
    await dialog.getByTestId('iat-edit-submit').click();
    await expect(dialog).toBeHidden();
    const after = page.getByRole('row').filter({ hasText: 'partner onboarding' });
    await expect(after).toContainText('Usable');
    await expect(after).toContainText('2');
    await expect(page.getByRole('row').filter({ hasText: 'partnr onboarding' })).toHaveCount(0);
  });
});
