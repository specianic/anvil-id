// 09.3-06 (audit B1, UI-09): the console header's account menu reaches the admin's own account and
// the account area leads back. An admin signs in to the console, opens the account menu (the email
// in the header), follows "Your account" to the system tenant's account overview
// (/t/system/ui/account/), follows "Back to console" (#link-console, 09.3-13) and is back in the
// signed-in console; "Security" opens /t/system/ui/account/security. On a phone the same entries
// are in the Menu drawer. Nothing is stubbed: the account pages are the real server pages, signed
// in through the console's own sign-in session.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test, type Page } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import {
  adminToken,
  createConsoleAdmin,
  randomEmail,
  randomPassword,
  sharedManagementCredential,
  type AdminAccount,
} from '../lib/anvil';
import { consoleLogin, consoleSignOut, expectConsoleHome } from '../lib/console';

let admin: AdminAccount;

test.beforeAll(async ({ browser }) => {
  const token = await adminToken(await sharedManagementCredential(browser));
  admin = { email: randomEmail('acct-menu'), password: randomPassword() };
  await createConsoleAdmin(token, admin);
});

/** Opens the header's account menu and returns its list of entries. */
async function openAccountMenu(page: Page) {
  const trigger = page.getByTestId('console-admin');
  await expect(trigger).toHaveText(admin.email);
  await trigger.click();
  await expect(trigger).toHaveAttribute('aria-expanded', 'true');
  return page.locator(`[id="${await trigger.getAttribute('aria-controls')}"]`);
}

/** The system tenant's account overview of the signed-in admin, with the way back to the console. */
async function expectOwnAccountOverview(page: Page): Promise<void> {
  await expect(page).toHaveURL((url) => url.pathname === '/t/system/ui/account/');
  await expect(page.locator('#account-overview')).toBeVisible();
  await expect(page.locator('#account-identity')).toHaveText(admin.email);
  await expect(page.locator('#link-console')).toBeVisible();
}

test('console account menu: Your account and back to console, Security', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await consoleLogin(page, admin);

  await test.step('Your account opens the admin’s own account overview', async () => {
    const menu = await openAccountMenu(page);
    await menu.getByRole('link', { name: 'Your account' }).click();
    await expectOwnAccountOverview(page);
    await expectNoA11yViolations(page);
  });

  await test.step('Back to console returns to the signed-in console', async () => {
    await page.locator('#link-console').click();
    await expectConsoleHome(page);
    await expect(page.getByTestId('console-admin')).toHaveText(admin.email);
  });

  await test.step('Security opens the admin’s security page', async () => {
    const menu = await openAccountMenu(page);
    await menu.getByRole('link', { name: 'Security' }).click();
    await expect(page).toHaveURL((url) => url.pathname === '/t/system/ui/account/security');
    await expect(page.locator('#account-identity')).toHaveText(admin.email);
    await expect(page.locator('#two-step-status')).toBeVisible();
    await page.locator('#link-console').click();
    await expectConsoleHome(page);
  });

  await test.step('Sign out from the account menu ends at the login page', async () => {
    await consoleSignOut(page);
    await expect(page).toHaveURL((url) => url.pathname.startsWith('/t/system/ui/login'));
  });
});

test('phone: the Menu drawer holds the account entries and leads to the account and back', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await consoleLogin(page, admin);
  await expect(page.getByTestId('console-admin')).toBeHidden();

  const menu = page.getByRole('button', { name: 'Menu', exact: true });
  const drawer = page.getByRole('dialog', { name: 'Menu' });
  await menu.click();
  await expect(drawer.getByText(admin.email)).toBeVisible();
  await drawer.getByRole('link', { name: 'Your account' }).click();
  await expectOwnAccountOverview(page);

  await page.locator('#link-console').click();
  await expectConsoleHome(page);
  await menu.click();
  await drawer.getByRole('link', { name: 'Security' }).click();
  await expect(page).toHaveURL((url) => url.pathname === '/t/system/ui/account/security');

  // Sign out from the drawer.
  await page.locator('#link-console').click();
  await expectConsoleHome(page);
  await consoleSignOut(page);
  await expect(page).toHaveURL((url) => url.pathname.startsWith('/t/system/ui/login'));
});
