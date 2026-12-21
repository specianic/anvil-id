// Account deletion without JavaScript: the Security page's "Delete account" section posts a plain
// form, the confirmation step is its own page (Cancel is a link back, nothing changes), and the
// confirmed POST deletes the account, signs the browser out and shows the confirmation page. The
// account pages then ask to sign in, the old password no longer works and the deletion is audited
// `user_deleted` by the user. With the tenant's `allow_account_deletion` off the section is not
// shown.
//
// Runs in the Playwright `nojs` project (JavaScript disabled); each test asserts that it really is off.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test, type Page } from '@playwright/test';
import {
  adminToken,
  anvilUrl,
  createUser,
  login,
  randomEmail,
  randomPassword,
  sharedManagementCredential,
  type ManagementCredential,
} from '../lib/anvil';
import { withTenantSettings } from '../lib/admin';
import { auditEvents, signInDirect } from '../lib/account';

const security = () => `${anvilUrl()}/ui/account/security`;

let creds: ManagementCredential;

test.beforeAll(async ({ browser }) => {
  creds = await sharedManagementCredential(browser);
});

async function newUser(prefix: string): Promise<{ id: string; email: string; password: string }> {
  const email = randomEmail(prefix);
  const password = randomPassword();
  const user = await createUser(await adminToken(creds), { email, password, email_verified: true });
  if (!user.id) throw new Error('created user has no id');
  return { id: user.id, email, password };
}

async function expectJavaScriptOff(page: Page): Promise<void> {
  await page.goto(`${anvilUrl()}/ui/login`);
  await page.setContent(
    '<p id="probe">no</p><script>document.getElementById("probe").textContent = "yes"</script>',
  );
  await expect(page.locator('#probe')).toHaveText('no');
}

test('a user deletes their own account without JavaScript', async ({ page }) => {
  await expectJavaScriptOff(page);
  const user = await newUser('nojs-delete');
  await signInDirect(page, user.email, user.password);

  await page.goto(security());
  const submit = page.locator('#account-delete-form-submit');
  await expect(page.locator('#account-delete-heading')).toHaveText('Delete account');
  await submit.click();
  // The question is its own page and names the account; Cancel changes nothing.
  await expect(page.locator('#account-confirm')).toHaveAttribute('data-action', 'delete-account');
  await expect(page.locator('#confirm-heading')).toHaveText(`Delete the account ${user.email}?`);
  await page.locator('#link-confirm-cancel').click();
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/account/security'));

  await submit.click();
  await page.locator('#form-confirm-submit').click();
  await expect(page.locator('#message-body')).toHaveAttribute('data-message-key', 'account_delete.done');

  // Signed out: the account pages ask to sign in, and the old password no longer works.
  await page.goto(security());
  await expect(page).toHaveURL((url) => url.pathname.endsWith('/ui/login'));
  await login(page, user.email, user.password);
  await expect(page.locator('[data-message-key="login.invalid_credentials"]')).toBeVisible();

  const events = await auditEvents(await adminToken(creds), { action: 'user_deleted', target: user.id });
  expect(events.filter((e) => e.target === user.id && e.outcome === 'success')).toHaveLength(1);
});

test('with account deletion turned off the section is not shown', async ({ page }) => {
  await expectJavaScriptOff(page);
  const user = await newUser('nojs-delete-off');
  await withTenantSettings(await adminToken(creds), { allow_account_deletion: false }, async () => {
    await signInDirect(page, user.email, user.password);
    await page.goto(security());
    await expect(page.locator('#passkeys-heading')).toBeVisible();
    await expect(page.locator('#account-delete')).toHaveCount(0);
  });
});
