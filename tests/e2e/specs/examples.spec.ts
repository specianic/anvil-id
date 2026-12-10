// Shared sign-in spec for the framework examples (DX-06, plan 09-12). Every examples/<name>/ app
// must pass both tests: the browser flow through AnvilID's built-in login page, and the headless
// helper (tests/e2e/lib/headless-signin.ts) that developers reuse in their own suites.
//
// Run through scripts/example-signin.sh <name> with playwright.examples.config.ts. The main e2e
// config (playwright.config.ts) also matches this file; without EXAMPLE_URL it is skipped there.
//
// Env: EXAMPLE_URL, EXAMPLE_LOGIN_PATH, EXAMPLE_SIGNED_IN_TEXT, EXAMPLE_USER_EMAIL,
// EXAMPLE_USER_PASSWORD, ANVILID_ISSUER.

import { expect, test } from '@playwright/test';
import { login, requireEnv } from '../lib/anvil';
import { signInHeadless } from '../lib/headless-signin';

test.skip(!process.env.EXAMPLE_URL, 'run through scripts/example-signin.sh <name>');

function settings() {
  const appUrl = requireEnv('EXAMPLE_URL');
  const loginPath = process.env.EXAMPLE_LOGIN_PATH || '/login';
  const email = requireEnv('EXAMPLE_USER_EMAIL');
  return {
    appUrl,
    appLoginUrl: new URL(loginPath, `${appUrl}/`).href,
    issuer: requireEnv('ANVILID_ISSUER'),
    email,
    password: requireEnv('EXAMPLE_USER_PASSWORD'),
    signedInText: process.env.EXAMPLE_SIGNED_IN_TEXT || email,
  };
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

test('signs in through the login page', async ({ page }) => {
  const s = settings();
  await page.goto(s.appLoginUrl);
  await expect(page).toHaveURL(new RegExp(`^${escapeRegExp(s.issuer)}/ui/login`));
  await login(page, s.email, s.password);
  await expect(page).toHaveURL(new RegExp(`^${escapeRegExp(s.appUrl)}`));
  await expect(page.locator('body')).toContainText(s.signedInText);
});

test('signs in through the headless helper', async ({ browser }) => {
  const s = settings();
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await signInHeadless(page, {
      appLoginUrl: s.appLoginUrl,
      issuer: s.issuer,
      email: s.email,
      password: s.password,
    });
    await expect(page).toHaveURL(new RegExp(`^${escapeRegExp(s.appUrl)}`));
    await expect(page.locator('body')).toContainText(s.signedInText);
  } finally {
    await context.close();
  }
});
