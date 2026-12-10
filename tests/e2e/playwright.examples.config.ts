import { defineConfig, devices } from '@playwright/test';

// Playwright config for the framework examples (examples/<name>/), used by
// scripts/example-signin.sh. Separate from playwright.config.ts: no AnvilID or relying party is
// started here; the harness starts both and passes their URLs in the environment:
//   EXAMPLE_URL             base URL of the example app (also baseURL)
//   EXAMPLE_LOGIN_PATH      GET path that starts sign-in
//   EXAMPLE_SIGNED_IN_TEXT  text the app shows once signed in
//   EXAMPLE_USER_EMAIL / EXAMPLE_USER_PASSWORD   seeded user (examples/seed)
//   ANVILID_ISSUER          issuer of the seeded tenant
if (!process.env.EXAMPLE_URL) {
  throw new Error('EXAMPLE_URL is not set: run the examples spec through scripts/example-signin.sh <name>');
}

export default defineConfig({
  testDir: 'specs',
  testMatch: /examples\.spec\.ts$/,
  outputDir: '../../e2e-results/examples',
  retries: 0,
  workers: 1,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI
    ? [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]]
    : 'list',
  use: {
    baseURL: process.env.EXAMPLE_URL,
    trace: 'retain-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
