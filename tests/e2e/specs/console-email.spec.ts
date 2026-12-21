// UI-12 (09.3-11): the console's guided email flow. The Email page shows where the tenant's mail
// goes (GET email-delivery: own server, installation server or not configured) without probing
// GET /smtp for a 404; a template page previews the current form values with the sample values
// (POST email-templates/{kind}/preview), inserts variables at the cursor and shows an invalid
// template's 422 with field and line; once the tenant has its own SMTP server (set through the
// admin API, pointing at Mailpit) the Email page sends a test email that arrives in Mailpit, and
// the SMTP page hands the tenant back to the installation server.
//
// Runs in a tenant of its own, deleted afterwards.
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE, MAILPIT_URL (see tests/e2e/run.sh).

import { expect, test } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import { anvilUrl, randomEmail } from '../lib/anvil';
import { openTenantPage, setUpConsoleTenant, type ConsoleTenant } from '../lib/console-v04';
import { latestMessageTo } from '../lib/mailpit';

let tenant: ConsoleTenant | undefined;

test.afterAll(async () => {
  await tenant?.cleanup();
});

test('console email: delivery status, template preview, variables, 422 and a test send', async ({ page, browser }) => {
  test.setTimeout(120_000);
  tenant = await setUpConsoleTenant(browser, page, 'cemail');
  const { slug, token } = tenant;

  // No admin API call of these pages may answer 404 (no "not configured" probe), and no console error.
  const notFound: string[] = [];
  page.on('response', (res) => {
    if (res.status() === 404 && new URL(res.url()).pathname.startsWith('/api/admin/')) notFound.push(res.url());
  });
  // (The invalid-template preview answers 422 on purpose; the browser logs that as a failed load.)
  const consoleErrors: string[] = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error' && /404|Not Found/i.test(msg.text())) consoleErrors.push(msg.text());
  });

  const api = async (method: string, path: string, body?: unknown) =>
    fetch(`${anvilUrl()}/api/admin/v1/tenants/${slug}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'application/json',
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });

  await test.step('the Email page shows the delivery status of a tenant without SMTP settings', async () => {
    const res = await fetch(`${anvilUrl()}/api/admin/v1/system/info`, {
      headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
    });
    const { smtp_configured } = (await res.json()) as { smtp_configured: boolean };

    await openTenantPage(page, slug, 'email');
    await expect(page.getByRole('heading', { level: 1, name: 'Email' })).toBeVisible();
    const status = page.getByTestId('email-delivery-status');
    if (smtp_configured) {
      await expect(status).toHaveAttribute('data-source', 'installation');
      await expect(status).toHaveText('Installation server');
    } else {
      await expect(status).toHaveAttribute('data-source', 'none');
      await expect(status).toHaveText('Not configured');
    }
    // The test send needs the tenant's own server; the page says so instead of offering it.
    await expect(page.getByTestId('email-test-unavailable')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Send test email' })).toHaveCount(0);
    await expect(page.locator('tr[data-kind="invitation"]')).toContainText('Default');
    await expectNoA11yViolations(page);
  });

  await test.step('a template page previews the sample values and inserts variables', async () => {
    // exact: the row also has its chevron link "Open Invitation" (plan 19's row chevrons).
    await page.locator('tr[data-kind="invitation"]').getByRole('link', { name: 'Invitation', exact: true }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Invitation' })).toBeVisible();
    await expect(page.getByRole('navigation', { name: 'Breadcrumb' }).getByRole('link', { name: 'Email' })).toBeVisible();
    // The template is the default: nothing to reset.
    await expect(page.getByRole('button', { name: 'Reset to default' })).toBeDisabled();

    const preview = page.getByTestId('email-preview');
    await expect(preview.getByTestId('email-preview-subject')).toContainText('Example Organisation');
    await expect(preview.getByTestId('email-preview-text')).toContainText('user@example.com');
    const html = page.frameLocator('[data-testid="email-preview-html"]');
    await expect(html.locator('body')).toContainText('Example Organisation');
    await expectNoA11yViolations(page);

    // N6 (2026-12-20 re-review): the HTML version is rendered at the email width (600 px) and scaled
    // to fit its column. At 1440 and 390 px it lies within main, is filled with the sample values and
    // is not cut by its container.
    for (const viewport of [
      { width: 1440, height: 900 },
      { width: 390, height: 844 },
    ]) {
      await page.setViewportSize(viewport);
      const frame = page.getByTestId('email-preview-html');
      await frame.scrollIntoViewIfNeeded();
      await expect(frame).toBeVisible();
      await expect(html.locator('body')).toContainText('Example Organisation');
      await expect(html.locator('body')).toContainText('user@example.com');
      const fit = await page.evaluate(() => {
        const iframe = document.querySelector<HTMLIFrameElement>('[data-testid="email-preview-html"]');
        const main = document.querySelector('main');
        const box = iframe?.parentElement;
        if (!iframe || !main || !box) return null;
        const f = iframe.getBoundingClientRect();
        const m = main.getBoundingClientRect();
        const b = box.getBoundingClientRect();
        return {
          frame: { left: f.left, right: f.right, top: f.top, bottom: f.bottom, width: f.width, height: f.height },
          main: { left: m.left, right: m.right },
          box: { top: b.top, bottom: b.bottom, width: b.width },
          docWidth: iframe.contentDocument?.documentElement.scrollWidth ?? null,
          frameClientWidth: iframe.clientWidth,
        };
      });
      expect(fit, 'preview frame measured').not.toBeNull();
      if (!fit) continue;
      expect(fit.frame.width, `preview has a width at ${viewport.width} px`).toBeGreaterThan(100);
      expect(fit.frame.height, `preview has a height at ${viewport.width} px`).toBeGreaterThan(100);
      expect(fit.frame.left, `preview starts inside main at ${viewport.width} px`).toBeGreaterThanOrEqual(fit.main.left - 0.5);
      expect(fit.frame.right, `preview ends inside main at ${viewport.width} px`).toBeLessThanOrEqual(fit.main.right + 0.5);
      // Not cut: the (scaled) frame is no taller than its container.
      expect(fit.frame.bottom, `preview not cut at ${viewport.width} px`).toBeLessThanOrEqual(fit.box.bottom + 0.5);
      // Not cut sideways: the email (a 560 px table in the default templates) fits the frame's
      // layout width, so nothing of it is hidden behind a horizontal scroll.
      const inner = await html.locator('html').evaluate((el) => ({ scrollWidth: el.scrollWidth, clientWidth: el.clientWidth }));
      expect(inner.scrollWidth, `email content fits the preview width at ${viewport.width} px`).toBeLessThanOrEqual(
        inner.clientWidth,
      );
      // Scaled, not shrunk: the frame keeps the email layout width and is scaled to the column.
      expect(fit.frame.width, `preview scaled to the column at ${viewport.width} px`).toBeLessThanOrEqual(fit.box.width + 0.5);
      // 09.3-23 (re-review C): on desktop the email is shown at 90 % or more, not about 79 %.
      if (viewport.width >= 1280) {
        expect(fit.frame.width, 'preview scale at desktop width').toBeGreaterThanOrEqual(0.9 * 600 - 0.5);
      }
      // No empty band under the default email: the frame's layout height exceeds the email's
      // content by at most 100 px (longer emails scroll inside the frame).
      // The content's height is where the body's last child ends (the root's scrollHeight is never
      // below the frame's height, so it cannot show a band).
      const layout = await html.locator('html').evaluate((el) => {
        const body = el.ownerDocument.body;
        const bottoms = Array.from(body.children).map((c) => c.getBoundingClientRect().bottom + el.scrollTop);
        const margin = parseFloat(getComputedStyle(body).marginBottom) || 0;
        return { content: Math.max(0, ...bottoms) + margin, frame: el.clientHeight };
      });
      expect(layout.content, 'the email has content').toBeGreaterThan(100);
      expect(layout.frame - Math.min(layout.content, layout.frame), `empty band under the email at ${viewport.width} px`).toBeLessThanOrEqual(100);
    }
    await page.setViewportSize({ width: 1280, height: 720 });

    // A chip inserts its variable at the cursor of the field last focused.
    const text = page.getByLabel('Text body');
    await text.fill('Hello ');
    await text.press('End');
    await page.getByRole('button', { name: 'Insert {{ email }}' }).click();
    await expect(text).toHaveValue('Hello {{ email }}');
    await expect(preview.getByTestId('email-preview-text')).toHaveText('Hello user@example.com');
  });

  await test.step('an invalid template shows the 422 with field and line in the preview', async () => {
    const text = page.getByLabel('Text body');
    await text.fill('Hello\n{{ not_a_variable }}');
    const error = page.getByTestId('email-preview-error');
    await expect(error).toBeVisible();
    await expect(error).toContainText('Text body, line 2');
    await expect(page.getByTestId('email-preview-subject')).toHaveCount(0);
    await expectNoA11yViolations(page);
    // Nothing was stored by the preview.
    await expect(page.getByTestId('template-status')).toHaveText('Default');
  });

  await test.step('with its own SMTP server the tenant sends a test email from the Email page', async () => {
    const mailpit = new URL(process.env.MAILPIT_URL ?? 'http://127.0.0.1:8025');
    const put = await api('PUT', '/smtp', {
      host: mailpit.hostname,
      port: 1025,
      tls: 'none',
      username: null,
      password: null,
      from: 'AnvilID email spec <email-spec@example.test>',
    });
    expect(put.status).toBe(200);
    await put.body?.cancel();

    // Leave the edited template through the breadcrumb; the unsaved-changes guard asks first.
    await page.getByRole('navigation', { name: 'Breadcrumb' }).getByRole('link', { name: 'Email' }).click();
    const guard = page.getByRole('alertdialog', { name: 'Leave without saving?' });
    await guard.getByRole('button', { name: 'Leave' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Email' })).toBeVisible();
    // The settings were changed outside the console: reload instead of waiting for the cache.
    await page.reload();
    await expect(page.getByTestId('email-delivery-status')).toHaveText('Own SMTP server');
    await expect(page.getByTestId('email-delivery-status')).toHaveAttribute('data-source', 'tenant');

    const to = randomEmail('email-spec-test');
    await page.getByLabel('Recipient').fill(to);
    await page.getByRole('button', { name: 'Send test email' }).click();
    await expect(page.getByTestId('smtp-test-result')).toContainText('Test email delivered');
    const message = await latestMessageTo(to);
    expect(message.From.Address).toBe('email-spec@example.test');
    await expectNoA11yViolations(page);
  });

  await test.step('the SMTP page loads the stored settings and returns to the installation server', async () => {
    await page.getByRole('link', { name: 'SMTP settings' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'SMTP settings' })).toBeVisible();
    await expect(page.getByTestId('smtp-source')).toHaveAttribute('data-state', 'tenant');
    await expect(page.getByLabel('Host')).toHaveValue(new URL(process.env.MAILPIT_URL ?? 'http://127.0.0.1:8025').hostname);
    await expect(page.getByLabel('Port')).toHaveValue('1025');
    await expectNoA11yViolations(page);

    await page.getByRole('button', { name: /^(Use installation SMTP server|Remove tenant SMTP settings)$/ }).click();
    const dialog = page.getByRole('alertdialog', { name: 'Remove tenant SMTP settings?' });
    await dialog.getByRole('button', { name: 'Remove settings' }).click();
    await expect(dialog).toBeHidden();
    await expect(page.getByTestId('smtp-source')).not.toHaveAttribute('data-state', 'tenant');
    await expect(page.getByTestId('email-test-unavailable')).toBeVisible();
    const res = await api('GET', '/email-delivery');
    expect(((await res.json()) as { source: string }).source).not.toBe('tenant');
  });

  expect(notFound, 'admin API 404s on the email pages').toEqual([]);
  expect(consoleErrors, 'console errors on the email pages').toEqual([]);
});
