// UX tour (opt-in, not part of the default suite): visits every console route and the end-user
// pages at desktop (1440x900) and phone (390x844) widths, after seeding a tenant with realistic
// data, and writes for each page a full-page screenshot, the axe violations and a manifest entry
// (URL, title, h1, console errors). The output is the input for a critical UI/UX review; nothing
// here asserts design quality. Run with `tests/e2e/run.sh sqlite specs/ux-tour.spec.ts`.
//
// Output: UX_TOUR_DIR (default <repo>/ux-tour, gitignored): <width>/<nn>-<name>.png,
// <width>/<nn>-<name>.axe.json and manifest.json (relative paths resolve from the repository root, where run.sh
// starts Playwright).

import AxeBuilder from '@axe-core/playwright';
import { test, type Page } from '@playwright/test';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { adminCall, tenantPath } from '../lib/admin-api';
import { anvilUrl, createClient, createConsoleAdmin, createUser, login, randomEmail, randomPassword } from '../lib/anvil';
import { consoleUrl } from '../lib/console';
import { consoleSignIn } from '../lib/console-ux';
import { createOrg } from '../lib/console-v10';
import { createTenant, randomSlug } from '../lib/upstream';
import { token, uxState, type UxState } from '../lib/ux-state';

const OUT = resolve(process.env.UX_TOUR_DIR ?? 'ux-tour');
const WIDTHS = [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'phone', width: 390, height: 844 },
] as const;

interface Entry {
  width: string;
  file: string;
  url: string;
  title: string;
  h1: string;
  consoleErrors: string[];
  axe: { id: string; impact: string | null; nodes: number; help: string }[];
}
const manifest: Entry[] = [];

let s: UxState;
let tok: string;
let tenant: string;
let emptyTenant: string;
const admin = { email: randomEmail('tour-admin'), password: randomPassword() };
const member = { email: randomEmail('tour-user'), password: randomPassword() };

test.describe.configure({ mode: 'serial', timeout: 900_000 });

/** Seeds one call, logging (not failing) when the API refuses it: the tour still runs. */
async function seed<T>(label: string, fn: () => Promise<T>): Promise<T | undefined> {
  try {
    return await fn();
  } catch (err) {
    console.warn(`seed ${label} skipped: ${(err as Error).message.slice(0, 200)}`);
    return undefined;
  }
}

test.beforeAll(async ({ browser }) => {
  s = await uxState(browser);
  tok = await token(s);
  await createConsoleAdmin(tok, admin);
  tenant = randomSlug('acme');
  emptyTenant = randomSlug('empty');
  await createTenant(tok, tenant);
  await createTenant(tok, emptyTenant);
  await adminCall(tok, 'PATCH', tenantPath(tenant), { display_name: 'Acme Corporation' }, [200, 204]).catch(() => {});

  const people = [
    ['Ada Lovelace', 'ada'],
    ['Grace Hopper', 'grace'],
    ['Alan Turing', 'alan'],
    ['Katherine Johnson', 'katherine'],
    ['Linus Example', 'linus'],
  ];
  for (const [name, handle] of people) {
    await seed(`user ${handle}`, () =>
      createUser(tok, { email: randomEmail(handle), password: randomPassword(), email_verified: true, claims: { name } }, tenant),
    );
  }
  await seed('member', () => createUser(tok, { ...member, email_verified: true, claims: { name: 'Tour Member' } }, tenant));
  await seed('web client', () =>
    createClient(
      tok,
      {
        name: 'Acme Web Portal',
        client_type: 'confidential',
        application_type: 'web',
        auth_method: 'client_secret_basic',
        redirect_uris: ['https://portal.example.com/callback'],
        grant_types: ['authorization_code', 'refresh_token'],
        scopes: ['openid', 'profile', 'email'],
      },
      tenant,
    ),
  );
  await seed('spa client', () =>
    createClient(
      tok,
      {
        name: 'Acme Mobile',
        client_type: 'public',
        application_type: 'native',
        auth_method: 'none',
        redirect_uris: ['com.example.acme:/callback'],
        grant_types: ['authorization_code', 'refresh_token'],
        scopes: ['openid', 'profile', 'offline_access'],
      },
      tenant,
    ),
  );
  await seed('machine client', () =>
    createClient(
      tok,
      {
        name: 'Billing worker',
        client_type: 'confidential',
        application_type: 'web',
        auth_method: 'client_secret_basic',
        redirect_uris: [],
        grant_types: ['client_credentials'],
        scopes: [],
      },
      tenant,
    ),
  );
  await seed('role', () => adminCall(tok, 'POST', tenantPath(tenant, '/roles'), { name: 'support', description: 'Support agents' }, 201));
  await seed('attribute', () =>
    adminCall(tok, 'PUT', tenantPath(tenant, '/attributes/department'), {
      schema: { type: 'string', title: 'Department', enum: ['Engineering', 'Sales', 'Support'] },
      required: false,
      user_editable: true,
      claim: { claim: 'department', tokens: ['id_token'], scope: null },
      position: 0,
    }),
  );
  await seed('org', () => createOrg(tok, tenant, { slug: 'globex', display_name: 'Globex Inc' }));
  await seed('webhook', () =>
    adminCall(tok, 'POST', tenantPath(tenant, '/webhooks'), { name: 'crm-sync', url: 'https://hooks.example.com/anvil', events: ['user.created'] }, 201),
  );
});

async function capture(page: Page, width: string, name: string, errors: string[]): Promise<void> {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.waitForTimeout(250);
  const dir = join(OUT, width);
  mkdirSync(dir, { recursive: true });
  const file = `${String(manifest.filter((e) => e.width === width).length + 1).padStart(2, '0')}-${name}`;
  await page.screenshot({ path: join(dir, `${file}.png`), fullPage: true });
  const axe = await new AxeBuilder({ page }).analyze().catch(() => undefined);
  const violations = (axe?.violations ?? []).map((v) => ({ id: v.id, impact: v.impact ?? null, nodes: v.nodes.length, help: v.help }));
  writeFileSync(join(dir, `${file}.axe.json`), JSON.stringify(axe?.violations ?? [], null, 2));
  manifest.push({
    width,
    file: `${width}/${file}.png`,
    url: page.url().replace(anvilUrl(), ''),
    title: await page.title(),
    h1: (await page.locator('h1').first().innerText().catch(() => '')).trim(),
    consoleErrors: [...errors],
    axe: violations,
  });
  errors.length = 0;
  writeFileSync(join(OUT, 'manifest.json'), JSON.stringify(manifest, null, 2));
}

/** Opens the first detail link in the main table (if any) and captures it. */
async function firstRow(page: Page, width: string, name: string, errors: string[]): Promise<void> {
  const link = page.locator('main table tbody a').first();
  if ((await link.count()) === 0) return;
  await link.click();
  await capture(page, width, name, errors);
}

const CONSOLE_LISTS: [string, string][] = [
  ['users', 'users'],
  ['clients', 'clients'],
  ['connections', 'connections'],
  ['roles', 'roles'],
  ['attributes', 'attributes'],
  ['organizations', 'organizations'],
  ['webhooks', 'webhooks'],
  ['branding', 'branding'],
  ['email', 'email'],
];
const CONSOLE_PAGES: [string, string][] = [
  ['', 'overview'],
  ['users/import', 'users-import'],
  ['clients/new', 'clients-new'],
  ['connections/new', 'connections-new'],
  ['roles/new', 'roles-new'],
  ['attributes/new', 'attributes-new'],
  ['organizations/new', 'organizations-new'],
  ['webhooks/new', 'webhooks-new'],
  ['email/smtp', 'email-smtp'],
  ['sessions', 'sessions'],
  ['audit', 'audit'],
  ['keys', 'keys'],
  ['password-profiles', 'password-profiles'],
  ['settings', 'settings'],
  ['settings/registration', 'settings-registration'],
  ['settings/config', 'settings-config'],
];

for (const w of WIDTHS) {
  test(`console tour ${w.name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: w.width, height: w.height } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on('console', (m) => m.type() === 'error' && errors.push(m.text().slice(0, 300)));
    page.on('pageerror', (e) => errors.push(`pageerror: ${e.message.slice(0, 300)}`));

    await page.goto(consoleUrl());
    await capture(page, w.name, 'console-sign-in', errors);
    await login(page, admin.email, admin.password);
    await page.waitForURL((url) => url.pathname.startsWith('/console/'));
    await capture(page, w.name, 'console-landing', errors);

    for (const [path, name] of CONSOLE_PAGES) {
      await page.goto(consoleUrl(`t/${tenant}/${path}`));
      await capture(page, w.name, `c-${name}`, errors);
    }
    for (const [path, name] of CONSOLE_LISTS) {
      await page.goto(consoleUrl(`t/${tenant}/${path}`));
      await capture(page, w.name, `c-${name}`, errors);
      await firstRow(page, w.name, `c-${name}-detail`, errors);
    }
    // Organization sub-pages.
    await page.goto(consoleUrl(`t/${tenant}/organizations`));
    const org = page.locator('main table tbody a').first();
    if ((await org.count()) > 0) {
      await org.click();
      await page.waitForLoadState('networkidle');
      const base = page.url();
      for (const sub of ['members', 'domains', 'connections', 'roles', 'invitations', 'branding']) {
        await page.goto(`${base.replace(/\/$/, '')}/${sub}`);
        await capture(page, w.name, `c-org-${sub}`, errors);
      }
    }
    // Empty states in an empty tenant.
    for (const path of ['', 'users', 'clients', 'organizations', 'audit']) {
      await page.goto(consoleUrl(`t/${emptyTenant}/${path}`));
      await capture(page, w.name, `c-empty-${path || 'overview'}`, errors);
    }
    // System tenant pages.
    for (const [path, name] of [
      ['tenants', 'tenants'],
      ['tenants/new', 'tenants-new'],
      ['t/system/api-clients', 'api-clients'],
      ['t/system/api-clients/new', 'api-clients-new'],
      ['t/system/users', 'system-users'],
    ] as const) {
      await page.goto(consoleUrl(path));
      await capture(page, w.name, `c-${name}`, errors);
    }
    // A missing resource.
    await page.goto(consoleUrl(`t/${tenant}/users/does-not-exist`));
    await capture(page, w.name, 'c-missing-user', errors);
    // Phone: the opened menu.
    if (w.width < 800) {
      await page.goto(consoleUrl(`t/${tenant}`));
      const menu = page.getByRole('button', { name: /^menu$/i });
      if ((await menu.count()) > 0) {
        await menu.first().click();
        await capture(page, w.name, 'c-menu-open', errors);
      }
    }
    await context.close();
  });

  test(`end-user tour ${w.name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: w.width, height: w.height } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on('console', (m) => m.type() === 'error' && errors.push(m.text().slice(0, 300)));
    const ui = (p: string) => `${anvilUrl()}/t/${tenant}/ui/${p}`;

    await page.goto(ui('login'));
    await capture(page, w.name, 'u-login', errors);
    await login(page, member.email, 'wrong-password-123');
    await capture(page, w.name, 'u-login-failed', errors);
    await page.goto(ui('registration'));
    await capture(page, w.name, 'u-registration', errors);
    await page.goto(ui('recovery'));
    await capture(page, w.name, 'u-recovery', errors);
    await page.goto(`${anvilUrl()}/t/${tenant}/ui/nope`);
    await capture(page, w.name, 'u-not-found', errors);

    await page.goto(ui('login'));
    await login(page, member.email, member.password);
    await page.waitForLoadState('networkidle');
    await capture(page, w.name, 'u-after-login', errors);
    for (const p of ['account/', 'account/profile', 'account/email', 'account/password', 'account/security', 'account/sessions', 'account/apps', 'account/linked', 'account/attributes']) {
      await page.goto(ui(p));
      await capture(page, w.name, `u-${p.replace(/\/$/, '').replace('/', '-')}`, errors);
    }
    // The console admin's own account (system tenant), the page the console does not link to.
    await page.goto(`${anvilUrl()}/t/system/ui/login`);
    await login(page, admin.email, admin.password);
    await page.goto(`${anvilUrl()}/t/system/ui/account/security`);
    await capture(page, w.name, 'u-system-account-security', errors);
    await page.goto(`${anvilUrl()}/t/${tenant}/logout`);
    await capture(page, w.name, 'u-logout', errors);
    await context.close();
  });
}
