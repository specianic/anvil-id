// The UX tour's seed data and navigation, shared by the capture tool (specs/ux-tour.spec.ts) and
// the regression gate (specs/ux-gate.spec.ts, specs/nojs-ux-gate.spec.ts, lib/ux-gate.ts), so both
// walk exactly the same pages. The walkers navigate (by URL, plus the
// first-row detail clicks and the phone menu) and call `visit` once each page has loaded; what is
// done with the page (screenshot, axe, assertions) is the caller's business.

import type { Browser, Page } from '@playwright/test';
import { adminCall, tenantPath } from './admin-api';
import { anvilUrl, createClient, createConsoleAdmin, createUser, login, randomEmail, randomPassword } from './anvil';
import { consoleUrl } from './console';
import { createOrg } from './console-v10';
import { addMember } from './org';
import { createTenant, randomSlug } from './upstream';
import { token, uxState, type UxState } from './ux-state';

export interface TourState {
  /** Seeded with `strict` (the gate): a seeded list without a first row fails the walk. */
  strict: boolean;
  s: UxState;
  tok: string;
  /** The seeded tenant (users, clients, roles, attributes, an organization, a webhook). */
  tenant: string;
  /** A tenant with nothing in it, for the empty states. */
  emptyTenant: string;
  /** A console admin (system tenant user). */
  admin: { email: string; password: string };
  /** An end user of `tenant`. */
  member: { email: string; password: string };
}

export type StopKind = 'console' | 'enduser';

export interface Stop {
  /** The capture name, e.g. 'c-users', 'u-account-security'. */
  name: string;
  kind: StopKind;
  /** The page is an error by design (4xx): u-login-failed, u-not-found, c-missing-user. */
  expectError: boolean;
  /** An end-user /ui/account* page (the way-back rule applies). */
  account: boolean;
  /** A sign-in page shown before authentication (console-sign-in, u-login). */
  signIn: boolean;
}

export type Visit = (page: Page, stop: Stop) => Promise<void>;

/** Waits before the next try of a call the admin API refused with HTTP 429 (1, 2, 4, 8 and 16 s). */
const BACKOFF_MS = [1_000, 2_000, 4_000, 8_000, 16_000];

/**
 * Runs one seed call, retried with backoff only when the admin API answers HTTP 429. The seed runs
 * after other console specs in the same server, which may have spent the admin API's rate-limit
 * burst; the limit itself stays as configured. Any other failure is thrown at once.
 */
async function paced<T>(fn: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await fn();
    } catch (err) {
      if (attempt >= BACKOFF_MS.length || !/\bHTTP 429\b/.test((err as Error).message)) throw err;
      await new Promise((r) => setTimeout(r, BACKOFF_MS[attempt]));
    }
  }
}

/**
 * Seeds the tour: a console admin, a populated tenant and an empty tenant. With `strict` every
 * refused API call fails the seed (naming the step); without it a refused call is logged and the
 * tour continues with what exists (the capture tool's behaviour).
 */
export async function seedTour(browser: Browser, opts: { strict: boolean }): Promise<TourState> {
  async function seed<T>(label: string, fn: () => Promise<T>): Promise<T | undefined> {
    try {
      return await paced(fn);
    } catch (err) {
      const message = (err as Error).message;
      if (opts.strict) throw new Error(`seed ${label} failed: ${message}`);
      console.warn(`seed ${label} skipped: ${message.slice(0, 200)}`);
      return undefined;
    }
  }

  const admin = { email: randomEmail('tour-admin'), password: randomPassword() };
  const member = { email: randomEmail('tour-user'), password: randomPassword() };
  const s = await uxState(browser);
  const tok = await paced(() => token(s));
  await paced(() => createConsoleAdmin(tok, admin));
  const tenant = randomSlug('acme');
  const emptyTenant = randomSlug('empty');
  await paced(() => createTenant(tok, tenant));
  await paced(() => createTenant(tok, emptyTenant));
  await seed('display name', () => adminCall(tok, 'PATCH', tenantPath(tenant), { display_name: 'Acme Corporation' }, [200, 204]));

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
  const memberUser = await seed('member', () =>
    createUser(tok, { ...member, email_verified: true, claims: { name: 'Tour Member' } }, tenant),
  );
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
  // The member belongs to it, so the account organizations page shows a list (not the empty state).
  const memberId = memberUser?.id;
  if (memberId) await seed('org member', () => addMember(tok, tenant, 'globex', memberId));
  await seed('webhook', () =>
    adminCall(tok, 'POST', tenantPath(tenant, '/webhooks'), { name: 'crm-sync', url: 'https://hooks.example.com/anvil', events: ['user.created'] }, 201),
  );
  return { strict: opts.strict, s, tok, tenant, emptyTenant, admin, member };
}

function stop(name: string, kind: StopKind, extra: Partial<Omit<Stop, 'name' | 'kind'>> = {}): Stop {
  return { name, kind, expectError: false, account: false, signIn: false, ...extra };
}

/** [path, name, the seed gives the list a first row to open]. The email list's first row is a template page. */
const CONSOLE_LISTS: [string, string, boolean][] = [
  ['users', 'users', true],
  ['clients', 'clients', true],
  ['connections', 'connections', false],
  ['roles', 'roles', true],
  ['attributes', 'attributes', true],
  ['organizations', 'organizations', true],
  ['webhooks', 'webhooks', true],
  ['branding', 'branding', false],
  ['email', 'email', true],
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
  ['tenant', 'tenant'],
];
const ORG_SUB_PAGES = ['members', 'domains', 'connections', 'roles', 'invitations', 'branding'];
const EMPTY_TENANT_PAGES = ['', 'users', 'clients', 'organizations', 'audit'];
const SYSTEM_PAGES: [string, string][] = [
  ['tenants', 'tenants'],
  ['tenants/new', 'tenants-new'],
  ['t/system/api-clients', 'api-clients'],
  ['t/system/api-clients/new', 'api-clients-new'],
  ['t/system/users', 'system-users'],
];
const ACCOUNT_PAGES = [
  'account/',
  'account/profile',
  'account/email',
  'account/password',
  'account/security',
  'account/sessions',
  'account/apps',
  'account/organizations',
  'account/linked',
  'account/attributes',
];

/**
 * Opens the first detail link in the main table and visits it. When the seed gives the list a row
 * (`expected`) and the tour is strict, a missing row fails the walk instead of skipping the stop.
 */
async function firstRow(page: Page, t: TourState, name: string, expected: boolean, visit: Visit): Promise<void> {
  const link = page.locator('main table tbody a').first();
  if (expected) {
    const found = await link.waitFor({ timeout: 10_000 }).then(
      () => true,
      () => false,
    );
    if (!found && t.strict) throw new Error(`${name}: the seeded list at ${page.url()} has no row to open`);
  }
  if ((await link.count()) === 0) return;
  const list = page.url();
  const listHeading = (await page.locator('main h1').first().textContent())?.trim();
  await link.click();
  // A client-side navigation: wait for the route to change and the detail page to replace the
  // list's heading (the list's own title and heading would otherwise still be measured).
  await page.waitForURL((url) => url.href !== list);
  await page
    .waitForFunction((previous) => {
      const h1 = document.querySelector('main h1')?.textContent?.trim();
      return !!h1 && h1 !== previous;
    }, listHeading, { timeout: 10_000 })
    .catch(() => {});
  await visit(page, stop(name, 'console'));
}

/**
 * The console walk: sign-in, landing, every tenant page and list (with the first detail page),
 * the organization sub-pages, the empty tenant, the system tenant pages, a missing user and, below
 * 800 px, the opened menu. The page must belong to a fresh context.
 */
export async function walkConsole(page: Page, t: TourState, width: number, visit: Visit): Promise<void> {
  await page.goto(consoleUrl());
  await visit(page, stop('console-sign-in', 'console', { signIn: true }));
  await login(page, t.admin.email, t.admin.password);
  await page.waitForURL((url) => url.pathname.startsWith('/console/'));
  await visit(page, stop('console-landing', 'console'));

  for (const [path, name] of CONSOLE_PAGES) {
    await page.goto(consoleUrl(`t/${t.tenant}/${path}`));
    await visit(page, stop(`c-${name}`, 'console'));
  }
  for (const [path, name, detail] of CONSOLE_LISTS) {
    await page.goto(consoleUrl(`t/${t.tenant}/${path}`));
    await visit(page, stop(`c-${name}`, 'console'));
    await firstRow(page, t, `c-${name}-detail`, detail, visit);
  }
  // Organization sub-pages.
  await page.goto(consoleUrl(`t/${t.tenant}/organizations`));
  // Let the list load before looking for its first row (the count does not wait).
  await page.waitForLoadState('networkidle', { timeout: 10_000 }).catch(() => {});
  await page.locator('main table tbody a').first().waitFor({ timeout: 10_000 }).catch(() => {});
  const org = page.locator('main table tbody a').first();
  if ((await org.count()) > 0) {
    await org.click();
    await page.waitForLoadState('networkidle', { timeout: 10_000 }).catch(() => {});
    const base = page.url();
    for (const sub of ORG_SUB_PAGES) {
      await page.goto(`${base.replace(/\/$/, '')}/${sub}`);
      await visit(page, stop(`c-org-${sub}`, 'console'));
    }
  }
  // Empty states in an empty tenant.
  for (const path of EMPTY_TENANT_PAGES) {
    await page.goto(consoleUrl(`t/${t.emptyTenant}/${path}`));
    await visit(page, stop(`c-empty-${path || 'overview'}`, 'console'));
  }
  // System tenant pages.
  for (const [path, name] of SYSTEM_PAGES) {
    await page.goto(consoleUrl(path));
    await visit(page, stop(`c-${name}`, 'console'));
  }
  // A missing resource.
  await page.goto(consoleUrl(`t/${t.tenant}/users/does-not-exist`));
  await visit(page, stop('c-missing-user', 'console', { expectError: true }));
  // The header's account menu (desktop) or the opened phone drawer, which holds the account entries.
  await page.goto(consoleUrl(`t/${t.tenant}`));
  if (width < 800) {
    const menu = page.getByRole('button', { name: 'Menu', exact: true });
    if (t.strict || (await menu.count()) > 0) {
      await menu.click();
      await page.getByRole('dialog', { name: 'Menu' }).waitFor();
      await visit(page, stop('c-menu-open', 'console'));
    }
  } else {
    const trigger = page.getByTestId('console-admin');
    if (t.strict || (await trigger.count()) > 0) {
      await trigger.click();
      await page.locator(`[id="${await trigger.getAttribute('aria-controls')}"]`).waitFor();
      await visit(page, stop('c-account-menu', 'console'));
      await page.keyboard.press('Escape');
    }
  }
}

/**
 * The end-user walk: sign-in (and a failed attempt), registration, recovery, an unknown page, the
 * landing after sign-in, every account page, the console admin's own security page in the system
 * tenant, and sign-out. The page must belong to a fresh context.
 */
export async function walkEndUser(page: Page, t: TourState, visit: Visit): Promise<void> {
  const ui = (p: string) => `${anvilUrl()}/t/${t.tenant}/ui/${p}`;

  await page.goto(ui('login'));
  await visit(page, stop('u-login', 'enduser', { signIn: true }));
  await login(page, t.member.email, 'wrong-password-123');
  await visit(page, stop('u-login-failed', 'enduser', { expectError: true }));
  await page.goto(ui('registration'));
  await visit(page, stop('u-registration', 'enduser'));
  await page.goto(ui('recovery'));
  await visit(page, stop('u-recovery', 'enduser'));
  await page.goto(ui('nope'));
  await visit(page, stop('u-not-found', 'enduser', { expectError: true }));

  await page.goto(ui('login'));
  await login(page, t.member.email, t.member.password);
  await page.waitForLoadState('networkidle', { timeout: 10_000 }).catch(() => {});
  await visit(page, stop('u-after-login', 'enduser'));
  for (const p of ACCOUNT_PAGES) {
    await page.goto(ui(p));
    await visit(page, stop(`u-${p.replace(/\/$/, '').replace('/', '-')}`, 'enduser', { account: true }));
  }
  // The console admin's own account (system tenant): the overview the console's account menu opens,
  // and the security page, both with the way back to the console (#link-console).
  await page.goto(`${anvilUrl()}/t/system/ui/login`);
  await login(page, t.admin.email, t.admin.password);
  await page.goto(`${anvilUrl()}/t/system/ui/account/`);
  await visit(page, stop('u-system-account', 'enduser', { account: true }));
  await page.goto(`${anvilUrl()}/t/system/ui/account/security`);
  await visit(page, stop('u-system-account-security', 'enduser', { account: true }));
  await page.goto(`${anvilUrl()}/t/${t.tenant}/logout`);
  await visit(page, stop('u-logout', 'enduser'));
}
