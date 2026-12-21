// The objective UX gate (09.3-16, UI-14): the checks of the 2026-12-20 UI/UX audit that a machine can
// decide, run on every stop of the UX tour (lib/ux-tour.ts). Used by specs/ux-gate.spec.ts (JavaScript
// on: console and end-user walks) and specs/nojs-ux-gate.spec.ts (JavaScript off: end-user walk).
//
// Per stop:
//   - zero axe violations for the WCAG A/AA tags of fixtures/axe.ts (where page scripts can run: axe
//     needs timers, which never fire in a context with JavaScript disabled; the no-JavaScript walk
//     gets the other checks, and the same server-rendered pages get axe in the JavaScript walk)
//   - no page-level horizontal overflow (at phone width)
//   - no console errors or page errors, except on the stops that are errors by design
//     (Stop.expectError: a failed sign-in, an unknown page, a missing user). Errors are collected
//     before axe runs: axe injecting itself into a sandboxed preview frame (the branding preview)
//     makes Chromium log a blocked-script message that is axe's, not the page's.
//   - account pages: a way back (lib/layout.ts expectWayBack); at phone width (below 800 px, the
//     `overflow` option) also the current account nav item visible (09.3-18, N2: lib/layout.ts
//     expectCurrentNavItemVisible), with JavaScript on and off; below 48rem also the phone
//     navigation's shape (09.3-22: lib/layout.ts expectPhoneAccountNav)
//   - console routes (/console/...): the document title is "<Page> · <Tenant> · AnvilID" or
//     "<Page> · AnvilID"; a sidebar page (SIDEBAR_PAGES) shows no breadcrumb and every page below
//     one shows a breadcrumb (09.3-23: one rule; it used to be "Overview ›" on some top-level pages)
//   - console stops, `controls` (09.3-19, N8): every visible checkbox and radio in <main> has a
//     non-auto accent-color and every visible select has appearance: none (form.tsx Checkbox, Radio,
//     Select). Visually hidden controls (1x1 px, the ChoiceCard radios whose card is the control)
//     show no native look and are not measured.
//   - console stops at desktop width (>= 1280 px), `clipped` (09.3-19, N10): no table in <main>
//     scrolls sideways (its [data-slot=table-container] is not wider inside than outside); a cell
//     whose content overflows it, or an element cut with an ellipsis inside a cell, carries the full
//     text in a title (on itself, on the cell or on the cell's single child), and shows at least
//     12 characters of a longer value (09.3-23, re-review A: "h…" next to a Copy button); the interactive
//     element of a row's last cell (chevron, button) lies inside the table container.
//   - console stops below 768 px, `actions` (09.3-23, re-review F): a form's submit button is full
//     width, or fills its row together with what shares it (phoneFormActions).
//   - console stops showing an EmptyState (`main [data-empty-state]`), `empty` (09.3-19, N9): at
//     most one primary button in <main> (the empty state's own create action), and no search box
//     or search form next to it.
// After a walk, `titleClashes` lists console titles shared by different route patterns.
//
// Failures are collected (not thrown) so one run reports every failing stop; the spec asserts the
// list is empty. Nothing here writes screenshots.

import type { Page } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import { expectCurrentNavItemVisible, expectNoHorizontalOverflow, expectPhoneAccountNav, expectWayBack } from './layout';
import type { Stop, Visit } from './ux-tour';

export const CONSOLE_TITLE = /^.+ · .+ · AnvilID$|^.+ · AnvilID$/;

/** Path segments that are pages, not ids, after a collection segment. */
const STATIC_SEGMENTS = new Set(['new', 'import', 'smtp', 'registration', 'config']);
/** Segments followed by an id (or a name / kind) of one item. */
const COLLECTIONS = new Set([
  'users',
  'clients',
  'connections',
  'roles',
  'attributes',
  'organizations',
  'webhooks',
  'email',
  'api-clients',
  'tenants',
]);

/**
 * `controls`: the native-styled checkboxes, radios and selects in <main> (a non-empty list fails).
 * Each is named by its id, name or label.
 */
export async function unstyledControls(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    const name = (el: HTMLInputElement | HTMLSelectElement): string => {
      const label = el.labels?.[0]?.textContent?.trim() || el.getAttribute('aria-label') || '';
      return [el.id && `#${el.id}`, el.name && `name=${el.name}`, label && `"${label.slice(0, 60)}"`].filter(Boolean).join(' ') || el.outerHTML.slice(0, 120);
    };
    const shown = (el: Element): boolean => {
      const r = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      return r.width > 1 && r.height > 1 && cs.visibility !== 'hidden' && cs.display !== 'none';
    };
    for (const el of Array.from(document.querySelectorAll<HTMLInputElement>('main input[type=checkbox], main input[type=radio]'))) {
      if (!shown(el)) continue;
      if (getComputedStyle(el).accentColor === 'auto') out.push(`native ${el.type} ${name(el)} (no accent-color; use form.tsx ${el.type === 'radio' ? 'Radio' : 'Checkbox'})`);
    }
    for (const el of Array.from(document.querySelectorAll<HTMLSelectElement>('main select'))) {
      if (!shown(el)) continue;
      if (getComputedStyle(el).appearance !== 'none') out.push(`native select ${name(el)} (use form.tsx Select / selectClass)`);
    }
    return out;
  });
}

/** `clipped`: the fewest characters a cell cut with an ellipsis may show of a longer value. */
export const MIN_SHOWN_CHARACTERS = 12;

/**
 * `clipped` (desktop): clipped table content in <main>, one entry per offending table or column,
 * naming the table (aria-label) and the column header.
 */
export async function clippedTables(page: Page): Promise<string[]> {
  return page.evaluate((MIN_SHOWN) => {
    const out: string[] = [];
    const shown = (el: Element): boolean => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden';
    };
    const headerOf = (table: HTMLTableElement, cell: HTMLTableCellElement): string => {
      const th = table.querySelectorAll('thead th')[cell.cellIndex];
      return th?.textContent?.trim() || `column ${cell.cellIndex + 1}`;
    };
    const titled = (el: Element | null | undefined): boolean => !!el?.getAttribute('title')?.trim();
    for (const container of Array.from(document.querySelectorAll<HTMLElement>('main [data-slot=table-container]'))) {
      if (!shown(container)) continue;
      const table = container.querySelector<HTMLTableElement>('table');
      if (!table) continue;
      const name = container.getAttribute('aria-label') ?? table.getAttribute('aria-label') ?? '(unnamed table)';
      if (container.scrollWidth > container.clientWidth + 1) {
        out.push(`table "${name}" scrolls sideways (${container.scrollWidth} px of content in ${container.clientWidth} px)`);
      }
      const box = container.getBoundingClientRect();
      const reported = new Set<string>();
      for (const row of Array.from(table.querySelectorAll<HTMLTableRowElement>('tbody tr'))) {
        const cells = Array.from(row.cells);
        for (const cell of cells) {
          const header = headerOf(table, cell);
          if (reported.has(header)) continue;
          const single = cell.children.length === 1 ? cell.children[0] : null;
          if (cell.scrollWidth > cell.clientWidth + 1 && !titled(cell) && !titled(single)) {
            reported.add(header);
            out.push(`table "${name}", column "${header}": a cell overflows without a title`);
            continue;
          }
          for (const el of Array.from(cell.querySelectorAll<HTMLElement>('*'))) {
            const cs = getComputedStyle(el);
            if (cs.textOverflow !== 'ellipsis' || el.scrollWidth <= el.clientWidth + 1) continue;
            // A cut value must still show a readable part (re-review A: "h…", "crm-s…"): about
            // the share of its characters that fits, at least MIN_SHOWN of a longer value.
            const text = (el.textContent ?? '').trim();
            const showing = Math.floor((text.length * el.clientWidth) / el.scrollWidth);
            if (text.length > MIN_SHOWN && showing < MIN_SHOWN) {
              reported.add(header);
              out.push(`table "${name}", column "${header}": a cut cell shows about ${showing} of ${text.length} characters ("${text.slice(0, 40)}"; at least ${MIN_SHOWN})`);
              break;
            }
            if (titled(el) || titled(cell) || titled(single) || titled(el.closest('[title]'))) continue;
            reported.add(header);
            out.push(`table "${name}", column "${header}": text cut with an ellipsis has no title`);
            break;
          }
        }
        const last = cells.at(-1);
        const action = last?.querySelector('a, button');
        if (action && shown(action)) {
          const r = action.getBoundingClientRect();
          if ((r.left < box.left - 1 || r.right > box.right + 1) && !reported.has('#action')) {
            reported.add('#action');
            out.push(`table "${name}", column "${headerOf(table, last as HTMLTableCellElement)}": the row action lies outside the table`);
          }
        }
      }
    }
    return out;
  }, MIN_SHOWN_CHARACTERS);
}

/**
 * `actions` (console, below 768 px; 09.3-23, re-review F): the one phone rule for form actions. A
 * visible submit button in <main> is full width, or the elements that share its row (its parent's
 * children beside it, e.g. Apply filters + Clear, or a search field + its button) fill the row
 * together. One entry per offending button, named by its text.
 */
export async function phoneFormActions(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    const shown = (el: Element): boolean => {
      const r = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      return r.width > 1 && r.height > 1 && cs.visibility !== 'hidden' && cs.display !== 'none';
    };
    for (const button of Array.from(document.querySelectorAll<HTMLButtonElement>('main form button[type=submit]'))) {
      if (!shown(button) || button.closest('[role=dialog], dialog')) continue;
      const parent = button.parentElement;
      if (!parent) continue;
      const pr = parent.getBoundingClientRect();
      const pcs = getComputedStyle(parent);
      const left = pr.left + parseFloat(pcs.paddingLeft) + parseFloat(pcs.borderLeftWidth);
      const right = pr.right - parseFloat(pcs.paddingRight) - parseFloat(pcs.borderRightWidth);
      const b = button.getBoundingClientRect();
      const middle = b.top + b.height / 2;
      const row = Array.from(parent.children).filter((el) => {
        if (!shown(el)) return false;
        const r = el.getBoundingClientRect();
        return r.top <= middle && r.bottom >= middle;
      });
      const rowLeft = Math.min(...row.map((el) => el.getBoundingClientRect().left));
      const rowRight = Math.max(...row.map((el) => el.getBoundingClientRect().right));
      if (rowLeft > left + 2 || rowRight < right - 2) {
        const name = (button.textContent ?? '').trim() || button.getAttribute('aria-label') || button.outerHTML.slice(0, 80);
        out.push(`submit "${name}" is ${Math.round(b.width)} px in a ${Math.round(right - left)} px row (full width below md: FormActions, or max-md:w-full)`);
      }
    }
    return out;
  });
}

/**
 * `empty`: the one empty-state rule (components/EmptyState.tsx). Returns the violations of a page
 * that shows an EmptyState (none when it shows none).
 */
export async function emptyStateViolations(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const shown = (el: Element): boolean => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden';
    };
    const visible = (selector: string) => Array.from(document.querySelectorAll(selector)).filter(shown);
    if (visible('main [data-empty-state]').length === 0) return [];
    const out: string[] = [];
    // A Button rendered as a link (asChild) is one element matching both selectors.
    const primary = visible('main [data-slot=button][data-variant=default], main a[data-variant=default]');
    if (primary.length > 1) {
      out.push(
        `${primary.length} primary buttons next to an empty state (${primary.map((b) => JSON.stringify((b.textContent ?? '').trim())).join(', ')}); the empty state's action is the only one`,
      );
    }
    const search = visible('main input[type=search], main [role=search]');
    if (search.length > 0) out.push('a search control is shown while the list is empty');
    return out;
  });
}

/** Account sections whose nav entry exists only when the tenant has something to show (09.3-18). */
const CONDITIONAL_ACCOUNT_SECTIONS = new Set(['linked', 'attributes']);

/**
 * The phone account nav (09.3-18, N2; 09.3-22): the current item is visible without scrolling, and
 * below 48rem the phone navigation's shape holds (expectPhoneAccountNav). Linked
 * accounts and Attributes have no nav entry when the tenant has no connections or no
 * user-editable attributes; such a page must then mark no item current.
 */
async function expectAccountNav(page: Page, url: URL): Promise<void> {
  // Below 48rem the nav is the phone navigation (09.3-22): the group label, "All settings" and no
  // nav on the overview. It holds on pages without their own entry too.
  const width = page.viewportSize()?.width ?? 0;
  if (width > 0 && width < 768) await expectPhoneAccountNav(page);
  const section = url.pathname.replace(/\/+$/, '').split('/').at(-1) ?? '';
  if (CONDITIONAL_ACCOUNT_SECTIONS.has(section) && (await page.locator(`#account-nav-${section}`).count()) === 0) {
    const current = await page.locator('#account-nav [aria-current="page"]').count();
    if (current !== 0) throw new Error(`#account-nav marks ${current} item(s) current on /${section}, which has no nav entry`);
    return;
  }
  await expectCurrentNavItemVisible(page);
}

/** The route pattern of a console path: the tenant slug and item ids replaced, no trailing slash. */
export function routePattern(pathname: string): string {
  const segs = pathname.replace(/\/+$/, '').split('/');
  return segs
    .map((seg, i) => {
      const prev = segs[i - 1];
      if (prev === 't') return ':tenant';
      if (prev !== undefined && COLLECTIONS.has(prev) && seg !== '' && !STATIC_SEGMENTS.has(seg)) return ':id';
      return seg;
    })
    .join('/');
}

/**
 * The console pages that are sidebar items (admin-ui/src/lib/tenant.ts TENANT_PAGES and
 * INSTALLATION_PAGES), as route patterns below the tenant ("" is the tenant Overview) or below
 * /console/ ("@tenants"). They show no breadcrumb; every page below them does. The installation
 * sidebar's create entry (/tenants/new) is a create page and keeps its "Tenants" crumb.
 */
const SIDEBAR_PAGES = new Set([
  '',
  'clients',
  'settings',
  'connections',
  'users',
  'organizations',
  'roles',
  'attributes',
  'sessions',
  'branding',
  'email',
  'keys',
  'audit',
  'api-clients',
  'webhooks',
  'settings/config',
  'settings/registration',
  'password-profiles',
  'tenant',
  '@tenants',
]);

/** The SIDEBAR_PAGES key of a console route pattern. */
function sidebarKey(pattern: string): string {
  const rest = pattern.replace(/^\/console\/?/, '');
  if (/^t\/:tenant(\/|$)/.test(rest)) return rest.replace(/^t\/:tenant\/?/, '');
  return rest === '' ? '@root' : `@${rest}`;
}

/** How many levels the console route lies below its tenant (or below /console/ outside a tenant). */
function depth(pattern: string): number {
  const rest = pattern.replace(/^\/console\/?/, '').replace(/^t\/:tenant\/?/, '');
  return rest === '' ? 0 : rest.split('/').length;
}

export interface TitleRecord {
  stop: string;
  pattern: string;
  title: string;
}

export interface Gate {
  visit: Visit;
  failures: string[];
  titles: TitleRecord[];
  stops: string[];
}

/**
 * A gate for one page: installs the console and page-error listeners and returns the Visit to pass
 * to walkConsole / walkEndUser. `overflow` turns on the horizontal-overflow check (phone width).
 */
export function gate(page: Page, opts: { width: number; overflow: boolean; axe: boolean }): Gate {
  const errors: string[] = [];
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(`console: ${m.text().slice(0, 400)}`);
  });
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message.slice(0, 400)}`));
  const failures: string[] = [];
  const titles: TitleRecord[] = [];
  const stops: string[] = [];

  async function check(where: string, fn: () => Promise<void>): Promise<void> {
    try {
      await fn();
    } catch (err) {
      failures.push(`${where}: ${(err as Error).message}`);
    }
  }

  async function visit(p: Page, stop: Stop): Promise<void> {
    await p.waitForLoadState('networkidle', { timeout: 10_000 }).catch(() => {});
    const url = new URL(p.url());
    const where = `${stop.name} [${opts.width}px] ${url.pathname}`;
    stops.push(stop.name);
    const consoleRoute = stop.kind === 'console' && url.pathname.startsWith('/console/');
    if (consoleRoute) {
      // PageHeader sets "<h1> · <Tenant> · AnvilID" in an effect once the page and the tenant view
      // have loaded; until then the previous route's title is still there.
      await p
        .waitForFunction(
          () => {
            const h1 = document.querySelector('main h1')?.textContent?.trim();
            return !!h1 && document.title.startsWith(`${h1} · `) && document.title.endsWith(' · AnvilID');
          },
          undefined,
          { timeout: 10_000 },
        )
        .catch(() => {});
    }

    // Console errors first: everything logged while the page loaded and settled.
    const logged = errors.splice(0);
    if (!stop.expectError && logged.length > 0) failures.push(`${where}: errors logged\n    ${logged.join('\n    ')}`);

    if (consoleRoute) {
      const pattern = routePattern(url.pathname);
      const title = await p.title();
      titles.push({ stop: stop.name, pattern, title });
      if (!CONSOLE_TITLE.test(title)) failures.push(`${where}: document title ${JSON.stringify(title)} is not "<Page> · <Tenant> · AnvilID"`);
      // One breadcrumb rule (09.3-23): a sidebar page has none, every page below one has one.
      const crumbs = await p.locator('nav[aria-label="Breadcrumb"]').count();
      const sidebar = SIDEBAR_PAGES.has(sidebarKey(pattern));
      if (sidebar && crumbs > 0) failures.push(`${where}: a sidebar page has a breadcrumb (only the pages below it have one)`);
      if (!sidebar && depth(pattern) >= 1 && crumbs === 0) failures.push(`${where}: a page below a sidebar page has no breadcrumb`);
      // Keeps SIDEBAR_PAGES in step with the console: at desktop width the sidebar is in the DOM,
      // and a page that is its own current sidebar item must be listed.
      const ownNavItem = await p.evaluate(() => {
        const current = document.querySelector<HTMLAnchorElement>('nav[aria-label="Main"] a[aria-current="page"]');
        return !!current && new URL(current.href).pathname.replace(/\/+$/, '') === location.pathname.replace(/\/+$/, '');
      });
      if (ownNavItem && !sidebar && !/\/new$/.test(pattern)) failures.push(`${where}: sidebar page ${pattern} is missing from SIDEBAR_PAGES (lib/ux-gate.ts)`);
      for (const c of await unstyledControls(p)) failures.push(`${where}: controls: ${c}`);
      if (opts.width >= 1280) for (const c of await clippedTables(p)) failures.push(`${where}: clipped: ${c}`);
      for (const c of await emptyStateViolations(p)) failures.push(`${where}: empty: ${c}`);
      if (opts.width < 768) for (const c of await phoneFormActions(p)) failures.push(`${where}: actions: ${c}`);
    }
    if (stop.account) await check(where, () => expectWayBack(p));
    if (stop.account && opts.overflow) await check(where, () => expectAccountNav(p, url));
    if (opts.overflow) await check(where, () => expectNoHorizontalOverflow(p, opts.width));
    if (opts.axe) await check(where, () => expectNoA11yViolations(p));
    // What axe's injection logged is not the page's (see the header).
    errors.length = 0;
  }

  return { visit, failures, titles, stops };
}

/** Console titles that different route patterns share (each page must be told apart by its title). */
export function titleClashes(titles: TitleRecord[]): string[] {
  const byTitle = new Map<string, Map<string, string>>();
  for (const { stop, pattern, title } of titles) {
    const patterns = byTitle.get(title) ?? new Map<string, string>();
    if (!patterns.has(pattern)) patterns.set(pattern, stop);
    byTitle.set(title, patterns);
  }
  return [...byTitle.entries()]
    .filter(([, patterns]) => patterns.size > 1)
    .map(([title, patterns]) => `title ${JSON.stringify(title)} is shared by ${[...patterns].map(([pattern, stop]) => `${pattern} (${stop})`).join(', ')}`);
}
