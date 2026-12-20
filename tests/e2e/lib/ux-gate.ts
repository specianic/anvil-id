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
//   - account pages: a way back (lib/layout.ts expectWayBack)
//   - console routes (/console/...): the document title is "<Page> · <Tenant> · AnvilID" or
//     "<Page> · AnvilID", and a page deeper than one level below its tenant (or the console root)
//     shows a breadcrumb
// After a walk, `titleClashes` lists console titles shared by different route patterns.
//
// Failures are collected (not thrown) so one run reports every failing stop; the spec asserts the
// list is empty. Nothing here writes screenshots.

import type { Page } from '@playwright/test';
import { expectNoA11yViolations } from '../fixtures/axe';
import { expectNoHorizontalOverflow, expectWayBack } from './layout';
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
      if (depth(pattern) >= 2 && (await p.locator('nav[aria-label="Breadcrumb"]').count()) === 0) {
        failures.push(`${where}: a page below a top-level page has no breadcrumb`);
      }
    }
    if (stop.account) await check(where, () => expectWayBack(p));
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
