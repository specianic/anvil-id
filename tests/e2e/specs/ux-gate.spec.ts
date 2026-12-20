// The objective UX regression gate (09.3-16, UI-14; audit 2026-12-20 "Regression gate"): walks every
// stop of the UX tour (lib/ux-tour.ts, the same navigation as the capture tool ux-tour.spec.ts) at
// desktop (1440x900) and phone (390x844) widths, with strict seeding, and asserts per stop what
// lib/ux-gate.ts lists: zero axe violations, no horizontal overflow at 390 px, no console or page
// errors on healthy stops, a way back on account pages, console titles of the form
// "<Page> · <Tenant> · AnvilID" with a breadcrumb below the top level. After the console walk, no
// two console route patterns may share a title. No screenshots.
//
// Runs in the chromium project; specs/nojs-ux-gate.spec.ts walks the end-user stops with JavaScript off.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE, MAILPIT_URL (see tests/e2e/run.sh).

import { expect, test } from '@playwright/test';
import { gate, titleClashes } from '../lib/ux-gate';
import { seedTour, walkConsole, walkEndUser, type TourState } from '../lib/ux-tour';

const WIDTHS = [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'phone', width: 390, height: 844 },
] as const;

let t: TourState;

// Not serial: every walk runs and reports, even after another one failed.
test.describe.configure({ timeout: 600_000 });

// Strict: a refused seed call fails the gate instead of shrinking the tour.
test.beforeAll(async ({ browser }) => {
  t = await seedTour(browser, { strict: true });
});

for (const w of WIDTHS) {
  test(`ux gate: console ${w.name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: w.width, height: w.height } });
    const page = await context.newPage();
    const g = gate(page, { width: w.width, overflow: w.width < 800, axe: true });
    await walkConsole(page, t, w.width, g.visit);
    await context.close();
    const failures = [...g.failures, ...titleClashes(g.titles)];
    test.info().annotations.push({ type: 'stops', description: String(g.stops.length) });
    expect(failures.length, `${g.stops.length} console stops, failures:\n\n${failures.join('\n\n')}`).toBe(0);
  });

  test(`ux gate: end-user pages ${w.name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: w.width, height: w.height } });
    const page = await context.newPage();
    const g = gate(page, { width: w.width, overflow: w.width < 800, axe: true });
    await walkEndUser(page, t, g.visit);
    await context.close();
    test.info().annotations.push({ type: 'stops', description: String(g.stops.length) });
    expect(g.failures.length, `${g.stops.length} end-user stops, failures:\n\n${g.failures.join('\n\n')}`).toBe(0);
  });
}
