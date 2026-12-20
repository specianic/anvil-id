// The objective UX gate without JavaScript (09.3-16, UI-14, UI-01): the end-user stops of the UX tour
// (lib/ux-tour.ts walkEndUser) at 1440x900 and 390x844 with JavaScript disabled, with the per-stop
// checks of lib/ux-gate.ts that need no page script: no horizontal overflow at 390 px, no console
// errors on healthy stops, a way back on account pages. axe cannot run here (its timers never fire
// with JavaScript off); the same server-rendered pages are audited by specs/ux-gate.spec.ts. The
// console needs JavaScript and is gated by specs/ux-gate.spec.ts.
// No screenshots.
//
// Runs in the Playwright `nojs` project; each test asserts that JavaScript really is off.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test } from '@playwright/test';
import { gate } from '../lib/ux-gate';
import { seedTour, walkEndUser, type TourState } from '../lib/ux-tour';

const WIDTHS = [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'phone', width: 390, height: 844 },
] as const;

let t: TourState;

// Not serial: every walk runs and reports, even after another one failed.
test.describe.configure({ timeout: 600_000 });

test.beforeAll(async ({ browser }) => {
  t = await seedTour(browser, { strict: true });
});

for (const w of WIDTHS) {
  test(`ux gate without JavaScript: end-user pages ${w.name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: w.width, height: w.height }, javaScriptEnabled: false });
    const page = await context.newPage();
    await page.setContent('<p id="probe">no</p><script>document.getElementById("probe").textContent = "yes"</script>');
    await expect(page.locator('#probe')).toHaveText('no');
    const g = gate(page, { width: w.width, overflow: w.width < 800, axe: false });
    await walkEndUser(page, t, g.visit);
    await context.close();
    test.info().annotations.push({ type: 'stops', description: String(g.stops.length) });
    expect(g.failures.length, `${g.stops.length} end-user stops, failures:\n\n${g.failures.join('\n\n')}`).toBe(0);
  });
}
