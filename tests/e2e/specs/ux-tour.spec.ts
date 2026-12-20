// UX tour (opt-in, not part of the default suite): visits every console route and the end-user
// pages at desktop (1440x900) and phone (390x844) widths, after seeding a tenant with realistic
// data, and writes for each page a full-page screenshot, the axe violations and a manifest entry
// (URL, title, h1, console errors). The output is the input for a critical UI/UX review; nothing
// here asserts design quality. The seed and the navigation live in lib/ux-tour.ts (shared with the
// regression gate). Run with `tests/e2e/run.sh sqlite specs/ux-tour.spec.ts`.
//
// Output: UX_TOUR_DIR (default <repo>/ux-tour, gitignored): <width>/<nn>-<name>.png,
// <width>/<nn>-<name>.axe.json and manifest.json (relative paths resolve from the repository root, where run.sh
// starts Playwright).

import AxeBuilder from '@axe-core/playwright';
import { test, type Page } from '@playwright/test';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { anvilUrl } from '../lib/anvil';
import { seedTour, walkConsole, walkEndUser, type TourState } from '../lib/ux-tour';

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

let t: TourState;

test.describe.configure({ mode: 'serial', timeout: 900_000 });

// Lenient seeding: a refused API call is logged and the tour still runs.
test.beforeAll(async ({ browser }) => {
  t = await seedTour(browser, { strict: false });
});

async function capture(page: Page, width: string, name: string, errors: string[]): Promise<void> {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.waitForTimeout(250);
  const dir = join(OUT, width);
  mkdirSync(dir, { recursive: true });
  const file = `${String(manifest.filter((e) => e.width === width).length + 1).padStart(2, '0')}-${name}`;
  // Tour gap (2026-12-20 AFTER audit): a full-page capture paints a `sticky bottom-0` bar (the
  // settings page's save bar) over the content at the bottom of the first viewport, which hid the
  // "Second factor" section. For the capture only, such bars sit in the flow and are restored right
  // after. This goes through the CSSOM: Playwright's screenshot `style` option injects an inline
  // <style>, which the console's `style-src 'self'` blocks (and logs as a console error).
  const unstick = await page.evaluate(() => {
    const bars = Array.from(document.querySelectorAll<HTMLElement>('main .sticky.bottom-0'));
    for (const el of bars) el.style.setProperty('position', 'static', 'important');
    return bars.length;
  });
  await page.screenshot({ path: join(dir, `${file}.png`), fullPage: true });
  if (unstick > 0) {
    await page.evaluate(() => {
      for (const el of Array.from(document.querySelectorAll<HTMLElement>('main .sticky.bottom-0'))) el.style.removeProperty('position');
    });
  }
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

for (const w of WIDTHS) {
  test(`console tour ${w.name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: w.width, height: w.height } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on('console', (m) => m.type() === 'error' && errors.push(m.text().slice(0, 300)));
    page.on('pageerror', (e) => errors.push(`pageerror: ${e.message.slice(0, 300)}`));
    await walkConsole(page, t, w.width, (p, stop) => capture(p, w.name, stop.name, errors));
    await context.close();
  });

  test(`end-user tour ${w.name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: w.width, height: w.height } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on('console', (m) => m.type() === 'error' && errors.push(m.text().slice(0, 300)));
    await walkEndUser(page, t, (p, stop) => capture(p, w.name, stop.name, errors));
    await context.close();
  });
}
