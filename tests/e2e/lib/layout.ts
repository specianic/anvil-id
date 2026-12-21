// Layout and navigation assertions shared by the hosted-page and console specs (07.1): no
// horizontal overflow on narrow screens, a visible focus indicator, and no dead-end pages.

import { expect, type Page } from '@playwright/test';

interface OverflowReport {
  scrollWidth: number;
  innerWidth: number;
  offenders: string[];
}

/**
 * Sets the viewport to `width` (default 390, a small phone) and asserts the document does not
 * scroll horizontally (`scrollWidth <= innerWidth`). The failure message lists the elements that
 * extend past the right edge. When the viewport already has that width nothing is resized and the
 * measurement is synchronous, so it also works in a context with JavaScript disabled (where page
 * timers and animation frames never run).
 */
export async function expectNoHorizontalOverflow(page: Page, width = 390): Promise<void> {
  const viewport = page.viewportSize();
  const resize = viewport?.width !== width;
  if (resize) await page.setViewportSize({ width, height: viewport?.height ?? 844 });
  const report = await page.evaluate(async (settle: boolean): Promise<OverflowReport> => {
    // Let the resize reflow settle before measuring.
    if (settle) await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    const innerWidth = window.innerWidth;
    const offenders = Array.from(document.body.querySelectorAll('*'))
      .filter((e) => e.getBoundingClientRect().right > innerWidth + 0.5)
      .slice(0, 10)
      .map((e) => {
        const id = e.id ? `#${e.id}` : '';
        const cls = typeof e.className === 'string' && e.className ? `.${e.className.trim().split(/\s+/).join('.')}` : '';
        return `${e.tagName.toLowerCase()}${id}${cls} (right ${Math.round(e.getBoundingClientRect().right)})`;
      });
    return { scrollWidth: document.documentElement.scrollWidth, innerWidth, offenders };
  }, resize);
  expect(
    report.scrollWidth,
    `horizontal overflow at ${width}px on ${page.url()}: scrollWidth ${report.scrollWidth} > ${report.innerWidth}\n` +
      report.offenders.join('\n'),
  ).toBeLessThanOrEqual(report.innerWidth);
}

/**
 * Asserts the focused element (after the caller moved focus, normally with Tab) is not the body
 * and shows a focus indicator: a non-zero outline or a box-shadow ring.
 */
export async function expectFocusVisible(page: Page): Promise<void> {
  const focus = await page.evaluate(() => {
    const e = document.activeElement;
    if (!e || e === document.body || e === document.documentElement) return { element: 'body', visible: false };
    const style = getComputedStyle(e);
    const outline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
    const ring = style.boxShadow !== '' && style.boxShadow !== 'none';
    return { element: `${e.tagName.toLowerCase()}${e.id ? `#${e.id}` : ''}`, visible: outline || ring };
  });
  expect(focus.element, 'focus is on the page body, not on a control').not.toBe('body');
  expect(focus.visible, `focused ${focus.element} on ${page.url()} has no visible focus indicator`).toBe(true);
}

/**
 * The "no dead end" assertion: the page offers at least one visible way forward inside `main`
 * (continue, account, sign-in or sign-out controls, or any link with an href).
 */
export async function expectWayForward(page: Page): Promise<void> {
  const ways = page.locator(
    [
      '#link-continue',
      '#link-account',
      '#link-login',
      '#form-sign-out button',
      '#form-sign-out [type=submit]',
      'main a[href]',
    ].join(', '),
  );
  await expect(ways.filter({ visible: true }).first(), `no way forward on ${page.url()}`).toBeVisible();
}

/**
 * The "way back" assertion for end-user account pages: the page offers a visible way back to the
 * application, the console, or the account overview (the Overview entry, or on a phone "All
 * settings", 09.3-22). The overview itself, where those lead, counts as its own way back.
 */
export async function expectWayBack(page: Page): Promise<void> {
  const ways = page.locator(
    ['#link-back-to-app', '#link-console', '#account-nav-overview', '#account-nav-all', '#account-overview #overview-links'].join(', '),
  );
  await expect(ways.filter({ visible: true }).first(), `no way back on ${page.url()}`).toBeVisible();
}

interface Rect {
  id: string;
  top: number;
  left: number;
  right: number;
  bottom: number;
  width: number;
  height: number;
}

/**
 * The one action row (09.3-18, N1): the actions `ids` (buttons or button links, in this order)
 * sit in the `.anvil-actions` row `row`. At 1440 px they have the same height, share one line and
 * keep a gap of at least 8 px; at 390 px they stack at the row's full width. Measured with one
 * synchronous evaluate per width (layout reads force a reflow), so it also works with JavaScript
 * off. The viewport is restored afterwards.
 */
export async function expectActionRow(page: Page, row: string, ids: string[]): Promise<void> {
  const original = page.viewportSize();
  const measure = () =>
    page.evaluate(
      ({ row, ids }: { row: string; ids: string[] }) => {
        const box = (e: Element | null, id: string) => {
          if (!e) return null;
          const r = e.getBoundingClientRect();
          return { id, top: r.top, left: r.left, right: r.right, bottom: r.bottom, width: r.width, height: r.height };
        };
        const container = document.querySelector(row);
        return {
          row: box(container, row),
          rowClass: container?.className ?? '',
          actions: ids.map((id) => box(container?.querySelector(id) ?? null, id)),
        };
      },
      { row, ids },
    );
  try {
    await page.setViewportSize({ width: 1440, height: 900 });
    const desktop = await measure();
    expect(desktop.rowClass, `${row} is an .anvil-actions row`).toContain('anvil-actions');
    const wide = desktop.actions as (Rect | null)[];
    wide.forEach((a, i) => expect(a, `${ids[i]} inside ${row}`).not.toBeNull());
    const boxes = wide as Rect[];
    for (let i = 1; i < boxes.length; i++) {
      const [a, b] = [boxes[i - 1], boxes[i]];
      expect(Math.abs(a.height - b.height), `${a.id} and ${b.id} have one height`).toBeLessThanOrEqual(1);
      expect(Math.abs(a.top - b.top), `${a.id} and ${b.id} share one line at 1440 px`).toBeLessThanOrEqual(1);
      expect(b.left - a.right, `gap between ${a.id} and ${b.id}`).toBeGreaterThanOrEqual(8);
    }

    await page.setViewportSize({ width: 390, height: 844 });
    const phone = await measure();
    const rowBox = phone.row as Rect;
    const narrow = phone.actions as Rect[];
    for (let i = 0; i < narrow.length; i++) {
      expect(Math.abs(narrow[i].width - rowBox.width), `${narrow[i].id} is full width at 390 px`).toBeLessThanOrEqual(1);
      if (i > 0) {
        expect(narrow[i].top, `${narrow[i].id} stacks below ${narrow[i - 1].id}`).toBeGreaterThanOrEqual(
          narrow[i - 1].bottom,
        );
      }
    }
  } finally {
    if (original) await page.setViewportSize(original);
  }
}

/**
 * The current item (`[aria-current="page"]`) of `nav` is fully inside the viewport and inside its
 * nav box, and the nav does not scroll sideways (09.3-18, N2). On a phone the account overview
 * shows no navigation (09.3-22): there its section list (`#overview-links`) must instead start
 * inside the first viewport, above the cards. One synchronous evaluate, so it also works with
 * JavaScript off.
 */
export async function expectCurrentNavItemVisible(page: Page, nav = '#account-nav'): Promise<void> {
  const overview = await page.evaluate((sel: string) => {
    const n = document.querySelector(sel);
    const current = n?.querySelector('[aria-current="page"]');
    if (!n || current?.id !== 'account-nav-overview' || getComputedStyle(n).display !== 'none') return null;
    const links = document.querySelector('#overview-links')?.getBoundingClientRect();
    const cards = document.querySelector('#overview-cards')?.getBoundingClientRect();
    return {
      links: links ? { top: links.top, bottom: links.bottom, height: links.height } : null,
      cards: cards ? { top: cards.top } : null,
      viewport: window.innerHeight,
    };
  }, nav);
  if (overview) {
    const where = `the overview's section list on ${page.url()} (no navigation there on a phone)`;
    expect(overview.links, where).not.toBeNull();
    expect(overview.links!.height, `${where} is rendered`).toBeGreaterThan(0);
    expect(overview.links!.bottom, `${where} is visible without scrolling`).toBeLessThanOrEqual(overview.viewport + 0.5);
    expect(overview.links!.bottom, `${where} comes before the cards`).toBeLessThanOrEqual((overview.cards?.top ?? 0) + 0.5);
    return;
  }
  const report = await page.evaluate((sel: string) => {
    const n = document.querySelector(sel);
    if (!n) return { error: `${sel} not found` };
    const current = n.querySelector('[aria-current="page"]');
    if (!current) return { error: `no [aria-current="page"] in ${sel}` };
    const c = current.getBoundingClientRect();
    const b = n.getBoundingClientRect();
    return {
      error: '',
      id: current.id,
      item: { top: c.top, left: c.left, right: c.right, bottom: c.bottom, width: c.width, height: c.height },
      nav: { top: b.top, left: b.left, right: b.right, bottom: b.bottom },
      viewport: { width: window.innerWidth, height: window.innerHeight },
      scrollWidth: (n as HTMLElement).scrollWidth,
      clientWidth: (n as HTMLElement).clientWidth,
    };
  }, nav);
  expect(report.error, report.error).toBe('');
  const r = report as Required<typeof report> & {
    item: Rect;
    nav: { top: number; left: number; right: number; bottom: number };
    viewport: { width: number; height: number };
  };
  const where = `#${r.id} of ${nav} on ${page.url()}`;
  expect(r.item.width > 0 && r.item.height > 0, `${where} is rendered`).toBe(true);
  expect(r.item.left, `${where} starts inside the viewport`).toBeGreaterThanOrEqual(-0.5);
  expect(r.item.right, `${where} ends inside the viewport`).toBeLessThanOrEqual(r.viewport.width + 0.5);
  expect(r.item.top, `${where} is below the top edge`).toBeGreaterThanOrEqual(-0.5);
  expect(r.item.bottom, `${where} is visible without scrolling`).toBeLessThanOrEqual(r.viewport.height + 0.5);
  expect(r.item.left, `${where} inside its nav`).toBeGreaterThanOrEqual(r.nav.left - 0.5);
  expect(r.item.right, `${where} inside its nav`).toBeLessThanOrEqual(r.nav.right + 0.5);
  expect(r.scrollWidth, `${nav} does not scroll sideways on ${page.url()}`).toBeLessThanOrEqual(r.clientWidth);
}

/**
 * The phone account navigation (09.3-22) at the current viewport (below 48rem): on the overview
 * there is none; elsewhere the Overview entry is hidden, "All settings" (`#account-nav-all`)
 * leads to the overview's section list, and when the page has a current item its group heading
 * is visible on the line above it. Returns the nav height (0 on the overview) for the
 * height-jump check. One synchronous evaluate, so it also works with JavaScript off.
 */
export async function expectPhoneAccountNav(page: Page): Promise<number> {
  const r = await page.evaluate(() => {
    const nav = document.querySelector('#account-nav');
    if (!nav) return { error: '#account-nav not found' };
    const shown = (e: Element | null) => !!e && e.getClientRects().length > 0;
    const box = (e: Element) => {
      const b = e.getBoundingClientRect();
      return { top: b.top, bottom: b.bottom, left: b.left, right: b.right, height: b.height };
    };
    const onOverview = !!document.querySelector('#account-overview');
    const all = nav.querySelector('#account-nav-all');
    const current = nav.querySelector('[aria-current="page"]');
    const group = current?.closest('.anvil-account-nav-group');
    const heading = group?.querySelector('.anvil-account-nav-heading') ?? null;
    return {
      error: '',
      onOverview,
      navShown: shown(nav),
      navHeight: shown(nav) ? box(nav).height : 0,
      overviewShown: shown(nav.querySelector('#account-nav-overview')),
      allShown: shown(all),
      allHref: all?.getAttribute('href') ?? '',
      all: all && shown(all) ? box(all) : null,
      current: current && shown(current) ? box(current) : null,
      headingShown: shown(heading),
      heading: heading && shown(heading) ? box(heading) : null,
      headingText: heading?.textContent?.trim() ?? '',
    };
  });
  expect(r.error, r.error).toBe('');
  const where = page.url();
  if (r.onOverview) {
    expect(r.navShown, `no navigation on the overview on a phone (${where})`).toBe(false);
    return 0;
  }
  expect(r.navShown, `navigation shown on ${where}`).toBe(true);
  expect(r.overviewShown, `Overview entry hidden on a phone (All settings leads there) on ${where}`).toBe(false);
  expect(r.allShown, `"All settings" visible on ${where}`).toBe(true);
  expect(r.allHref, `"All settings" goes to the overview's section list on ${where}`).toMatch(
    /\/ui\/account\/(\?[^#]*)?#overview-links$/,
  );
  expect(r.all!.height, `"All settings" is at least 24 px tall on ${where}`).toBeGreaterThanOrEqual(24);
  if (r.current) {
    expect(r.headingShown, `group label "${r.headingText}" visible on ${where}`).toBe(true);
    expect(r.heading!.bottom, `group label above the pills on ${where}`).toBeLessThanOrEqual(r.current.top + 0.5);
    expect(r.all!.bottom, `"All settings" on the label line on ${where}`).toBeLessThanOrEqual(r.current.top + 0.5);
  }
  return r.navHeight ?? 0;
}
