// Headless sign-in for Playwright suites: signs a browser context in to an app that uses AnvilID,
// without rendering AnvilID's login page.
//
// Reusable in your own test suite: copy this file (it depends on @playwright/test only).
//
// How it works (browser mode of the headless flow API, docs/HEADLESS.md):
//   1. Follows the app's sign-in URL with `page.context().request`, which shares the browser
//      context's cookies, until AnvilID redirects to its login page `…/ui/login?request=…`.
//      The app's own cookies (state, nonce, PKCE verifier) land in the context on the way.
//   2. POST {issuer}/api/flows/v1/login {"request": …}: starts the login flow, sets the flow
//      cookie, returns `csrf_token`. API requests carry no Origin header, so they are admitted.
//   3. POST {issuer}/api/flows/v1/login/{flow_id} with `X-CSRF-Token` and
//      {"method":"password","values":{"identifier","password"}}: answers `step: "completed"` and
//      sets the AnvilID session cookie.
//   4. `page.goto(result.continue_to)`: AnvilID issues the authorization code and the browser
//      follows the redirect to the app's callback, exactly as after the built-in login page.
//
// It uses only the public flow API; there is no test-only endpoint. Accounts with a second factor
// or a single sign-on connection need the built-in pages and fail here with the step they reached.

import type { APIResponse, Page } from '@playwright/test';

export interface HeadlessSignInOptions {
  /** Absolute URL in your app that starts sign-in by redirecting to AnvilID, e.g. http://localhost:3000/login */
  appLoginUrl: string;
  /** AnvilID issuer of the tenant, e.g. http://localhost:8080 or http://localhost:8080/t/acme */
  issuer: string;
  /** User's email (identifier). */
  email: string;
  /** User's password. Never included in error messages. */
  password: string;
  /** Upper bound on redirects followed in step 1 (default 10). */
  maxRedirects?: number;
}

interface FlowAnswer {
  flow?: { id: string };
  step?: string;
  csrf_token?: string;
  result?: { continue_to?: string };
  form?: { id?: string };
  url?: string;
}

/**
 * Signs the page's browser context in through AnvilID's headless flow API and leaves the page on
 * the app's post-login page.
 *
 * @example
 * ```ts
 * import { test, expect } from '@playwright/test';
 * import { signInHeadless } from './headless-signin';
 *
 * test('profile shows the user', async ({ page }) => {
 *   await signInHeadless(page, {
 *     appLoginUrl: 'http://localhost:3000/login',
 *     issuer: 'http://localhost:8080',
 *     email: 'alice@example.com',
 *     password: process.env.TEST_USER_PASSWORD!,
 *   });
 *   await expect(page.locator('body')).toContainText('alice@example.com');
 * });
 * ```
 */
export async function signInHeadless(page: Page, opts: HeadlessSignInOptions): Promise<void> {
  const request = page.context().request;
  const issuer = opts.issuer.replace(/\/+$/, '');
  const api = `${issuer}/api/flows/v1`;
  const maxRedirects = opts.maxRedirects ?? 10;

  // 1. Follow the app's sign-in redirects up to AnvilID's login page.
  let url = opts.appLoginUrl;
  let authRequest: string | undefined;
  for (let hop = 0; ; hop++) {
    const current = new URL(url);
    if (current.pathname.endsWith('/ui/login') && current.searchParams.get('request')) {
      authRequest = current.searchParams.get('request') ?? undefined;
      break;
    }
    if (hop >= maxRedirects) {
      throw new Error(`headless sign-in: no AnvilID login redirect after ${maxRedirects} hops (last ${redact(url)})`);
    }
    const res = await request.get(url, { maxRedirects: 0 });
    const location = res.headers()['location'];
    if (res.status() < 300 || res.status() >= 400 || !location) {
      // Already signed in at AnvilID: the authorization endpoint went straight back to the app.
      if (res.ok() && hop > 0 && !url.startsWith(issuer)) {
        await page.goto(url);
        return;
      }
      throw new Error(
        `headless sign-in: expected a redirect from ${redact(url)}, got HTTP ${res.status()}`,
      );
    }
    url = new URL(location, url).href;
  }

  // 2. Start the login flow for that authorization request.
  const started = await flowCall(await request.post(`${api}/login`, { data: { request: authRequest } }), 'start');
  const flowId = started.flow?.id;
  const csrf = started.csrf_token;
  if (!flowId || !csrf) {
    throw new Error('headless sign-in: flow start answer has no flow id or csrf_token');
  }

  // 3. Submit the password step.
  const done = await flowCall(
    await request.post(`${api}/login/${encodeURIComponent(flowId)}`, {
      headers: { 'x-csrf-token': csrf },
      data: { method: 'password', values: { identifier: opts.email, password: opts.password } },
    }),
    'password step',
  );
  if (done.step !== 'completed' || !done.result?.continue_to) {
    const where = done.step === 'form' ? `form ${done.form?.id ?? '?'}` : (done.step ?? 'unknown');
    throw new Error(`headless sign-in: login did not complete (step ${where})`);
  }

  // 4. Let the browser finish the authorization request and land on the app.
  await page.goto(done.result.continue_to);
}

async function flowCall(res: APIResponse, what: string): Promise<FlowAnswer> {
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    body = undefined;
  }
  if (!res.ok()) {
    // Problems carry a stable `code`; a rejected form (wrong credentials) is a FlowResponse with
    // message keys instead.
    let detail = '';
    if (body && typeof body === 'object') {
      const b = body as { code?: unknown; form?: { messages?: { key?: unknown }[] } };
      if (typeof b.code === 'string') {
        detail = ` (${b.code})`;
      } else if (b.form?.messages?.length) {
        detail = ` (form messages: ${b.form.messages.map((m) => String(m.key)).join(', ')})`;
      }
    }
    throw new Error(`headless sign-in: ${what} failed with HTTP ${res.status()}${detail}`);
  }
  if (!body || typeof body !== 'object') {
    throw new Error(`headless sign-in: ${what} answered HTTP ${res.status()} without a JSON body`);
  }
  return body as FlowAnswer;
}

/** Drops the query string (it can carry state, codes or request ids) from URLs in errors. */
function redact(url: string): string {
  try {
    const u = new URL(url);
    return `${u.origin}${u.pathname}`;
  } catch {
    return '<invalid url>';
  }
}
