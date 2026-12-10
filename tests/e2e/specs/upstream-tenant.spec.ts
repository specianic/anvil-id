// Developer recipe check: a second AnvilID tenant as the upstream OIDC provider of tenant `default`.
//
// This is what the testing guide offers as a stand-in for a social provider in local development
// and CI (no external account needed). Everything is set up through the admin API, as the guide
// describes:
//   - tenant `upstream-*` with one verified user and one confidential client whose only redirect
//     URI is the default tenant's upstream callback ({issuer}/ui/login/upstream/{slug}/callback);
//   - on tenant `default`, a generic OIDC connection whose issuer is
//     http://localhost:<port>/t/<upstream> (created enabled, so the server's enable checks run:
//     discovery is fetched over loopback http, which the development URL allows);
//   - the sample RP (examples/node-rp) as the app on tenant `default`.
// The browser starts at the RP, picks the connection button, signs in on the upstream tenant's
// own login page and must land back at the RP signed in with the upstream user's email.
//
// The connection is deleted afterwards so the shared default tenant's login page stays a plain
// password form for the other specs.
//
// Env: ANVIL_URL, SETUP_URL, E2E_STATE_FILE (see tests/e2e/run.sh).

import { expect, test } from '@playwright/test';
import { adminToken, anvilUrl, login, sharedManagementCredential } from '../lib/anvil';
import { startSampleRp, type SampleRp } from '../lib/console';
import { mockIdpRedirectUri } from '../lib/mock-idp';
import {
  createConnection,
  createUpstreamTenant,
  deleteConnection,
  randomSlug,
  tenantUsers,
} from '../lib/upstream';

const cleanups: Array<() => Promise<void>> = [];

test.afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

test('second tenant as the upstream OIDC provider of tenant default', async ({ page, browser }) => {
  test.setTimeout(120_000);
  const tok = await adminToken(await sharedManagementCredential(browser));
  const slug = randomSlug('tenant-upstream');

  const upstream = await createUpstreamTenant(
    tok,
    randomSlug('upstream'),
    mockIdpRedirectUri(anvilUrl(), 'default', slug),
  );
  const connection = await createConnection(tok, 'default', {
    slug,
    display_name: 'Upstream tenant',
    config: {
      type: 'oidc',
      issuer: upstream.issuer,
      client_id: upstream.clientId,
      scopes: ['openid', 'profile', 'email'],
      // AnvilID returns the email scope claims from UserInfo when it also issues an access token.
      fetch_userinfo: true,
    },
    secret: upstream.clientSecret,
  });
  expect(upstream.issuer).toBe(`${anvilUrl()}/t/${upstream.slug}`);
  const connectionId = connection.id;
  if (!connectionId) throw new Error(`connection created without an id: ${JSON.stringify(connection)}`);
  cleanups.push(() => deleteConnection(tok, 'default', connectionId));

  const rp: SampleRp = await startSampleRp(tok, 'e2e upstream tenant');
  cleanups.push(() => rp.stop());

  await page.goto(`${rp.base}/login`);
  await expect(page).toHaveURL((url) => url.pathname.startsWith('/ui/login'));
  const button = page.locator(`#upstream-${slug}`);
  await expect(button).toBeVisible();
  await button.click();

  // The upstream tenant's own hosted login page.
  await expect(page).toHaveURL((url) => url.pathname.startsWith(`/t/${upstream.slug}/ui/login`));
  await login(page, upstream.user.email, upstream.user.password);

  // Back at the RP, signed in to tenant default as the upstream user.
  await expect(page).toHaveURL(`${rp.base}/me`);
  await expect(page.locator('#email')).toHaveText(upstream.user.email.toLowerCase());
  const sub = ((await page.locator('#sub').textContent()) ?? '').trim();
  expect(sub).not.toBe('');

  const linked = (await tenantUsers(tok, 'default')).filter(
    (u) => u.email === upstream.user.email.toLowerCase(),
  );
  expect(linked).toHaveLength(1);
  expect(linked[0].id).toBe(sub);
});
