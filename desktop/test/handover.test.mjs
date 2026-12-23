// The browser step for passkeys: what the one-time address on this computer gives out and takes in.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import test from 'node:test';

const { createHandover, MAX_OPTIONS_CHARS } = createRequire(import.meta.url)('../handover.js');
const SITE = 'https://shield.example';
const OPTIONS = { challenge: 'abc', rpId: 'shield.example' };

/** Starts one request and returns the address the browser would have been given. */
async function begin({ kind = 'get', options = JSON.stringify(OPTIONS), ...config } = {}) {
  let opened;
  const isOpen = new Promise((resolve) => { opened = resolve; });
  const handover = createHandover({ serverOrigin: SITE, open: async (url) => opened(url), ...config });
  const result = handover.ask(kind, options);
  return { handover, result, url: await isOpen };
}
const visit = (url) => fetch(url, { redirect: 'manual' });
const post = (url, credential) => fetch(url, { method: 'POST', body: new URLSearchParams({ credential }) });
const isClosed = (url) => fetch(url, { redirect: 'manual' }).then(() => false, () => true);

test('the browser is sent to the pinned website with the request after the #, and the answer comes back once', async () => {
  const { result, url } = await begin();
  assert.match(url, /^http:\/\/127\.0\.0\.1:\d+\/[\w-]{43}$/);
  const response = await visit(url);
  assert.equal(response.status, 302);
  const target = new URL(response.headers.get('location'));
  assert.equal(target.origin + target.pathname + target.search, `${SITE}/app-link`);
  const sent = JSON.parse(Buffer.from(target.hash.slice(1), 'base64url'));
  assert.deepEqual(sent, { port: Number(new URL(url).port), state: new URL(url).pathname.slice(1), kind: 'get', options: OPTIONS });

  const done = await post(url, '{"id":"key"}');
  assert.equal(done.status, 200);
  assert.match(await done.text(), /Go back to the Shield app/);
  assert.deepEqual(await result, { credential: { id: 'key' } });
  assert.equal(await isClosed(url), true, 'the address is gone');
});

test('a wrong address, another host name or something that isn’t an answer changes nothing', async () => {
  const { result, url } = await begin();
  const { origin, port, pathname } = new URL(url);
  await visit(url);
  assert.equal((await visit(`${origin}/`)).status, 404);
  assert.equal((await post(`${origin}/guess`, '{"id":"theirs"}')).status, 404);
  const rebound = await new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: pathname, headers: { host: `evil.example:${port}` } },
      (r) => { r.resume(); resolve(r.statusCode); }).on('error', reject);
  });
  assert.equal(rebound, 404, 'DNS rebinding');
  for (const bad of ['', 'nonsense', '[]', 'null', '"text"']) assert.equal((await post(url, bad)).status, 400, bad);
  assert.equal((await post(url, JSON.stringify({ id: 'x'.repeat(70_000) }))).status, 400, 'too large');
  await post(url, '{"id":"mine"}');
  assert.deepEqual(await result, { credential: { id: 'mine' } });
});

test('the request is given out once: an answer before it is refused, and a second fetch ends it', async () => {
  const { result, url } = await begin();
  assert.equal((await post(url, '{"id":"early"}')).status, 405);
  assert.equal((await visit(url)).status, 302);
  assert.equal((await visit(url)).status, 410);
  assert.match((await result).error, /interrupted/);
  assert.equal(await isClosed(url), true);
});

test('cancelling, waiting too long and starting again each end the request and close its address', async () => {
  const first = await begin();
  first.handover.cancel();
  assert.deepEqual(await first.result, { cancelled: true });
  assert.equal(await isClosed(first.url), true);

  const slow = await begin({ limitMs: 20 });
  assert.deepEqual(await slow.result, { cancelled: true });

  const again = await begin();
  const next = again.handover.ask('get', JSON.stringify(OPTIONS));
  assert.deepEqual(await again.result, { cancelled: true });
  again.handover.cancel();
  assert.deepEqual(await next, { cancelled: true });
});

test('a browser that won’t open and a request that makes no sense say so, and open nothing', async () => {
  const broken = createHandover({ serverOrigin: SITE, open: async () => { throw new Error('no browser'); } });
  assert.match((await broken.ask('get', '{}')).error, /Couldn’t open your browser/);
  let opened = 0;
  const strict = createHandover({ serverOrigin: SITE, open: async () => { opened += 1; } });
  const tooLong = JSON.stringify({ a: 'x'.repeat(MAX_OPTIONS_CHARS) });
  for (const [kind, options] of [['delete', '{}'], ['get', {}], ['get', '[]'], ['get', 'x'], ['get', undefined], ['get', tooLong]]) {
    assert.ok((await strict.ask(kind, options)).error, String(options).slice(0, 20));
  }
  assert.equal(opened, 0);
});

test('only /app-link may post to this computer; its other rules are the website’s, and the app’s page gets none of it', () => {
  const { routes } = JSON.parse(readFileSync(new URL('../../vercel.json', import.meta.url), 'utf8'));
  const [site, appLink] = routes.filter((route) => route.headers);
  const LOOPBACK = " http://127.0.0.1:*";
  assert.ok(!JSON.stringify(site).includes('127.0.0.1'), 'prepare.mjs copies the first policy into the app');
  const csp = 'Content-Security-Policy';
  assert.deepEqual({ ...appLink.headers, [csp]: appLink.headers[csp].replace(`form-action 'self'${LOOPBACK}`, "form-action 'self'") }, site.headers);
  const matches = (route, path) => new RegExp(`^${route.src}$`).test(path);
  for (const path of ['/', '/login', '/app-link/', '/app-linked', '/api/x']) {
    assert.deepEqual([matches(site, path), matches(appLink, path)], [true, false], path);
  }
  assert.deepEqual([matches(site, '/app-link'), matches(appLink, '/app-link')], [false, true]);
  assert.ok(site.continue && appLink.continue);
});
