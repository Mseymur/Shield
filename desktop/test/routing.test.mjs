// The desktop app's security boundary, tested without Electron: what may reach the server, and how.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

const routing = createRequire(import.meta.url)('../routing.js');
const SERVER = 'https://shield.example';
const app = (p) => new URL(`app://shield${p}`);

test('only the API and the three auth form endpoints are proxied', () => {
  for (const p of ['/api/chats', '/api/e2ee/devices', '/login', '/signup', '/logout']) {
    assert.equal(routing.isProxiedPath(p), true, p);
  }
  for (const p of ['/', '/chat/3', '/static/js/main.js', '/apix', '/api', '/loginx', '/login/x', '/signups']) {
    assert.equal(routing.isProxiedPath(p), false, p);
  }
});

test('proxy targets are always the pinned server plus an allowlisted path, query kept', () => {
  assert.equal(routing.proxyTarget(SERVER, app('/api/chats/3/messages?after=7')),
    'https://shield.example/api/chats/3/messages?after=7');
  assert.equal(routing.proxyTarget(SERVER, app('/login')), 'https://shield.example/login');
});

test('proxy refuses traversal, doubled or encoded slashes, backslashes and non-API paths', () => {
  const bad = ['/api/../admin', '/api/%2e%2e/x', '/api//evil.example/x', '/api/a%2fb', '/api/a%5cb', '/api/a\\b',
    '/api/%252e%252e/x', '/static/x', '/'];
  for (const p of bad) {
    assert.equal(routing.proxyTarget(SERVER, new URL(`app://shield${p}`)), null, p);
  }
});

test('only allowlisted request headers are forwarded; identity and routing headers never are', () => {
  const incoming = new Headers({
    'content-type': 'application/json', accept: 'application/json', 'x-requested-with': 'fetch', 'if-none-match': 'W/1',
    cookie: 'session=stolen', origin: 'app://shield', referer: 'app://shield/chat', host: 'evil.example',
    authorization: 'Bearer x', 'x-forwarded-for': '6.6.6.6', 'x-real-ip': '6.6.6.6', 'proxy-authorization': 'x',
    'sec-fetch-site': 'cross-site', 'user-agent': 'spoof',
  });
  assert.deepEqual(routing.forwardHeaders(incoming), {
    'content-type': 'application/json', accept: 'application/json', 'x-requested-with': 'fetch', 'if-none-match': 'W/1',
  });
});

test('responses reach the renderer without cookies or CORS headers', () => {
  const out = routing.responseHeaders({
    'content-type': ['application/json'], 'cache-control': ['no-store'], 'set-cookie': ['session=abc; HttpOnly'],
    'access-control-allow-origin': ['*'], 'access-control-allow-credentials': ['true'], 'retry-after': ['60'],
    'content-security-policy': ["default-src 'none'"],
  });
  assert.deepEqual(out, { 'content-type': 'application/json', 'cache-control': 'no-store', 'retry-after': '60' });
});

test('only the methods Shield’s API uses, and bodies no larger than the server accepts', () => {
  for (const m of ['GET', 'POST', 'PUT', 'DELETE']) assert.equal(routing.methodAllowed(m), true, m);
  for (const m of ['PATCH', 'OPTIONS', 'TRACE', 'CONNECT', 'HEAD', 'get', '']) assert.equal(routing.methodAllowed(m), false, m);
  assert.equal(routing.bodyTooLarge(routing.MAX_BODY_BYTES), false);
  assert.equal(routing.bodyTooLarge(routing.MAX_BODY_BYTES + 1), true);
});

test('app:// URLs are recognised by scheme and host (Node reports their origin as "null")', () => {
  assert.equal(new URL('app://shield/x').origin, 'null');
  assert.equal(routing.isAppUrl(new URL('app://shield/chat/1')), true);
  for (const bad of ['app://evil/x', 'https://shield/x', 'app://shield.evil/x', 'app://user@shield/x']) {
    assert.equal(routing.isAppUrl(new URL(bad)), false, bad);
  }
});

test('requests are only served to the app itself', () => {
  assert.equal(routing.fromApp(new Headers()), true); // top-level load and same-origin GETs carry no Origin
  assert.equal(routing.fromApp(new Headers({ origin: 'app://shield', 'sec-fetch-site': 'same-origin' })), true);
  assert.equal(routing.fromApp(new Headers({ origin: 'https://evil.example' })), false);
  assert.equal(routing.fromApp(new Headers({ origin: 'null' })), false);
  assert.equal(routing.fromApp(new Headers({ 'sec-fetch-site': 'cross-site' })), false);
});

test('the server URL is pinned to an https origin in builds; http only to this machine in development', () => {
  assert.equal(routing.validateServerUrl('https://shield.example', true), 'https://shield.example');
  assert.equal(routing.validateServerUrl('https://shield.example/', true), 'https://shield.example');
  for (const bad of ['http://shield.example', 'http://127.0.0.1:5002', 'https://shield.example/api', 'https://u:p@shield.example',
    'https://shield.example?x=1', 'ftp://shield.example', 'not a url', '']) {
    assert.throws(() => routing.validateServerUrl(bad, true), /server/i, bad);
  }
  assert.equal(routing.validateServerUrl('http://127.0.0.1:5002', false), 'http://127.0.0.1:5002');
  assert.equal(routing.validateServerUrl('http://localhost:5002', false), 'http://localhost:5002');
  assert.throws(() => routing.validateServerUrl('http://shield.example', false), /server/i);
});

test('only plain https links open outside the app', () => {
  assert.equal(routing.isSafeExternal('https://example.org/help'), true);
  for (const bad of ['http://example.org', 'javascript:alert(1)', 'file:///etc/passwd', 'app://shield/x',
    'https://user:pass@example.org', 'smb://host/share', 'not a url']) {
    assert.equal(routing.isSafeExternal(bad), false, bad);
  }
});

test('static files resolve inside the bundle only, with the SPA shell for page routes', () => {
  const root = path.resolve('/bundle/web');
  assert.equal(routing.resolveStatic(root, '/static/js/main.js'), path.join(root, 'static/js/main.js'));
  assert.equal(routing.resolveStatic(root, '/'), path.join(root, 'index.html'));
  assert.equal(routing.resolveStatic(root, '/chat/12'), path.join(root, 'index.html'));
  for (const bad of ['/../secret.txt', '/static/../../etc/passwd', '/%2e%2e/x.js', '/static/%2e%2e/%2e%2e/x.js', '/a\\..\\b.js']) {
    assert.equal(routing.resolveStatic(root, bad), null, bad);
  }
});

test('content types come from a fixed table, never from the file', () => {
  assert.equal(routing.contentType('/x/main.js'), 'text/javascript; charset=utf-8');
  assert.equal(routing.contentType('/index.html'), 'text/html; charset=utf-8');
  assert.equal(routing.contentType('/a.woff2'), 'font/woff2');
  assert.equal(routing.contentType('/a.unknown'), 'application/octet-stream');
});

test('pages load only app://shield; DevTools pages only in unpackaged development builds', () => {
  assert.equal(routing.pageMayLoad('app://shield/static/js/main.js', true), true);
  assert.equal(routing.pageMayLoad('devtools://devtools/bundled/inspector.html', false), true);
  assert.equal(routing.pageMayLoad('devtools://devtools/bundled/inspector.html', true), false);
  for (const bad of ['https://example.org/', 'app://evil/x', 'file:///etc/passwd', 'ws://127.0.0.1:1/']) {
    assert.equal(routing.pageMayLoad(bad, false), false, bad);
  }
});

test('opening a link outside asks first, showing the real (punycode) host and the full address', () => {
  const lookalike = `https://${String.fromCodePoint(0x0430)}pple.com/login?next=1`; // Cyrillic a
  const prompt = routing.externalLinkPrompt(lookalike);
  assert.equal(prompt.message, 'Open this link in your browser?');
  assert.match(prompt.detail, /^xn--pple-43d\.com\n/); // never the decoded lookalike
  assert.ok(prompt.detail.includes('https://xn--pple-43d.com/login?next=1'));
  assert.deepEqual(prompt.buttons, ['Cancel', 'Open']);
  assert.equal(prompt.defaultId, 0);
  assert.equal(prompt.cancelId, 0);
  for (const bad of ['http://example.org', 'javascript:alert(1)', 'https://u:p@example.org']) {
    assert.equal(routing.externalLinkPrompt(bad), null, bad);
  }
});

test('locking the session on OS lock or sleep is a bodiless POST to the pinned server only', () => {
  assert.deepEqual(routing.lockRequest('https://shield.example'),
    { url: 'https://shield.example/api/safety/lock', method: 'POST' });
  assert.equal(routing.proxyTarget('https://shield.example', new URL('app://shield/api/safety/lock')),
    routing.lockRequest('https://shield.example').url); // the same path the page itself may reach
  assert.deepEqual(routing.LOCK_EVENTS, ['lock-screen', 'suspend']);
});

// The desktop app bundles the web client: a method the client uses but the proxy refuses breaks that feature only
// in the desktop app (PUT group info once broke every new friend chat there)
test('every request method the web client uses passes the proxy', () => {
  const src = path.join(path.dirname(new URL(import.meta.url).pathname), '../../frontend/src');
  const used = new Set();
  const walk = (dir) => readdirSync(dir, { withFileTypes: true }).forEach((entry) => {
    const file = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(file);
    else if (/\.js$/.test(entry.name) && !/\.test\.js$/.test(entry.name)) {
      const text = readFileSync(file, 'utf8');
      for (const [, m] of text.matchAll(/(?:method:\s*|call\()'([A-Z]+)'/g)) used.add(m);
    }
  });
  walk(src);
  assert.ok(used.has('PUT') && used.has('DELETE'), [...used].join(','));
  for (const m of used) assert.equal(routing.methodAllowed(m), true, m);
});

// Files the page saves: <a download> over a blob: URL it made itself. Nothing else downloads, and the window never
// turns into a blob: page.
test('only the app’s own blob: files download, under a plain suggested name', () => {
  assert.equal(routing.downloadAllowed('blob:app://shield/2c1f6a5e-6c0b-4f6e-9a7e-3b1d2f4c5a6b'), true);
  for (const bad of ['blob:https://evil.example/2c1f6a5e-6c0b-4f6e-9a7e-3b1d2f4c5a6b', 'https://shield.example/f.zip',
    'app://shield/static/js/main.js', 'blob:app://shield.evil/2c1f6a5e', 'blob:app://x@shield/2c1f', 'data:text/plain,hi',
    'file:///etc/passwd', 'blob:app://shield/../x', '', null, undefined]) {
    assert.equal(routing.downloadAllowed(bad), false, String(bad));
  }
  assert.equal(routing.downloadName('notes.txt'), 'notes.txt');
  assert.equal(routing.downloadName('../../.ssh/authorized_keys'), 'authorized_keys');
  assert.equal(routing.downloadName('C:\\Windows\\evil.exe'), 'evil.exe');
  assert.equal(routing.downloadName('invoice\u202Etxt.exe'), 'invoicetxt.exe'); // no direction tricks
  assert.equal(routing.downloadName('line\nbreak\u0000.txt'), 'linebreak.txt');
  assert.equal(routing.downloadName('.hidden'), 'hidden');
  for (const empty of ['', '...', '/', null, undefined, '\u202E']) assert.equal(routing.downloadName(empty), 'download');
  assert.equal(routing.downloadName(`${'a'.repeat(300)}.txt`).length, 200);
});

test('the window stays on app://shield: never a blob:, data: or remote page', () => {
  assert.equal(routing.mayNavigate('app://shield/chat/3'), true);
  for (const bad of ['blob:app://shield/2c1f6a5e-6c0b-4f6e-9a7e-3b1d2f4c5a6b', 'data:text/html,<p>hi', 'https://shield.example/',
    'app://shield.evil/', 'javascript:alert(1)', '', null]) {
    assert.equal(routing.mayNavigate(bad), false, String(bad));
  }
});
