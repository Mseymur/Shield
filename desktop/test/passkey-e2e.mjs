// End-to-end: a passkey in the desktop app, for real. The app, a Shield server, and Chrome with a virtual security
// key showing the website under its production security policy (vercel.json). Adds a passkey right after sign-up,
// signs out, signs in with it, and checks what an attacker's link would get.
//   Server: WEBAUTHN_RP_ID=localhost WEBAUTHN_ORIGIN=http://localhost:5003, and its address in SHIELD_API
//   SHIELD_SERVER_URL=http://localhost:5003 node scripts/prepare.mjs --dev && node test/passkey-e2e.mjs
import { _electron as electron, chromium } from 'playwright-core';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { totp } from './totp.mjs';

const { contentType, isProxiedPath, resolveStatic } = createRequire(import.meta.url)('../routing.js');
const desktop = fileURLToPath(new URL('..', import.meta.url));
const site = new URL(JSON.parse(readFileSync(path.join(desktop, 'build-config.json'), 'utf8')).serverUrl);
const api = new URL(process.env.SHIELD_API || 'http://127.0.0.1:5002');
const { routes } = JSON.parse(readFileSync(new URL('../../vercel.json', import.meta.url), 'utf8'));
const PASSWORD = 'correct horse battery';

/** The website as Vercel serves it: the same build and headers (minus https), API calls passed to the server. */
const website = http.createServer((request, response) => {
  const { pathname } = new URL(request.url, site);
  if (isProxiedPath(pathname) && !request.headers.accept?.includes('text/html')) {
    const upstream = http.request(new URL(request.url, api), { method: request.method, headers: request.headers },
      (answer) => { response.writeHead(answer.statusCode, answer.headers); answer.pipe(response); });
    request.pipe(upstream);
    return;
  }
  const file = resolveStatic(path.join(desktop, 'web'), pathname);
  const { headers } = routes.find((route) => route.headers && new RegExp(`^${route.src}$`).test(pathname));
  response.writeHead(200, { ...headers, 'content-type': contentType(file) }).end(readFileSync(file));
});
await new Promise((resolve) => { website.listen(site.port, 'localhost', resolve); });

const profile = mkdtempSync(path.join(tmpdir(), 'shield-passkey-e2e-'));
const app = await electron.launch({ args: ['.', `--user-data-dir=${profile}`], cwd: desktop });
const chrome = await chromium.launch({ channel: 'chrome' });
try {
  const browser = await (await chrome.newContext()).newPage();
  const devtools = await browser.context().newCDPSession(browser);
  await devtools.send('WebAuthn.enable');
  await devtools.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
    automaticPresenceSimulation: true } });
  await app.evaluate(({ shell }) => {
    globalThis.opened = [];
    shell.openExternal = async (url) => { globalThis.opened.push(url); };
  });
  const openedLink = async () => {
    for (let i = 0; i < 100; i += 1) {
      const url = await app.evaluate(() => globalThis.opened.pop());
      if (url) return url;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error('the app opened nothing');
  };
  const finishInBrowser = async (title, button) => {
    await browser.goto(await openedLink());
    await browser.getByRole('heading', { name: title }).waitFor();
    assert.equal(browser.url(), `${site.origin}/app-link`, 'the request leaves the address bar');
    await browser.getByRole('button', { name: button }).click();
    await browser.getByRole('heading', { name: 'Go back to the Shield app' }).waitFor();
  };

  const page = await app.firstWindow();
  await page.goto('app://shield/signup');
  const username = `key${crypto.randomInt(1e6)}`;
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Confirm password').fill(PASSWORD);
  await page.getByRole('checkbox', { name: /18 or older/ }).check();
  await page.getByRole('button', { name: /create account/i }).click();
  await page.waitForURL('**/setup-2fa');
  const secret = await page.evaluate(() => JSON.parse(sessionStorage.getItem('signupData')).totp_secret);
  await page.getByLabel('Authenticator code').fill(totp(secret));
  await page.waitForURL('**/welcome');

  await page.getByRole('button', { name: 'Add a passkey' }).click();
  await page.getByText('Finish in your browser.').waitFor();
  await finishInBrowser(`Add a passkey to ${username}`, 'Add a passkey');
  await page.getByText('Passkey saved.').waitFor();

  // Signed out in the app; the browser never had a session of its own
  const isSignedIn = (where) => where.evaluate(() => fetch('/api/check-auth').then((r) => r.json()).then((r) => !!r.authenticated));
  await page.evaluate(() => fetch('/logout', { method: 'POST' }));
  assert.equal(await isSignedIn(page), false);
  await page.goto('app://shield/login');
  const useKey = page.getByRole('button', { name: 'Sign in with a passkey or security key' });

  // Cancelled in the app: the key still signs in the browser, but there is nobody to give the answer to. This is also
  // what an attacker's link does: their app waits on their computer, the answer goes to the one with the browser.
  await useKey.click();
  const link = await openedLink();
  await browser.goto(link);
  await browser.getByRole('heading', { name: 'Sign in to the Shield app' }).waitFor();
  await page.getByRole('button', { name: 'Cancel' }).click();
  await page.getByText('Finish in your browser.').waitFor({ state: 'detached' });
  await browser.getByRole('button', { name: 'Use a passkey or security key' }).click();
  await browser.waitForURL((url) => url.host !== site.host).catch(() => {});
  assert.doesNotMatch(browser.url(), /signature|credential/, 'nothing to copy from the address bar');
  assert.equal(await isSignedIn(page), false);

  await useKey.click();
  await finishInBrowser('Sign in to the Shield app', 'Use a passkey or security key');
  await page.waitForURL((url) => !url.pathname.startsWith('/login'));
  assert.equal(await isSignedIn(page), true, 'the app is signed in');
  await browser.goto(`${site.origin}/login`);
  assert.equal(await isSignedIn(browser), false, 'the browser isn’t');

  // Every other page of the website is still kept from posting to this computer
  const blocked = await browser.evaluate(() => new Promise((resolve) => {
    document.addEventListener('securitypolicyviolation', (event) => resolve(event.effectiveDirective));
    const form = document.body.appendChild(document.createElement('form'));
    Object.assign(form, { method: 'post', action: 'http://127.0.0.1:50000/x' }).submit();
    setTimeout(resolve, 3000, 'not blocked');
  }));
  assert.equal(blocked, 'form-action');
  console.log(`passkey e2e ok: ${username} added a passkey from the app and signed in with it through the browser; only the app `
    + 'got a session; a cancelled request signs in nobody and leaves nothing in the address bar');
} finally {
  await Promise.allSettled([app.close(), chrome.close()]);
  website.closeAllConnections();
  website.close();
  rmSync(profile, { recursive: true, force: true });
}
