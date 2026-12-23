// End-to-end: drives the real desktop app against a running Shield server, through signup, 2FA, an encrypted chat
// and a message. Proves the privileged scheme, the main-process proxy, the cookie jar, CSRF and WebCrypto/MLS work
// together, and that the page can't reach anything but app://.
//   (server running) SHIELD_SERVER_URL=http://127.0.0.1:5002 node scripts/prepare.mjs --dev && node test/e2e.mjs
import { _electron as electron } from 'playwright-core';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const desktop = fileURLToPath(new URL('..', import.meta.url));
const PASSWORD = 'correct horse battery';

function totp(secret, stepsAhead = 0) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...secret.replace(/=+$/, '')].map((c) => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + stepsAhead));
  const mac = crypto.createHmac('sha1', key).update(counter).digest();
  const offset = mac[mac.length - 1] & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

// A fresh profile per run, so no session or keys carry over from an earlier one
const profile = mkdtempSync(path.join(tmpdir(), 'shield-e2e-'));
const app = await electron.launch({ args: ['.', `--user-data-dir=${profile}`], cwd: desktop });
try {
  const page = await app.firstWindow();
  await page.waitForLoadState('domcontentloaded');
  assert.ok(page.url().startsWith('app://shield/'), page.url());

  // Sign-in's code step goes back to the first step (it once bounced straight back: React reused the button as the
  // first step's submit button mid-click). Needs a real engine: jsdom doesn't reproduce it.
  await page.waitForURL('**/login', { timeout: 10_000 }).catch(() => page.goto('app://shield/login'));
  await page.getByLabel('Username').fill('someone');
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('heading', { name: 'Enter your code' }).waitFor();
  await page.getByRole('button', { name: 'Use a different username or password' }).click();
  await page.getByRole('heading', { name: 'Sign in' }).waitFor({ timeout: 5_000 });

  await page.getByRole('link', { name: 'Create account' }).first().click();
  // The sign-in page, which also has a Username field, stays up until the sign-up page has loaded
  await page.getByRole('heading', { name: 'Create your account' }).waitFor();
  const username = `desk${crypto.randomInt(1e6)}`;
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Confirm password').fill(PASSWORD);
  await page.getByRole('checkbox', { name: /18 or older/ }).check(); // the Terms and Privacy Policy
  await page.getByRole('button', { name: /create account/i }).click();

  await page.waitForURL('**/setup-2fa');
  const secret = await page.evaluate(() => JSON.parse(sessionStorage.getItem('signupData')).totp_secret);
  await page.getByLabel('Authenticator code').fill(totp(secret)); // submits itself at six digits
  await page.waitForURL('**/welcome');
  // Passkeys can't run on app:// (Chromium refuses WebAuthn there), so the welcome tour never offers one
  await page.locator('h1').first().waitFor();
  assert.equal(await page.getByText(/passkey/i).count(), 0, 'no passkey step in the desktop app');

  await page.getByRole('link', { name: 'Skip' }).click(); // the welcome tour leads to the chat list
  await page.getByRole('button', { name: /new chat/i }).first().click();
  await page.getByLabel('Chat name').fill('Desktop test');
  await page.getByRole('button', { name: 'Create chat' }).click();
  await page.locator('.room-title', { hasText: 'Desktop test' }).waitFor({ timeout: 20_000 });

  await page.getByRole('textbox', { name: 'Message', exact: true }).fill('hello from the desktop app');
  await page.getByRole('button', { name: 'Send', exact: true }).click();
  await page.getByRole('log', { name: 'Messages' }).getByText('hello from the desktop app').waitFor({ timeout: 20_000 });

  // The link prompt is answered here (Cancel), so test runs never pop it up on the desktop
  await app.evaluate(({ dialog }) => {
    globalThis.linkPrompts = [];
    dialog.showMessageBox = async (_w, options) => {
      globalThis.linkPrompts.push(options.message);
      return { response: options.cancelId };
    };
  });
  const boundary = await page.evaluate(async () => {
    const outside = await fetch('https://example.org/').then(() => 'reached', () => 'blocked');
    return { cookie: document.cookie, outside, popup: window.open('https://example.org/') === null };
  });
  assert.deepEqual(boundary, { cookie: '', outside: 'blocked', popup: true });
  await page.waitForTimeout(300);
  assert.deepEqual(await app.evaluate(() => globalThis.linkPrompts), ['Open this link in your browser?']);

  // Screen security: on from the first frame; turning it off needs the native confirm (Cancel keeps it on).
  // Linux, where CI runs, has no window protection (Electron: macOS and Windows only): the setting is checked there,
  // and the window itself on the systems Shield ships for.
  const screen = await app.evaluate(async ({ BrowserWindow, Menu, dialog, app: electronApp }) => {
    const fs = process.getBuiltinModule('node:fs');
    const path = process.getBuiltinModule('node:path');
    const win = BrowserWindow.getAllWindows()[0];
    const item = Menu.getApplicationMenu().items.flatMap((m) => m.submenu?.items || [])
      .find((i) => i.label === 'Screen Security');
    const state = () => ({ checked: item.checked, protectedWindow: win.isContentProtected() });
    const answers = [0, 1];
    const asked = [];
    dialog.showMessageBox = async (_w, options) => { asked.push(options.message); return { response: answers.shift() }; };
    const result = { initial: state() };
    const settle = () => new Promise((resolve) => setTimeout(resolve, 300));
    item.click(); await settle(); result.afterCancel = state();
    item.click(); await settle(); result.afterConfirm = state();
    result.saved = fs.readFileSync(path.join(electronApp.getPath('userData'), 'settings.json'), 'utf8');
    item.click(); await settle(); result.turnedBackOn = state(); // turning it on never asks
    result.asked = asked;
    return result;
  });
  const canProtect = process.platform !== 'linux';
  const on = { checked: true, protectedWindow: canProtect };
  assert.deepEqual(screen, {
    initial: on,
    afterCancel: on,
    afterConfirm: { checked: false, protectedWindow: false },
    saved: '{"screenSecurity":false}\n',
    turnedBackOn: on,
    asked: ['Turn off screen security?', 'Turn off screen security?'],
  });

  // Links leave the app only after a confirmation showing the real (punycode) host; Cancel opens nothing
  await app.evaluate(({ dialog, shell }) => {
    globalThis.prompts = [];
    globalThis.opened = [];
    dialog.showMessageBox = async (_window, options) => {
      globalThis.prompts.push(options);
      return { response: globalThis.prompts.length === 1 ? options.cancelId : 1 };
    };
    shell.openExternal = async (url) => { globalThis.opened.push(url); };
  });
  const lookalike = `https://${String.fromCodePoint(0x0430)}pple.com/login`;
  for (let i = 0; i < 2; i += 1) await page.evaluate((url) => window.open(url), lookalike);
  await page.waitForTimeout(500);
  const links = await app.evaluate(() => ({ prompts: globalThis.prompts, opened: globalThis.opened }));
  assert.equal(links.prompts.length, 2);
  assert.ok(links.prompts[0].detail.startsWith('xn--pple-43d.com'), links.prompts[0].detail);
  assert.deepEqual(links.opened, ['https://xn--pple-43d.com/login']); // only after Open, and as punycode
  assert.ok(page.url().startsWith('app://shield/'), page.url());

  // The computer locking locks the session: the page finds out from its next request (423) and shows the lock
  // screen, which takes the password only (no code, no passkey); one entry opens everything
  await app.evaluate(({ powerMonitor }) => powerMonitor.emit('lock-screen'));
  await page.getByRole('heading', { name: 'Shield is locked' }).waitFor({ timeout: 20_000 });
  assert.equal(await page.getByLabel('Authenticator code').count(), 0, 'the password only');
  await page.locator('#unlock-password, #local-unlock-password').first().fill(PASSWORD);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await page.getByRole('heading', { name: 'Shield is locked' }).waitFor({ state: 'detached', timeout: 20_000 });
  await page.locator('.room-title', { hasText: 'Desktop test' }).waitFor({ timeout: 20_000 });

  // A reload drops the key (kept only in memory): a fresh sign-up's device locks with the password, never the
  // one-time setup screen, and the password brings back what this device holds
  await page.reload();
  await page.getByRole('heading', { name: 'Shield is locked' }).waitFor({ timeout: 20_000 });
  assert.equal(await page.locator('#setup-password').count(), 0, 'no setup screen after a sign-up');
  await page.locator('#unlock-password, #local-unlock-password').first().fill(PASSWORD);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await page.getByRole('log', { name: 'Messages' }).getByText('hello from the desktop app').waitFor({ timeout: 30_000 });
  console.log(`e2e ok: sign-in's code step goes back; no passkey step; ${username} signed up with 2FA, created an encrypted chat and sent a message; `
    + 'session cookie never visible to the page; outside requests and pop-ups blocked; links confirmed first; '
    + 'screen security on by default and only turned off after confirmation; OS lock locks the session and the password unlocks it; '
    + 'a reload locks with the password (no setup) and the password brings the message back');
} finally {
  await app.close();
  rmSync(profile, { recursive: true, force: true });
}
