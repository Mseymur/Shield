// Shared harness for tests that run the real E2EE client against the real Flask server and Postgres.
// TEST_DATABASE_URL=postgresql://... SHIELD_PYTHON=/path/to/venv/python node --test frontend/e2ee-tests/
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHmac, randomBytes, randomInt } from 'node:crypto';
import { createServer } from 'node:net';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { KDF_FLOOR, accountKeyToB64, deriveKeys, newAccountKey, newSalt, sealAccountKey } from '../src/e2ee/accountKey.js';
import { createApi } from '../src/e2ee/api.js';
import { createE2EEClient } from '../src/e2ee/client.js';
import { TERMS_VERSION } from '../src/pages/legal/version.js';
import { importDataKey, newDataKeyBytes } from '../src/e2ee/sealing.js';
import { createMemoryStore, createSealedStore } from '../src/e2ee/store.js';

export const DB = process.env.TEST_DATABASE_URL;
const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

/** A port nothing uses, picked by the system: a random pick once landed on Postgres's own. */
export const freePort = () => new Promise((done, fail) => {
  const probe = createServer().once('error', fail).listen(0, '127.0.0.1', () => {
    const { port } = probe.address();
    probe.close(() => done(port));
  });
});
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
export const RUN = randomBytes(3).toString('hex'); // unique usernames so reruns don't need a DB reset

export function psql(sql) {
  return execFileSync('psql', [DB, '-tAc', sql], { encoding: 'utf8' }).trim();
}

export function totp(secretBase32, offsetSteps = 0) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...secretBase32.replace(/=+$/, '')].map((c) => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + offsetSteps));
  const mac = createHmac('sha1', key).update(counter).digest();
  const offset = mac[mac.length - 1] & 0xf;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1e6).padStart(6, '0');
}

// A browser: one cookie jar, its own IP (per-IP rate limits), its own E2EE store. accountSecret: as the app passes
// right after a password sign-in, so the device signs itself with the account key
export function browser({ accountSecret = () => null } = {}) {
  let cookie = '';
  const ip = `10.${randomInt(255)}.${randomInt(255)}.${randomInt(255)}`;
  const http = async (path, options = {}) => {
    const response = await fetch(BASE + path, { ...options, headers: { ...options.headers, cookie, 'X-Real-IP': ip } });
    const session = response.headers.getSetCookie().find((c) => c.startsWith('session='));
    if (session) cookie = session.split(';')[0];
    return response;
  };
  const form = (path, fields) => http(path, { method: 'POST', body: new URLSearchParams(fields) }).then((r) => r.json());
  // Sealed like the app's (localstore.test.mjs), so every live test runs on it. Exposed so a test can reopen the same
  // device with new options
  const e2eeStore = createSealedStore(createMemoryStore(), importDataKey(newDataKeyBytes()));
  return { http, form, e2eeStore, e2ee: createE2EEClient({ api: createApi(http), store: e2eeStore, accountSecret }) };
}

const PASSWORD = 'correct horse battery';

/** Signs up in browser b the way the app does: the password stays here (the server gets `auth`), and an account key,
 *  sealed for the server, signs the account's devices. Returns what later sign-ins need. */
export async function signUp(b, username, password = PASSWORD) {
  const salt = newSalt();
  const { auth, wrap } = await deriveKeys(password, salt, KDF_FLOOR, username);
  const signup = await b.form('/signup', { username, auth, salt, accept_terms: '1', terms_version: TERMS_VERSION });
  assert.ok(signup.totp_secret, JSON.stringify(signup));
  const verified = await b.form('/api/verify-2fa', { totp_code: totp(signup.totp_secret) });
  assert.ok(verified.success, JSON.stringify(verified));
  const accountKey = newAccountKey();
  const put = await b.http('/api/account/key', { method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ public_key: accountKeyToB64(accountKey.publicKey), sealed: await sealAccountKey(wrap, verified.user_id, accountKey.secretKey) }) });
  assert.equal(put.status, 200);
  return { username, password, auth, accountKey, userId: verified.user_id, secret: signup.totp_secret };
}

/** A device's accountSecret option for this account (what a password sign-in on it would open). */
export const secretOf = (account) => () => account.accountKey?.secretKey.slice() ?? null;

/** A new account, signed in with 2FA and an E2EE device signed by its account key. */
export async function user(name) {
  const account = {};
  const b = browser({ accountSecret: () => secretOf(account)() });
  Object.assign(account, await signUp(b, `${name}_${RUN}`));
  await b.e2ee.init();
  return { ...b, ...account };
}

/** Signs browser b in as account, as the app does after sign-up: `auth`, never the password. A real user waits for the
 *  next authenticator code; the test forgets the last one used instead. */
export async function logIn(b, account, offset = 1) {
  psql(`UPDATE users SET last_totp_step = NULL WHERE username = '${account.username}'`);
  const r = await b.form('/login', { username: account.username, auth: account.auth, totp_code: totp(account.secret, offset) });
  assert.ok(r.success, JSON.stringify(r));
}

const SERVER_START_MS = 60_000; // a busy CI machine starting several servers at once needs more than 10 seconds

/** Starts Flask on a free port; returns a function that stops it. */
export async function startServer() {
  const fernetKey = `${randomBytes(32).toString('base64url')}=`;
  const server = spawn(process.env.SHIELD_PYTHON || 'python3',
    ['-c', `import Chat; Chat.app.run(host='127.0.0.1', port=${PORT})`],
    { cwd: REPO, env: { ...process.env, DATABASE_URL: DB, SECRET_KEY: 'e2ee-test', MASTER_KEY: fernetKey, FLASK_ENV: 'development',
      TRUST_X_REAL_IP: '1' }, stdio: ['ignore', 'ignore', 'pipe'] });
  let log = '';
  server.stderr.on('data', (chunk) => { log = (log + chunk).slice(-4000); }); // read always, or a full pipe stops Flask
  const deadline = Date.now() + SERVER_START_MS;
  while (Date.now() < deadline && server.exitCode === null) {
    try {
      if ((await fetch(`${BASE}/api/e2ee/server-key`)).ok) return () => server.kill();
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  server.kill();
  throw new Error(`Flask did not start (exit code ${server.exitCode}):\n${log}`);
}
