'use strict';
// Passkeys and security keys in the app. WebAuthn needs the website's real origin, so that one step happens in the
// person's own browser: the website's /app-link page asks the key to sign the challenge this app's session was given,
// and posts the answer back to a one-time address on this computer (127.0.0.1, RFC 8252). The app then sends it to
// the server itself. Nothing about the server changes, and:
//  - the answer only reaches the computer the browser runs on, so a link someone sends you gets them nothing, unless
//    a program of theirs already listens on that computer (then only not using the key helps: the page says so);
//  - it only fits the challenge in this app's own session, so it can't be used in another one;
//  - the request is given out once and must be fetched before it's answered; a second fetch ends it, so a program that
//    learns the address can at most race the browser;
//  - it's posted, never in an address, so there is nothing to copy from the address bar.
// The first address opened is ours too: it redirects to the website, which keeps the opened URL short (Windows stops
// at about 2000 characters) and the request out of other programs' process lists. Tested in test/handover.test.mjs.
const crypto = require('node:crypto');
const http = require('node:http');

const HOST = '127.0.0.1';
const LIMIT_MS = 5 * 60 * 1000; // as long as the server keeps the challenge (passkeys.py CHALLENGE_SECONDS)
const MAX_OPTIONS_CHARS = 16 * 1024;
const MAX_ANSWER_BYTES = 64 * 1024; // the server's limit too
const KINDS = new Set(['get', 'create']);
const FAILED = 'Couldn’t open your browser. Try again, or use your password.';
const INTERRUPTED = 'That was interrupted. Try again.';
const DONE = '<!doctype html><html lang="en"><meta charset="utf-8"><title>Shield</title>'
  + '<body style="font:16px system-ui;margin:20vh auto;max-width:24rem;padding:0 1rem;text-align:center">'
  + '<h1 style="font-size:1.4rem">Go back to the Shield app</h1><p>You can close this tab.</p>';
const HEADERS = {
  'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff', connection: 'close',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'",
};

const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);
function parseObject(text) {
  try {
    const value = JSON.parse(text);
    return isObject(value) ? value : null;
  } catch {
    return null;
  }
}

/** The options for the key as the server sent them, or null: this only bounds what the page may hand over. */
const validRequest = (kind, options) => (KINDS.has(kind) && typeof options === 'string'
  && options.length <= MAX_OPTIONS_CHARS ? parseObject(options) : null);

async function readBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_ANSWER_BYTES) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** ask() → { credential } | { cancelled } | { error }. One at a time: a new request cancels the one before. */
function createHandover({ serverOrigin, open, limitMs = LIMIT_MS }) {
  let cancel = () => {};

  async function ask(kind, rawOptions) {
    const options = validRequest(kind, rawOptions);
    if (!options) return { error: FAILED };
    cancel();
    const state = crypto.randomBytes(32).toString('base64url');
    const server = http.createServer();
    let isGiven = false;
    const answer = new Promise((resolve) => {
      const finish = (result) => { clearTimeout(timer); server.close(); resolve(result); };
      const timer = setTimeout(finish, limitMs, { cancelled: true });
      cancel = () => finish({ cancelled: true });
      server.on('error', () => finish({ error: FAILED }));
      server.on('request', async (request, response) => {
        const reply = (status, body = '', extra = {}) => response.writeHead(status, { ...HEADERS, ...extra }).end(body);
        const { port } = server.address() ?? {};
        // The address is the secret: a website that guesses at ports can neither read it nor end the request
        if (request.headers.host !== `${HOST}:${port}` || request.url !== `/${state}`) return reply(404);
        if (request.method === 'GET') {
          if (isGiven) { // someone else has the address too
            reply(410);
            return finish({ error: INTERRUPTED });
          }
          isGiven = true;
          const payload = Buffer.from(JSON.stringify({ port, state, kind, options })).toString('base64url');
          return reply(302, '', { location: `${serverOrigin}/app-link#${payload}` });
        }
        if (request.method !== 'POST' || !isGiven) return reply(405);
        const body = await readBody(request).catch(() => null);
        const credential = parseObject(new URLSearchParams(body ?? '').get('credential'));
        if (!credential) return reply(400);
        response.on('close', () => finish({ credential }));
        return reply(200, DONE, { 'content-type': 'text/html; charset=utf-8' });
      });
      server.listen(0, HOST, () => {
        Promise.resolve(open(`http://${HOST}:${server.address().port}/${state}`)).catch(() => finish({ error: FAILED }));
      });
    });
    return answer;
  }

  return { ask, cancel: () => cancel() };
}

module.exports = { createHandover, MAX_OPTIONS_CHARS };
