'use strict';
// The desktop app's security boundary as plain functions (tested in test/routing.test.mjs without Electron).
// The renderer only ever talks to app://shield; main.js forwards a fixed set of paths to the one pinned server.
const path = require('node:path');

const APP_ORIGIN = 'app://shield';
const PROXIED = /^\/(?:api\/.+|login|signup|logout)$/;
const UNSAFE_PATH = /\/\/|\\|%(?:2e|2f|5c|25)|(?:^|\/)\.\.?(?:\/|$)/i; // doubled or encoded slashes, dot segments
const FORWARDED_REQUEST_HEADERS = ['content-type', 'accept', 'x-requested-with', 'if-none-match'];
const RETURNED_RESPONSE_HEADERS = ['content-type', 'cache-control', 'retry-after', 'etag'];
const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);
// The computer locking or sleeping locks the session too. Not macOS "resign active": that fires on every app switch.
const LOCK_EVENTS = ['lock-screen', 'suspend'];
const MAX_BODY_BYTES = 2 * 1024 * 1024; // the server's largest limit (MLS commits); it enforces tighter ones itself

const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.txt': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.jpg': 'image/jpeg', '.webp': 'image/webp',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf', '.wasm': 'application/wasm',
};

const isProxiedPath = (pathname) => PROXIED.test(pathname);
// Not url.origin: Node's URL reports "null" as the origin of any custom scheme
const isAppUrl = (url) => url.protocol === 'app:' && url.host === 'shield' && !url.username && !url.password;
const METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE']); // what Shield's API uses (test/routing.test.mjs checks)
const methodAllowed = (method) => METHODS.has(method);
const hasBody = (method) => method === 'POST' || method === 'PUT';
const bodyTooLarge = (bytes) => bytes > MAX_BODY_BYTES;

/** The server URL for an app:// request, or null when the path isn't one the server may receive. */
function proxyTarget(serverOrigin, url) {
  if (!isProxiedPath(url.pathname) || UNSAFE_PATH.test(url.pathname)) return null;
  const target = new URL(url.pathname + url.search, serverOrigin);
  return target.origin === serverOrigin ? target.href : null;
}

/** The request that locks this session on the server; the page learns of it from its next request's 423. */
const lockRequest = (serverOrigin) => ({ url: new URL('/api/safety/lock', serverOrigin).href, method: 'POST' });

/** Allowlist, not denylist: cookies, Origin, Host, forwarding and auth headers from the renderer never pass. */
function forwardHeaders(headers) {
  const out = {};
  for (const name of FORWARDED_REQUEST_HEADERS) {
    if (headers.has(name)) out[name] = headers.get(name);
  }
  return out;
}

/** Server response headers the renderer may see: never Set-Cookie (cookies live in the main process) or CORS. */
function responseHeaders(raw) {
  const out = {};
  for (const name of RETURNED_RESPONSE_HEADERS) {
    const value = raw[name];
    if (value !== undefined) out[name] = Array.isArray(value) ? value.join(', ') : String(value);
  }
  return out;
}

/** Only the app's own page may use app://; any other initiator (which shouldn't exist) is refused. */
function fromApp(headers) {
  const origin = headers.get('origin');
  if (origin !== null && origin !== APP_ORIGIN) return false;
  return !['cross-site', 'same-site'].includes(headers.get('sec-fetch-site'));
}

/** The pinned server origin. Builds require https; development may also use http on this machine only. */
function validateServerUrl(raw, isPackaged) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`Shield server URL is not a URL: ${JSON.stringify(raw)}`);
  }
  const local = url.protocol === 'http:' && LOCAL_HOSTS.has(url.hostname) && !isPackaged;
  if ((url.protocol !== 'https:' && !local) || url.username || url.password || url.pathname !== '/' || url.search
      || url.hash) {
    throw new Error(`Shield server URL must be an https origin with nothing after it, got ${JSON.stringify(raw)}`);
  }
  return url.origin;
}

function isSafeExternal(raw) {
  try {
    const url = new URL(raw);
    return url.protocol === 'https:' && !url.username && !url.password;
  } catch {
    return false;
  }
}

/** The window only ever shows our own pages: never a blob:, data: or remote page (main.js stayInApp). */
const mayNavigate = (raw) => typeof raw === 'string' && raw.startsWith(`${APP_ORIGIN}/`);

// A file the page saves is an <a download> over a blob: URL it made itself; nothing else downloads
const OWN_BLOB = /^blob:app:\/\/shield\/[0-9a-f-]+$/i;
const downloadAllowed = (raw) => typeof raw === 'string' && OWN_BLOB.test(raw);

const MAX_NAME = 200;
// eslint-disable-next-line no-control-regex -- removing control characters is the point
const UNSAFE_NAME_CHARS = /[\u0000-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
/** The name the save dialog suggests: the last path part, with no control or direction characters, not hidden. */
function downloadName(raw) {
  const base = String(raw ?? '').replace(UNSAFE_NAME_CHARS, '').split(/[\\/]/).pop().replace(/^\.+/, '').trim();
  return base.slice(-MAX_NAME) || 'download';
}

/** Defence behind the CSP: what a page may load. DevTools' own pages only where DevTools exist (development). */
function pageMayLoad(raw, isPackaged) {
  return raw.startsWith(`${APP_ORIGIN}/`) || (!isPackaged && raw.startsWith('devtools://'));
}

/** The confirmation shown before a link leaves the app, or null when it may not leave at all. Shows the host as
 * the URL parser returns it (punycode for international names), so a lookalike can't pass as the real site. */
function externalLinkPrompt(raw) {
  if (!isSafeExternal(raw)) return null;
  const url = new URL(raw);
  return {
    type: 'warning', message: 'Open this link in your browser?', buttons: ['Cancel', 'Open'], defaultId: 0, cancelId: 0,
    detail: `${url.hostname}\n\n${url.href}\n\nOnly open links from people you trust. Shield never asks for your `
      + 'password or code through a link.',
  };
}

/** File inside the bundle for an app:// path (the SPA shell for page routes), or null if it would escape it. */
function resolveStatic(root, pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes('\\') || decoded.includes('\0') || decoded.split('/').some((part) => part === '..')) return null;
  const file = path.join(root, decoded);
  if (file !== root && !file.startsWith(root + path.sep)) return null;
  return path.extname(decoded) ? file : path.join(root, 'index.html');
}

const contentType = (file) => CONTENT_TYPES[path.extname(file).toLowerCase()] || 'application/octet-stream';

module.exports = {
  APP_ORIGIN, LOCK_EVENTS, MAX_BODY_BYTES, isAppUrl, lockRequest, isProxiedPath, methodAllowed, hasBody, bodyTooLarge, proxyTarget, forwardHeaders, responseHeaders,
  fromApp, validateServerUrl, isSafeExternal, pageMayLoad, mayNavigate, downloadAllowed, downloadName, externalLinkPrompt, resolveStatic, contentType,
};
