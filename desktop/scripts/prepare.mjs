// Bake a build: pin the server URL, copy the web app's CSP from vercel.json (one policy for both), and bundle the
// built frontend and the app icon. `--dev` allows an http server on this machine for local runs.
//   SHIELD_SERVER_URL=https://shield.example node scripts/prepare.mjs
import { cp, readFile, rm, stat, writeFile, mkdir } from 'node:fs/promises';
import { createRequire } from 'node:module';

const { validateServerUrl } = createRequire(import.meta.url)('../routing.js');
const dev = process.argv.includes('--dev');
const desktop = new URL('../', import.meta.url);
const repo = new URL('../../', import.meta.url);

const serverUrl = validateServerUrl(process.env.SHIELD_SERVER_URL || (dev ? 'http://127.0.0.1:5002' : ''), !dev);

const vercel = JSON.parse(await readFile(new URL('vercel.json', repo), 'utf8'));
const csp = vercel.routes.map((route) => route.headers?.['Content-Security-Policy']).find(Boolean);
if (!csp || !/(?:^|;\s*)script-src 'self'(?:;|$)/.test(csp)) {
  throw new Error("vercel.json must carry the web app's CSP with script-src 'self' only");
}

const build = new URL('frontend/build/', repo);
await stat(new URL('index.html', build)).catch(() => {
  throw new Error('Build the frontend first: cd frontend && npm ci && npm run vercel-build');
});

await writeFile(new URL('build-config.json', desktop), `${JSON.stringify({ serverUrl, csp }, null, 2)}\n`);
await rm(new URL('web/', desktop), { recursive: true, force: true });
await cp(build, new URL('web/', desktop), { recursive: true });
await mkdir(new URL('resources/', desktop), { recursive: true });
await cp(new URL('frontend/public/shield-logo-512.png', repo), new URL('resources/icon.png', desktop));
console.log(`Prepared Shield desktop for ${serverUrl}${dev ? ' (development)' : ''}`);
