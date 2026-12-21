// Fail when the pinned Electron (the browser engine users run) has any known advisory. Electron must be a
// devDependency for electron-builder, so `npm audit --omit=dev` would skip it; the rest is build-only tooling.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const SHIPPED = new Set(['electron']);
const pinned = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).devDependencies.electron;
if (!/^\d+\.\d+\.\d+$/.test(pinned)) throw new Error(`electron must be pinned to an exact version, got ${pinned}`);

let report;
try {
  // npm is npm.cmd on Windows, which Node only starts through a shell; the arguments are fixed, not user input
  report = JSON.parse(execFileSync('npm', ['audit', '--json'],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, shell: process.platform === 'win32' }));
} catch (error) {
  report = JSON.parse(error.stdout); // npm audit exits non-zero whenever it finds anything
}
const vulnerabilities = Object.values(report.vulnerabilities || {});
const shipped = vulnerabilities.filter((v) => SHIPPED.has(v.name));
const buildOnly = vulnerabilities.length - shipped.length;
console.log(`Electron ${pinned}: ${shipped.length ? 'ADVISORIES FOUND' : 'no known advisories'}. Build-only advisories: ${buildOnly}.`);
for (const v of shipped) console.error(`  ${v.name} ${v.severity}: ${v.via.map((x) => x.title || x).join('; ')}`);
process.exit(shipped.length ? 1 : 0);
