// Fail CI when any package that ships to users' browsers has a known advisory (moderate or worse).
// Build-only tooling (Vite, Vitest, ESLint and their trees) is reported but does not fail the build: it never reaches users.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const BUILD_ONLY = new Set(['patch-package']);
const FAILING = new Set(['moderate', 'high', 'critical']);

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const lock = JSON.parse(readFileSync('package-lock.json', 'utf8')).packages;

// Walk the dependency closure of every runtime root, following npm's node_modules resolution
function closure(roots) {
  const seen = new Set();
  const visit = (name, from) => {
    let dir = from;
    for (;;) {
      const path = `${dir ? `${dir}/` : ''}node_modules/${name}`;
      if (lock[path]) {
        if (seen.has(path)) return;
        seen.add(path);
        Object.keys({ ...lock[path].dependencies, ...lock[path].peerDependencies })
          .forEach((dep) => visit(dep, path));
        return;
      }
      if (!dir) return; // optional peer that isn't installed
      dir = dir.includes('node_modules/') ? dir.slice(0, dir.lastIndexOf('/node_modules/')) : '';
    }
  };
  roots.forEach((name) => visit(name, ''));
  return new Set([...seen].map((path) => path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length)));
}

const runtimeRoots = Object.keys(pkg.dependencies).filter((name) => !BUILD_ONLY.has(name));
const shipped = closure(runtimeRoots);

let report;
try {
  report = JSON.parse(execFileSync('npm', ['audit', '--json'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }));
} catch (error) {
  report = JSON.parse(error.stdout); // npm audit exits non-zero whenever anything is found
}

const vulnerable = Object.entries(report.vulnerabilities || {});
const blocking = vulnerable.filter(([name, v]) => shipped.has(name) && FAILING.has(v.severity));
const buildOnly = vulnerable.filter(([name]) => !shipped.has(name));

console.log(`Runtime packages audited: ${shipped.size}. Build-only advisories (not shipped): ${buildOnly.length}.`);
if (blocking.length) {
  blocking.forEach(([name, v]) => console.error(`SHIPPED ${v.severity}: ${name} -> ${(v.via || [])
    .map((x) => (typeof x === 'string' ? x : x.url)).join(', ')}`));
  process.exit(1);
}
console.log('No known advisories in code shipped to browsers.');
