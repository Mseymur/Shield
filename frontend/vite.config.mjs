import { defineConfig, transformWithOxc } from 'vite';
import react from '@vitejs/plugin-react';

// Our components are .js files with JSX (as CRA allowed); Vite reads JSX only in .jsx, so these are compiled first
const jsxInJs = {
  name: 'shield:jsx-in-js',
  enforce: 'pre',
  transform(code, id) {
    if (!/\/src\/.*\.js$/.test(id) || id.includes('/node_modules/')) return null;
    return transformWithOxc(code, id, { lang: 'jsx', jsx: { runtime: 'automatic' } });
  },
};

const SERVER = 'http://127.0.0.1:5002';
// /login, /logout and /signup are both pages and server calls: a page load (Accept: text/html) stays with the app
const callsOnly = { target: SERVER, bypass: (req) => (req.headers.accept?.includes('text/html') ? req.url : undefined) };

export default defineConfig({
  plugins: [jsxInJs, react()],
  optimizeDeps: { rolldownOptions: { moduleTypes: { '.js': 'jsx' } } }, // the dev server's dependency scan, likewise
  build: {
    outDir: 'build', // the desktop app (desktop/scripts/prepare.mjs) and Vercel (distDir) read it from here
    assetsDir: 'static', // as under CRA: vercel.json's /static/ route and the desktop routing tests stay as they are
    sourcemap: false,
    // The polyfill is an inline <script>, which the CSP (script-src 'self') refuses
    modulePreload: { polyfill: false },
  },
  server: {
    host: '127.0.0.1',
    port: 3000, // as under CRA: start.sh, the README and the local passkey origin (http://localhost:3000)
    strictPort: true,
    proxy: { '/api': SERVER, '^/(login|logout|signup)$': callsOnly },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    include: ['src/**/*.test.js'], // e2ee-tests/ run under node --test
  },
});
