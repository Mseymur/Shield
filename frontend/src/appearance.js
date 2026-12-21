// Appearance preference: the theme (Null is the only style; an old 'quiet' choice falls back to it). Stored only in this browser.
// Applied from index.js before React renders. The CSP forbids inline scripts, so a non-default choice
// can show the default for one frame on first paint.

const STORAGE_KEY = 'shield-appearance';
export const BRANDS = ['null'];
export const THEMES = ['dark', 'light', 'system'];
export const DEFAULT_APPEARANCE = { brand: 'null', theme: 'dark' };

// Browser chrome colour per brand and resolved theme (mirrors --color-bg in styles/tokens.css).
const CHROME = {
  null: { dark: '#0A0A0A', light: '#FFFFFF' }
};

const listeners = new Set();

export function readAppearance() {
  try {
    const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
    return {
      brand: BRANDS.includes(stored.brand) ? stored.brand : DEFAULT_APPEARANCE.brand,
      theme: THEMES.includes(stored.theme) ? stored.theme : DEFAULT_APPEARANCE.theme
    };
  } catch {
    return DEFAULT_APPEARANCE; // private mode or blocked storage: use the default
  }
}

const resolvedTheme = (theme) => {
  if (theme !== 'system') return theme;
  return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
};

export function applyAppearance(appearance = readAppearance()) {
  const root = document.documentElement;
  root.dataset.brand = appearance.brand;
  root.dataset.theme = appearance.theme;
  const color = CHROME[appearance.brand][resolvedTheme(appearance.theme)];
  document.querySelectorAll('meta[name="theme-color"]').forEach((meta) => meta.setAttribute('content', color));
}

export function saveAppearance(next) {
  const appearance = { ...readAppearance(), ...next };
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(appearance));
  } catch {
    // Not persisted (private mode); still applies for this visit.
  }
  applyAppearance(appearance);
  listeners.forEach((listener) => listener(appearance));
  return appearance;
}

export function onAppearanceChange(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
