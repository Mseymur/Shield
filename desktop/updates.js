'use strict';
// Update notices as plain functions (tested in test/updates.test.mjs without Electron). The server's
// /api/client-policy only names versions; this app decides what to show. Download always opens RELEASES_URL, never
// a URL or file from the server. The apps aren't code-signed, so there's no automatic install.

const RELEASES_URL = 'https://github.com/Mseymur/shield-releases/releases/latest';
const CHECK_INTERVAL_MS = 6 * 60 * 60 * 1000;
const VERSION = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;

/** [major, minor, patch] for a strict "1.2.3", else null. */
function parseVersion(text) {
  const match = typeof text === 'string' ? VERSION.exec(text) : null;
  return match ? match.slice(1).map(Number) : null;
}

function compareVersions(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] > b[i] ? 1 : -1;
  }
  return 0;
}

/** 'required' | 'available' | 'current'. A missing or malformed policy blocks nobody. */
function updateState(own, policy) {
  const mine = parseVersion(own);
  const minimum = parseVersion(policy?.desktop?.minimum);
  const latest = parseVersion(policy?.desktop?.latest);
  if (!mine) return 'current';
  if (minimum && compareVersions(mine, minimum) < 0) return 'required';
  if (latest && compareVersions(mine, latest) < 0) return 'available';
  return 'current';
}

/** Only called for 'available', so the version shown is one parseVersion accepted. */
const availablePrompt = (policy) => ({
  type: 'info',
  message: 'A new version of Shield is available',
  detail: `Version ${parseVersion(policy.desktop.latest).join('.')} is ready to download. Install it over this one; `
    + 'your settings stay.',
  buttons: ['Later', 'Download'],
  defaultId: 1,
  cancelId: 0,
});

const REQUIRED_PROMPT = Object.freeze({
  type: 'warning',
  message: 'This version of Shield is no longer safe to use. Update to continue.',
  detail: 'Download the new version, install it over this one, then open Shield again.',
  buttons: ['Quit', 'Download'],
  defaultId: 1,
  cancelId: 0,
});

module.exports = {
  RELEASES_URL, CHECK_INTERVAL_MS, parseVersion, compareVersions, updateState, availablePrompt, REQUIRED_PROMPT,
};
