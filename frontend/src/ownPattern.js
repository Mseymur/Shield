// Your own pattern variant, cached in this browser so your avatar in the header matches what others see.
// The server's value (GET /api/account/stored, POST /api/account/pattern) is the source of truth;
// this cache only saves a request on every page.
const key = (userId) => `shield-own-pattern:${userId}`;
const listeners = new Set();

export function readOwnPattern(userId) {
  try {
    const value = Number(localStorage.getItem(key(userId)));
    return Number.isInteger(value) && value >= 0 ? value : 0;
  } catch {
    return 0;
  }
}

export function saveOwnPattern(userId, variant) {
  try {
    localStorage.setItem(key(userId), String(variant));
  } catch {
    // Not persisted (private mode); still applies for this visit.
  }
  listeners.forEach((listener) => listener(variant));
}

export function onOwnPatternChange(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
