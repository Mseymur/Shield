// Whether this page should offer or require a reload, from GET /api/client-policy. Plain functions so they're tested
// in Node (e2ee-tests/updateCheck.test.mjs).

/** 'required' | 'available' | null. running: this bundle's build id; '' (local runs, the desktop app) means never. */
export function webUpdate(running, policy) {
  const deployed = policy?.web?.build;
  if (!running || typeof deployed !== 'string' || !deployed || deployed === running) return null;
  return policy.web.reload_required === true ? 'required' : 'available';
}
