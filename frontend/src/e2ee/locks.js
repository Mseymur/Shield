// Web Locks serialize tabs of the same browser; the fallback serializes calls within one JS context (Node tests).
export function makeLocks() {
  if (typeof navigator !== 'undefined' && navigator.locks) {
    return (name, work) => navigator.locks.request(name, work);
  }
  const tails = new Map();
  return (name, work) => {
    const run = (tails.get(name) ?? Promise.resolve()).then(work, work);
    tails.set(name, run.catch(() => {}));
    return run;
  };
}
