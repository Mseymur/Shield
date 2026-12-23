// Error codes the E2EE client throws, in a module of their own so the app can check them without loading the
// client (and its MLS library) until someone signs in.
export const SERVER_KEY_CHANGED = 'SERVER_KEY_CHANGED';
export const DEVICE_LIMIT = 'DEVICE_LIMIT';
// The local store's key (localKey.js, docs/security/local-store.md)
export const LOCAL_KEY_UNAVAILABLE = 'LOCAL_KEY_UNAVAILABLE';
export const LOCAL_KEY_WRONG = 'LOCAL_KEY_WRONG';
export const VOTE_ENDED = 'VOTE_ENDED'; // the vote expired, or the group changed since it started
// The server's own codes on a 404. Anything between here and Shield can answer 404, so only these say something is gone
export const UNKNOWN_DEVICE = 'unknown_device';
export const NO_CHAT = 'no_chat';
export const NO_BACKUP = 'no_backup';
