'use strict';
// The Keychain bridge's checks as plain functions (tested in test/keychain.test.mjs without Electron). The page
// (frontend/src/e2ee/localKey.js) asks the main process to seal and open its local data key with the OS keychain
// (Electron's safeStorage). Only the app's own top frame may ask, only for small base64 values, and every failure is
// null, never an error with details.
const routing = require('./routing');

const MAX_INPUT_CHARS = 4096;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

const validInput = (value) => typeof value === 'string' && value.length > 0 && value.length <= MAX_INPUT_CHARS
  && BASE64.test(value);

/** The request comes from the top frame of our main window, showing app://shield. */
function trustedSender(event, window) {
  if (!window || event?.sender !== window.webContents) return false;
  const frame = event.senderFrame;
  if (!frame || frame !== window.webContents.mainFrame) return false;
  try {
    return routing.isAppUrl(new URL(frame.url));
  } catch {
    return false;
  }
}

/** base64 → the keychain-sealed bytes as base64, or null. */
function seal(storage, value) {
  if (!validInput(value) || !storage.isEncryptionAvailable()) return null;
  try {
    return storage.encryptString(value).toString('base64');
  } catch {
    return null;
  }
}

/** A sealed value from seal() → the original base64, or null. */
function open(storage, sealed) {
  if (!validInput(sealed) || !storage.isEncryptionAvailable()) return null;
  try {
    const value = storage.decryptString(Buffer.from(sealed, 'base64'));
    return validInput(value) ? value : null;
  } catch {
    return null;
  }
}

module.exports = { MAX_INPUT_CHARS, validInput, trustedSender, seal, open };
