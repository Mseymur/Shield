'use strict';
// The page's only ways into the main process: seal and open the local store's key with the OS keychain
// (frontend/src/e2ee/localKey.js), and ask for a passkey in the browser (frontend/src/passkeys.js, handover.js). Runs
// sandboxed with context isolation; nothing else is exposed, and main.js checks every call (keychain.js).
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('shieldKeychain', Object.freeze({
  seal: (value) => ipcRenderer.invoke('shield-keychain:seal', value),
  open: (sealed) => ipcRenderer.invoke('shield-keychain:open', sealed),
}));

contextBridge.exposeInMainWorld('shieldPasskey', Object.freeze({
  ask: (kind, options) => ipcRenderer.invoke('shield-passkey:ask', kind, options),
  cancel: () => ipcRenderer.invoke('shield-passkey:cancel'),
}));
