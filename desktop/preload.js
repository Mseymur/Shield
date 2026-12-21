'use strict';
// The page's one way into the main process: seal and open the local store's key with the OS keychain
// (frontend/src/e2ee/localKey.js). Runs sandboxed with context isolation; nothing else is exposed, and main.js checks
// every call (keychain.js).
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('shieldKeychain', Object.freeze({
  seal: (value) => ipcRenderer.invoke('shield-keychain:seal', value),
  open: (sealed) => ipcRenderer.invoke('shield-keychain:open', sealed),
}));
