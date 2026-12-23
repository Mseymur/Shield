'use strict';
// Shield desktop: the web client is bundled in the app (the server can never ship code to it) and served from
// app://shield. The renderer only talks to app://; this process forwards API calls to the one pinned server,
// keeping the session cookie in its own encrypted jar. Security rules live in routing.js (unit-tested).
const {
  app, BrowserWindow, Menu, dialog, ipcMain, net, powerMonitor, protocol, safeStorage, session, shell,
} = require('electron');
const fs = require('node:fs/promises');
const path = require('node:path');
const routing = require('./routing');
const settings = require('./settings');
const updates = require('./updates');
const keychain = require('./keychain');
const { createHandover } = require('./handover');
const config = require('./build-config.json');

const WEB_ROOT = path.join(__dirname, 'web');
const REQUEST_TIMEOUT_MS = 30_000;
// "Copy join code", and "New message" once turned on in Account (frontend/src/notify.js); everything else is refused
const PERMISSIONS = new Set(['clipboard-sanitized-write', 'notifications']);
const APP_ID = 'app.shield.desktop'; // package.json's appId: Windows shows notifications only for the shortcut's id

protocol.registerSchemesAsPrivileged([
  { scheme: 'app', privileges: { standard: true, secure: true, supportFetchAPI: true } },
]);
app.enableSandbox();
if (process.platform === 'win32') app.setAppUserModelId(APP_ID);

let serverOrigin;
try {
  serverOrigin = routing.validateServerUrl(config.serverUrl, app.isPackaged);
} catch (error) {
  app.whenReady().then(() => {
    dialog.showErrorBox('Shield can’t start', error.message);
    app.quit();
  });
}

const refuse = (status, message) => new Response(JSON.stringify({ error: message }), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});

function forward(target, method, headers, body) {
  return new Promise((resolve) => {
    const request = net.request({
      url: target, method, session: session.defaultSession, useSessionCookies: true,
      origin: serverOrigin, redirect: 'manual', // the server never redirects API calls; anything else is refused
    });
    Object.entries(headers).forEach(([name, value]) => request.setHeader(name, value));
    request.setHeader('X-Shield-Client', `desktop/${app.getVersion()}`); // the server refuses versions no longer safe
    const timer = setTimeout(() => { request.abort(); resolve(refuse(504, 'Shield’s server didn’t answer in time.')); },
      REQUEST_TIMEOUT_MS);
    const done = (response) => { clearTimeout(timer); resolve(response); };
    request.on('redirect', () => { request.abort(); done(refuse(502, 'Unexpected redirect from the server.')); });
    request.on('error', () => done(refuse(502, 'Couldn’t reach Shield’s server.')));
    request.on('response', (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => {
        const noBody = response.statusCode === 204 || response.statusCode === 304;
        done(new Response(noBody ? null : Buffer.concat(chunks), {
          status: response.statusCode, headers: routing.responseHeaders(response.headers),
        }));
      });
    });
    request.end(body);
  });
}

// Fire and forget: never delay sleep or the lock screen, and never tell the page (its next request gets 423)
function lockSession(reason) {
  const { url, method } = routing.lockRequest(serverOrigin);
  forward(url, method, {}, undefined).then(
    (response) => { if (!response.ok) console.error(`Locking on ${reason} failed: HTTP ${response.status}`); },
    (error) => console.error(`Locking on ${reason} failed:`, error),
  );
}

async function proxy(request, url) {
  if (!routing.methodAllowed(request.method)) return refuse(405, 'That request isn’t allowed.');
  const target = routing.proxyTarget(serverOrigin, url);
  if (!target) return refuse(400, 'That request isn’t allowed.');
  const body = routing.hasBody(request.method) ? Buffer.from(await request.arrayBuffer()) : undefined;
  if (body && routing.bodyTooLarge(body.length)) return refuse(413, 'That request is too large.');
  const response = await forward(target, request.method, routing.forwardHeaders(request.headers), body);
  if (response.status === 426) requireUpdate(); // this version is no longer accepted
  return response;
}

// Download opens the fixed releases page, never a URL from the server; Quit and Download both end this version
let updatePrompt = null; // the prompt on screen, or 'dismissed' once a new version was offered and put off
const ask = (prompt) => (mainWindow ? dialog.showMessageBox(mainWindow, prompt) : dialog.showMessageBox(prompt));
async function requireUpdate() {
  if (updatePrompt === 'required') return;
  updatePrompt = 'required';
  const { response } = await ask(updates.REQUIRED_PROMPT);
  if (response === 1) await shell.openExternal(updates.RELEASES_URL);
  app.quit();
}

async function offerUpdate(policy) {
  if (updatePrompt) return;
  updatePrompt = 'available';
  const { response } = await ask(updates.availablePrompt(policy));
  updatePrompt = 'dismissed';
  if (response === 1) shell.openExternal(updates.RELEASES_URL);
}

async function checkForUpdate() {
  const response = await forward(new URL('/api/client-policy', serverOrigin).href, 'GET', {}, undefined);
  const policy = response.ok ? await response.json().catch(() => null) : null;
  const state = updates.updateState(app.getVersion(), policy);
  if (state === 'required') requireUpdate();
  else if (state === 'available') offerUpdate(policy);
}

async function serveStatic(pathname) {
  const file = routing.resolveStatic(WEB_ROOT, pathname);
  if (!file) return new Response('Not found', { status: 404 });
  try {
    return new Response(await fs.readFile(file), {
      headers: {
        'content-type': routing.contentType(file), 'content-security-policy': config.csp,
        'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
        'cache-control': file.endsWith('index.html') ? 'no-cache' : 'max-age=31536000, immutable',
      },
    });
  } catch {
    return new Response('Not found', { status: 404 });
  }
}

async function handleApp(request) {
  const url = new URL(request.url);
  if (!routing.isAppUrl(url) || !routing.fromApp(request.headers)) return refuse(403, 'Not allowed.');
  return routing.isProxiedPath(url.pathname) ? proxy(request, url) : serveStatic(url.pathname);
}

// Files the page saves (<a download> over a blob: URL it made): only our own, from our window, always through the
// save dialog with a plain suggested name. Electron never opens a downloaded file by itself.
function allowOwnDownloads(ses) {
  ses.on('will-download', (event, item, contents) => {
    if (!mainWindow || contents !== mainWindow.webContents || !routing.downloadAllowed(item.getURL())) {
      event.preventDefault();
      return;
    }
    item.setSaveDialogOptions({
      title: 'Save file', defaultPath: path.join(app.getPath('downloads'), routing.downloadName(item.getFilename())),
    });
  });
}

function lockDownSession(ses) {
  ses.setUserAgent(`ShieldDesktop/${app.getVersion()} (${process.platform === 'darwin' ? 'macOS' : 'Windows'})`);
  ses.setPermissionRequestHandler((_contents, permission, callback) => callback(PERMISSIONS.has(permission)));
  ses.setPermissionCheckHandler((_contents, permission) => PERMISSIONS.has(permission));
  // Defence in depth behind the CSP: pages may load nothing but app:// (DevTools' pages in development only).
  // Requests this process makes for the proxy have no webContents and pass.
  ses.webRequest.onBeforeRequest((details, callback) => {
    const fromPage = details.webContentsId !== undefined;
    callback({ cancel: fromPage && !routing.pageMayLoad(details.url, app.isPackaged) });
  });
}

// A link in a chat is the classic phishing path: never open one without the user seeing the real host first
async function openOutside(url) {
  const prompt = routing.externalLinkPrompt(url);
  if (!prompt) return;
  const { response } = mainWindow ? await dialog.showMessageBox(mainWindow, prompt) : { response: prompt.cancelId };
  if (response === 1) shell.openExternal(url);
}

let current = { ...settings.DEFAULTS };
const settingsFile = () => path.join(app.getPath('userData'), 'settings.json');

async function loadSettings() {
  current = settings.parse(await fs.readFile(settingsFile(), 'utf8').catch(() => undefined));
}

async function saveSettings() {
  const temp = `${settingsFile()}.tmp`;
  await fs.writeFile(temp, settings.serialize(current));
  await fs.rename(temp, settingsFile()); // never a half-written file
}

const applyScreenSecurity = () => BrowserWindow.getAllWindows()
  .forEach((window) => window.setContentProtection(current.screenSecurity));

// The setting lives only in this native menu: the page has no way to read or change it, nor to prompt for it
async function toggleScreenSecurity(item) {
  if (!item.checked) {
    const { response } = await dialog.showMessageBox(mainWindow, settings.TURN_OFF_PROMPT);
    if (response !== 1) {
      item.checked = true;
      return;
    }
  }
  current = { ...current, screenSecurity: item.checked };
  applyScreenSecurity();
  await saveSettings();
}

// No DevTools or reload in packaged builds: the page's IndexedDB holds the user's MLS keys
function installMenu() {
  const screenSecurity = { label: 'Screen Security', type: 'checkbox', checked: current.screenSecurity,
    click: toggleScreenSecurity };
  const appMenu = process.platform === 'darwin'
    ? [{ role: 'appMenu', submenu: [{ role: 'about' }, { type: 'separator' }, screenSecurity, { type: 'separator' },
      { role: 'hide' }, { role: 'hideOthers' }, { role: 'unhide' }, { type: 'separator' }, { role: 'quit' }] }]
    : [{ label: 'File', submenu: [screenSecurity, { type: 'separator' }, { role: 'quit' }] }];
  const develop = app.isPackaged ? [] : [{ label: 'Develop', submenu: [{ role: 'reload' }, { role: 'toggleDevTools' }] }];
  const view = { label: 'View', submenu: [{ role: 'resetZoom' }, { role: 'zoomIn' }, { role: 'zoomOut' }] }; // text size
  Menu.setApplicationMenu(Menu.buildFromTemplate([...appMenu, { role: 'editMenu' }, view,
    { label: 'Window', submenu: [{ role: 'minimize' }, { role: 'close' }] }, ...develop]));
}

app.on('web-contents-created', (_event, contents) => {
  contents.setWindowOpenHandler(({ url }) => { openOutside(url); return { action: 'deny' }; });
  const stayInApp = (event, url) => {
    if (routing.mayNavigate(url)) return;
    event.preventDefault();
    openOutside(url);
  };
  contents.on('will-navigate', stayInApp);
  contents.on('will-redirect', stayInApp);
  contents.on('will-attach-webview', (event) => event.preventDefault());
});

let mainWindow = null;

// Passkeys and security keys: the one step done in the person's own browser (handover.js), only for our own page
function installPasskeyBridge() {
  const handover = createHandover({ serverOrigin, open: (url) => shell.openExternal(url) });
  ipcMain.handle('shield-passkey:ask', async (event, kind, options) => {
    if (!keychain.trustedSender(event, mainWindow)) return null;
    const result = await handover.ask(kind, options);
    if (result.credential && mainWindow) { // back from the browser
      if (mainWindow.isMinimized()) mainWindow.restore();
      app.focus({ steal: true });
      mainWindow.focus();
    }
    return result;
  });
  ipcMain.handle('shield-passkey:cancel', (event) => { if (keychain.trustedSender(event, mainWindow)) handover.cancel(); });
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1100, height: 760, minWidth: 360, minHeight: 520, show: false, title: 'Shield',
    webPreferences: {
      contextIsolation: true, sandbox: true, nodeIntegration: false, webSecurity: true, devTools: !app.isPackaged,
      preload: path.join(__dirname, 'preload.js'), // only window.shieldKeychain and window.shieldPasskey
    },
  });
  mainWindow.setContentProtection(current.screenSecurity); // before the first frame is shown
  mainWindow.once('ready-to-show', () => mainWindow.show());
  mainWindow.on('closed', () => { mainWindow = null; });
  mainWindow.loadURL(`${routing.APP_ORIGIN}/`);
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (!mainWindow) return;
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  });
  app.whenReady().then(async () => {
    if (!serverOrigin) return;
    lockDownSession(session.defaultSession);
    allowOwnDownloads(session.defaultSession);
    await loadSettings();
    installMenu();
    protocol.handle('app', handleApp);
    // The Keychain bridge (preload.js): only our window's app:// top frame, only small base64 values, null otherwise
    for (const [channel, operation] of [['shield-keychain:seal', keychain.seal], ['shield-keychain:open', keychain.open]]) {
      ipcMain.handle(channel, (event, value) => (keychain.trustedSender(event, mainWindow) ? operation(safeStorage, value) : null));
    }
    installPasskeyBridge();
    routing.LOCK_EVENTS.forEach((event) => powerMonitor.on(event, () => lockSession(event)));
    createWindow();
    app.on('activate', () => { // the Dock icon, or a notification
      if (!mainWindow) createWindow();
      else if (mainWindow.isMinimized()) mainWindow.restore();
    });
    checkForUpdate();
    setInterval(checkForUpdate, updates.CHECK_INTERVAL_MS);
  });
  app.on('window-all-closed', () => app.quit());
}
