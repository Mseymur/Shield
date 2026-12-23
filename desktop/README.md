# Shield desktop (macOS and Windows)

The desktop app is the Shield web client packaged with Electron. It makes the web client **more** trustworthy, not
less:

- **The client is bundled inside the app.** The server can never send it new code. In a browser, a compromised server
  could serve malicious JavaScript; here it can't. The app never loads a remote page.
- **It talks to one server only.** That server is pinned at build time (`SHIELD_SERVER_URL`, https only). The page
  itself can reach nothing but `app://shield`; the app's main process forwards a fixed set of paths (`/api/…`,
  `/login`, `/signup`, `/logout`) to the server.
- **Your session cookie never reaches the page.** It lives in Electron's cookie jar, which is encrypted with the
  macOS Keychain or Windows DPAPI.
- **Messages stay end-to-end encrypted.** Your keys and history live in the app's own profile, just as they do in
  your browser profile.

- **Screen security is on by default.** Screenshots, screen recordings and screen sharing show a blank Shield
  window. You can turn it off under **Shield ▸ Screen Security** (macOS) or **File ▸ Screen Security** (Windows),
  after a confirmation. The web page has no way to change this setting. It can't stop someone photographing the
  screen with a phone.
- **Links ask first.** Opening a link from a chat shows its real address (international lookalike names appear in
  their `xn--` form) before anything opens in your browser. Shield never asks for your password or code through a link.

**Passkeys and security keys** need a real web address, so that one step opens Shield's website in your browser. Your
key signs there, and the answer goes straight back to the app on the same computer. Only continue on that page if you
just started it in the app.

## Installing (the apps are not code-signed yet)

Shield doesn't pay for Apple or Windows signing certificates, so your computer shows a warning the first time you open
a new version. Download the app only from Shield's own release page.

**macOS 15 (Sequoia) and later:**

1. Open the `.dmg` and drag Shield into Applications.
2. Open Shield. macOS says it can't verify the developer; click **Done**.
3. Open **System Settings → Privacy & Security**, scroll to the bottom, and click **Open Anyway** next to "Shield was
   blocked". Confirm with your password. You only do this once per version.

   *Terminal alternative:* `xattr -dr com.apple.quarantine /Applications/Shield.app`

Use the `arm64` file on Apple silicon (M-series) Macs and `x64` on Intel Macs.

**Windows 10 and 11:**

1. Run the `Shield Setup` installer.
2. If SmartScreen says "Windows protected your PC", click **More info → Run anyway**.

The Microsoft Store version has no warning at all, because Microsoft signs Store packages. See below.

## Building

```bash
cd frontend && npm ci && npm run vercel-build && cd ../desktop
npm ci
npm test            # the security rules (proxy paths, headers, URLs, static files)
npm run audit       # fails if the pinned Electron has a known advisory
SHIELD_SERVER_URL=https://your-shield.example npm run dist   # → dist/*.dmg or dist/*.exe
```

To run it locally against a dev server on `http://127.0.0.1:5002`, use `npm start`. Only builds that aren't packaged
accept http, and only to this machine.

**End-to-end test.** With a dev server running, this drives the real app through signup, 2FA, an encrypted chat and a
message:

```bash
node scripts/prepare.mjs --dev && node test/e2e.mjs
```

CI runs it on every push.

**Release builds.** `scripts/release.sh` builds the Mac apps (arm64, x64) and the Windows installer on a Mac. See below.

## Releasing

The apps live on releases: first on the tag's release in this repository, then on Mseymur/shield-releases, where people
download them. GitHub Actions only signs the Mac apps (the key is a secret there) and opens the Windows app once.

1. Set `version` in `desktop/package.json` to the new version, commit, and push the tag `desktop-v<version>`. The build
   stops if the two differ (update checks compare them). A pushed tag is never moved: use the next version.
2. `SHIELD_SERVER_URL=https://… scripts/release.sh build desktop-v<version>` builds from the pushed tag and puts the apps
   on its release. That starts the **Desktop apps** workflow. Once it's green,
   `scripts/release.sh publish desktop-v<version>` copies them to the downloads page with `SHA256SUMS.txt`.
3. Then set `DESKTOP_LATEST` in `client_policy.py` to the new version (`DESKTOP_MINIMUM` too when older apps must
   stop) and deploy.

**Rule: a server change that needs new app UI ships only with a desktop release that handles it.** New status codes,
gates or sign-in steps (like the Terms screen's 428, or account keys) go out in the same push as a published desktop
release built from a commit that includes the UI, with `DESKTOP_MINIMUM` raised to it. Otherwise desktop apps meet
a server they can't talk to and show only generic errors (this happened with 1.0.3 and the Terms gate).

## Free signing options

| Platform | Free option | Result |
|---|---|---|
| Windows | **Microsoft Store.** Individual developer accounts are free (ID check). Register at Partner Center, reserve the name "Shield", then on Windows run `npx electron-builder --win appx --publish never` with `-c.appx.identityName=`, `-c.appx.publisher=` and `-c.appx.publisherDisplayName=` set from *Product identity*, and upload the `.appx`. | Microsoft signs it: no SmartScreen warning, and Store updates. |
| Windows | SignPath Foundation | Free only for open-source projects with an OSI license and a public repository, which Shield currently isn't. |
| macOS | None. Notarization requires the paid Apple Developer Program. | The app is ad-hoc signed (so Apple-silicon Macs run it), with the one-time "Open Anyway" step above. |

## Hardening in the build

- **Electron 44.13.3, pinned exactly.** CI fails on any known Electron advisory, and Dependabot proposes Electron
  security releases weekly.
- **Window:** `contextIsolation`, `sandbox`, `webSecurity` and no `nodeIntegration`. The only preload script
  (`preload.js`) exposes `window.shieldKeychain` with two calls, seal and open, which main.js answers only for the
  app's own top frame and only for small base64 values (`keychain.js`), using the OS keychain (safeStorage).
- **No developer tools in released builds:**
  - DevTools are disabled.
  - The menu has no reload or inspect items.
  - The page may not load `devtools:` pages.

  Your keys stay out of reach of anyone at an unlocked computer. Development builds keep DevTools.
- **Lockdowns:**
  - Every pop-up, navigation and `<webview>` is blocked.
  - Only plain `https` links open, after you confirm them, and they open in your browser.
  - Every permission except "copy to clipboard" and notifications is refused. A notification only ever says
    "New message": it can show on a locked screen.
- **Passkeys (`handover.js`):**
  - The app asks the server for a challenge as usual. The website's `/app-link` page only has the key sign it, and
    posts the answer to a one-time address on this computer (`127.0.0.1`, random port and path, five minutes at most).
  - A link someone sends you gets them nothing on their computer: the answer goes to the one the browser runs on. If
    a program of theirs runs on yours, it could catch the answer to a request they started. So use your key on that
    page only if you just started it in the app. Phones are refused there.
  - The request is given out once, and a second fetch ends it. A malicious program running as you can still try to be
    faster than your browser; Shield can't protect a computer that runs one.
  - Your browser's history keeps the page's address, with the request in it. It's dead after use, but for adding a key
    it includes your username and your existing keys' ids.
  - The website may post to `127.0.0.1` from that one page only (`vercel.json`).
- **Page security policy:** the page gets the same CSP as the web app (copied from `vercel.json` at build time).
  Behind it, the page may load nothing but `app://shield`.
- **Fuses:**
  - Off: RunAsNode, `NODE_OPTIONS`, `--inspect` arguments, and extra file:// privileges.
  - On: ASAR integrity validation, load-only-from-ASAR, and cookie encryption.
- **No auto-update for now.** Install new versions from the release page.
