# What Shield keeps on a device, encrypted at rest

Each device keeps the person's MLS signing key, every chat's group state, decrypted messages, key-package secrets,
pins, and the history-backup recovery key. Until desktop 1.0.6 these sat in IndexedDB in the clear: anyone who could
read the app's files (a copied disk, a Time Machine backup, another account on the Mac, malware running as the user)
could read them. Non-extractable WebCrypto keys didn't help: the browser writes their raw bytes into the same files.

## Sealing

- One random 256-bit **data key** per device and account. Every value is sealed with AES-256-GCM, a fresh random IV,
  and the record's place as additional data (`shield-local-v1|<store>|<key>`), so a sealed record moved to another
  chat, message or setting doesn't open (`frontend/src/e2ee/sealing.js`).
- The store underneath only ever holds sealed records (`createSealedStore` in `store.js`). Record keys stay readable,
  because IndexedDB needs them to find and order records: chat ids, message ids and setting names are visible, nothing
  else.
- In memory the data key is a non-extractable CryptoKey. While Shield is open, script on the page can use it; that is
  the web client trust the app already depends on.

## Password only (from desktop 1.0.10)

Every device keeps its data key with the password: a password sign-in locks the store at once (the key is at hand),
and a device set up before (Keychain or plain, 1.0.7–1.0.9) asks for the password once (`needsPasswordSetup`). The
Keychain and plain modes below remain only as what such a store converts from. The Authenticator code is no longer a
way to unlock: it couldn't lock anything (see below), and passkey unlock was removed for the same reason (a passkey
can't produce the key yet; phase 3 would need WebAuthn PRF, which the desktop app can't run).

## Where the data key is kept (`localKey.js`)

| Mode | Kept by | Opens | Protects against |
| --- | --- | --- | --- |
| `keychain` (Mac and Windows app, default) | macOS Keychain / Windows DPAPI, through a two-function bridge (`window.shieldKeychain`) | by itself | copied files, backups, other OS accounts, a removed disk |
| `password` (chosen in Settings) | a key derived from the account key, which only the password opens | after the password | all of the above, and someone at the unlocked computer |
| `plain` (a browser that has no keychain) | beside the store | by itself | nothing beyond today; Settings says so in amber |

- The password never wraps the data key directly: `HKDF(account key, "shield-local-key-v1|<user id>")` does. A
  password change re-seals the account key (account-keys.md), so the local key keeps opening with the new password.
- Switching modes makes a **new** data key and re-seals every record, so whatever opened the old one (a copied
  Keychain item, the old plain key) opens nothing written afterwards. A switch cut short finishes on the next open
  with both keys. A record that opens under neither key is already unreadable; it is dropped rather than blocking.
- **Tabs.** Opening and switching hold one Web Lock exclusively; every read and write holds it shared and first
  checks the key generation, so two tabs can't each make a key, and a tab that missed a switch refuses to write
  (`LOCAL_KEY_CHANGED`) and reopens. Tabs also tell each other over a BroadcastChannel.
- A store from before sealing is sealed in place on first open. Its history-backup key was a CryptoKey whose bytes
  can't be read, so it is dropped and the backup asks for a new recovery key.
- A data key that won't open (the Keychain refuses, say) is never replaced by a new one: that would lose everything.
  The app says so and offers to reset encryption on the device.

## Unlocking

- `password` mode: Shield opens locked on the device. One password entry derives `auth` and `wrap` once: `auth`
  unlocks the server session if it is locked (`/api/safety/unlock` with `auth`, accepted only by a session whose
  device chose the password, via `/api/safety/unlock-method`), and `wrap` opens the account key, which opens the data
  key. Five wrong tries end the session, as with codes (wrong passwords when choosing the password count too).
  A session that hasn't chosen the password yet (the device signed in again) answers "use your code this time"
  without counting a try, and the password then opens the local data.
- The password unlocks every session (one entry opens the session and the data). Auto-lock is on by default (5
  minutes) for new accounts; Shield always opens locked, since the data needs the password.
- The authenticator code can't encrypt anything: it isn't a secret the device can derive a key from. Settings says
  that next to it.

## Limits

- Someone who knows the password and has the computer gets in, as with any password. On a device that chose the
  password, the password alone also lifts the server lock, where otherwise it takes the code or a passkey: the
  person chose that trade (the password is what the data needs anyway), and it is per device.
- Someone who can **write** the app's files can delete or roll back records, and by deleting the key record make the
  next open treat the store as one from before sealing, accepting records they planted (a pinned key, say). Sealing
  is about reading; on a computer whose files others can write, nothing in the app's own folder is trustworthy.
- Converting an older store overwrites its records, but the browser's database files may keep the old plaintext
  until the browser compacts them. A disk copied right after the update can still hold it.
- Checked in Chrome (and so the desktop app's engine) with real IndexedDB and Web Locks; Safari not yet.
- Opening this store with a security key (WebAuthn PRF), passkey or Touch ID is not offered in the desktop app (signing
  in with one is, through the browser: `desktop/handover.js`): its page runs on app://,
  where Chromium refuses WebAuthn outright, and Touch ID would also need Apple signing. Running the ceremony in a
  second window on the https origin would mean trusting server-sent code with it, so the desktop app stays on the
  password and the Keychain. In a browser on https, a security key with PRF can come later.
