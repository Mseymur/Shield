# Shield: Encrypted Messaging

A chat app with end-to-end encrypted chats (MLS, RFC 9420), mandatory two-factor authentication, and a React
frontend on a Flask + PostgreSQL backend.

## How messages are protected

**New chats are end-to-end encrypted.** Group keys exist only on members' devices. The server stores and
relays ciphertext it cannot decrypt.

- **Protocol**: MLS (RFC 9420), via [`ts-mls`](https://github.com/LukaJCB/ts-mls) 2.0.0, cipher suite
  `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`. The version is pinned exactly. `frontend/src/e2ee/mls.js` adds
  Shield's own checks on top; re-check both before upgrading (see `docs/security/ts-mls-review.md`).
- **Joining needs a member's approval**: an invite code only queues a request. A member's device must add
  the newcomer, so the server alone can never put anyone into a group.
- **Two kinds of chat**, fixed at creation. In a **group**, someone new joins only after every member approves:
  each member's device signs its approval of the exact key package being added, the adder puts every signature
  in the commit's authenticated data, and every device verifies them against the members' keys it already holds,
  so neither the server nor any one member can let someone in. In a **community**, only the owner adds and removes
  people; the kind is part of the signed MLS group id, so members' devices refuse anyone else's adds. A member's
  own new device needs no vote. Each addition shows in the chat with who approved.
- **Members' clients enforce the rules the server can't check**: only the owner may remove others, and
  every message has an authenticated sender.
- **Removed, departed, deleted or revoked members are locked out** of everything sent afterwards. The owner's
  device reconciles the encryption group against the roster while the chat is open, and at most every five minutes
  when something new arrives in one that isn't.
- **Keys refresh weekly** on every device (an empty MLS commit), so a stolen key stops being useful
  (post-compromise security).
- **Verification**: each member shows a safety number. Mark it verified after comparing in person; Shield pins
  that contact's device keys and warns loudly, in the member list and the chat, if a key you didn't verify
  appears.
- **Membership changes are visible in the conversation** ("bob signed in on a new device"). These events
  come from the encryption group itself, never from message text, and look nothing like message bubbles.
- **No silent downgrade**: a browser that holds a chat's keys never sends plaintext there, whatever the server
  claims about the chat.
- **Device identity**: the server signs a certificate for each device's signing key. Clients pin the server's
  certificate key on first use and refuse to continue if it changes. Lost or stolen browsers can be revoked
  under Account → Devices; that also signs out every other session.

- **Disappearing messages** (Off / 24 hours / 7 days / 90 days, any member can change it): the setting travels
  inside the encrypted group, never as a server flag. Every message carries its own lifetime, counted from the
  earlier of the server's timestamp and the reader's clock, so a server can't make one live longer. Devices
  erase expired messages themselves, and the server drops its ciphertext on schedule too.
- **Delete for everyone** leaves "This message was deleted": an encrypted instruction members' devices accept
  only from the author or the chat owner, plus removal of the server copy. **Delete for me** stays local.
- **Deleting an account erases the person from every chat**, as if they had never been there: their
  ciphertext goes from the server, and members' devices delete their messages and every line naming them.
  Chats they owned are deleted for everyone, and members' devices forget them too. Copies someone already
  made (screenshots, a modified app) are beyond any service's reach.
- **Scam cautions**: incoming messages asking for codes, passwords, keys, gift cards or crypto, or claiming to
  be Shield, get a warning. The check runs on decrypted text in the browser; nothing is sent anywhere.

- **Notifications** (off until turned on, per device) say "New message", never who or what. The device looks for
  messages itself while Shield is open in the background, so no push service learns when someone gets one; with Shield
  closed or locked there are none.
- **Chat names are end-to-end encrypted**: the creator's device encrypts the name (AES-256-GCM) under a random
  per-chat key. The key travels in the join code after a dot (`12-AbCdEf….<key>`), and the app sends the server
  only the part before it; members' new devices receive the key inside the encrypted group. Every device checks
  names itself (hidden or direction-changing characters, lookalike letters, names imitating Shield) and warns, so
  a modified app can't slip a deceptive name past anyone.

**What the server still learns**: who is in which chat, who sent each message and when, their size, and IP
networks (sign-in history keeps the IPv4 /24 or IPv6 /48 and the country, never the full address or city,
for 30 days). Who sent which ciphertext is kept so a deleted account's
messages can be erased; members still learn the sender only from the MLS signature.

**Limits**:
- History lives only on your devices. A new browser starts empty and must be approved by a member.
- The web client trusts the JavaScript the server sends. See *Security considerations*.

**Older chats** created before E2EE use server-side encryption at rest: Fernet with per-chat keys wrapped by
`MASTER_KEY`. The server can read them. They are labelled "Server-encrypted" in the app and are **read-only**:
the server refuses new messages and new members for them, and every new chat is end-to-end encrypted.

## Account security

- Passwords: scrypt (Werkzeug default; older PBKDF2 hashes still verify).
- TOTP 2FA (RFC 6238): mandatory, single-use codes, secrets encrypted at rest.
- Sessions: recorded server-side, so logout, password changes and device revocation revoke them for real
  (a copied cookie stops working). They end 30 minutes after Shield last asked the server something (an open chat list
  or notifications keep asking), and after 30 days at most; auto-lock is what counts from the last input. Logout is POST-only.
- Login: per-account failure counting starts only once the password is correct (no lockout by strangers; the
  2FA code still can't be brute-forced), and unknown usernames take the same time as real ones.
- Usernames are unique regardless of case.
- One signed-in device at a time: signing in ends the account's other sessions, and the signed-out device is told
  why ("You signed in on another device"). Its encryption keys stay, so switching back needs no approval.
- Passkeys and security keys: platform passkeys (Touch ID, Face ID, Windows Hello) or a USB/NFC FIDO2 security
  key with a PIN ("Add a security key"). Both are phishing-resistant and need the device's own check (biometric
  or PIN). The desktop app uses the same ones: the key signs on the website's `/app-link` page in your browser, and
  the answer goes back to the app on the same computer (`desktop/handover.js`).
- Transparency: `GET /api/account/stored` returns every row tied to your account as stored, with secrets reduced
  to what they are (hash algorithm, "2FA enabled", key fingerprints; never session ids or full keys).
- Identicons: each person picks one of six dot patterns generated from their account id (`POST
  /api/account/pattern`, at most once a day). Clients note when someone's pattern changes. Patterns are for
  recognition only; safety numbers verify.
- App lock (Account → Privacy and safety): after 1–60 idle minutes the browser locks its session on the server.
  Until it is unlocked with a fresh authenticator code or one of the account's passkeys, every endpoint but
  check-auth, sign-out and unlocking answers 423, and the app shows only the lock screen. Five failed unlocks end
  the session.
- Optional erasure if you're away (1, 3, 6 or 12 months without opening Shield): housekeeping erases the account
  exactly as deleting it would.
- Blocking: someone a chat's owner blocked gets the same answer as for an invalid join code, and their join
  requests are hidden from whoever blocked them. They aren't told.
- Rate limits are stored in Postgres, so they hold across serverless instances. They cover login, 2FA, signup,
  joining, password changes, account deletion, blocking, safety settings, unlocking and all E2EE writes.
  Per-IP limits count a whole IPv6 /64, and signup and login also have per-network limits (an IPv4 /24, an
  IPv6 /48), so hopping between nearby addresses doesn't reset them.
- Floods: Vercel absorbs network-level DDoS. For an application-level flood, turn on Vercel Firewall's Attack
  Challenge Mode (Project → Firewall); the app's limits then only see what gets past it.
- CSRF: `SameSite=Lax` cookies, plus a `Sec-Fetch-Site`/`Origin` check on every state-changing request.
- Headers: strict CSP, HSTS and `frame-ancestors 'none'`. API responses send `Cache-Control: no-store`.

## Architecture

```
Chat.py           app wiring: config, security hooks, migrations, blueprints
auth.py           signup + TOTP, login, sessions, profile, password, account deletion
passkeys.py       WebAuthn passkeys: add/remove (needs a fresh TOTP code), phishing-resistant sign-in, unlock
safety.py         blocking, app-lock settings and unlock, erase-if-away setting
chats.py          chats, invites, membership; messages of legacy (server-encrypted) chats
e2ee.py           MLS delivery + authentication service (keys never reach the server)
pulse.py          the one small question an open Shield keeps asking: is there anything new?
security.py       rate limits, sessions, CSRF, headers, chat-access check
db.py             db(): the only way to get a connection (commit/rollback/close)
keys.py           MASTER_KEY handling
migrate.py        numbered SQL migrations (migrations/*.sql), run once each
frontend/src/e2ee MLS client: crypto (mls.js), sync engine (client.js), whom to trust (trust.js), IndexedDB store, API client
```

Realtime uses polling: one small request (`/api/pulse`) every 5 to 20 seconds says what changed, and only that is
loaded. Nothing is asked while the page is hidden, except once in a while for notifications. Socket.IO was removed
because it never worked on the serverless deployment.

## Getting started

Prerequisites: Python 3.12, Node 22, PostgreSQL 13+.

Copy `.env.example` to `.env` for the full list of settings. Contributions are welcome: see
[CONTRIBUTING.md](CONTRIBUTING.md), and report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

```bash
pip install -r requirements.txt
(cd frontend && npm install)
export DATABASE_URL=postgresql://localhost/shield SECRET_KEY=$(openssl rand -hex 32) \
       MASTER_KEY=$(python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
./start.sh        # Flask on :5002, React on :3000
```

### Environment variables

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string. On Vercel, use the pooled URL. |
| `SECRET_KEY` | Signs session cookies. |
| `MASTER_KEY` | Fernet key. It wraps legacy chat keys and TOTP secrets, and it seeds the E2EE device-certificate key. **Rotating it forces every device to enrol again and breaks existing E2EE groups.** |
| `ALLOWED_ORIGINS` | Optional, comma-separated. Extra origins allowed to make state-changing requests, such as a native app shell. |
| `GEOIP_DB` | Optional path to a GeoLite2 database, used to show login locations. |
| `CRON_SECRET` | Long random string (`openssl rand -hex 32`). Vercel Cron sends it to `/api/internal/housekeeping` daily, which erases expired disappearing messages and other timed data. Without it that endpoint answers 503 and cleanup only happens on cold starts. |
| `KEEP_DEVICE_CHATS` | Only when putting back a database backup: set to `1` first, so devices don't erase chats the restored server no longer knows. See `VERCEL_DEPLOYMENT.md`, section 5. |
| `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGIN` | Optional. Turn on passkey sign-in: the site's host name (`shield.example`) and origin (`https://shield.example`). Taken only from the environment, never from the request, so a phishing host can't claim them. Changing the host name invalidates existing passkeys. Locally: `localhost` and `http://localhost:3000`. |

### Database migrations

Migrations are numbered SQL files in `migrations/`, and `schema_migrations` records which have been applied.
Run `python migrate.py` at deploy time. The app also runs pending migrations on start-up, under a Postgres
advisory lock, so concurrent cold starts are safe; that costs one query when nothing is pending.

## Tests

```bash
pip install pytest
TEST_DATABASE_URL=postgresql://... pytest tests/      # wipes that database
TEST_DATABASE_URL=postgresql://... SHIELD_PYTHON=$(which python) node --test frontend/e2ee-tests/*.test.mjs
```

The Node suite runs real MLS cryptography, plus a three-user flow against a live Flask server. It checks that
no plaintext reaches the database. CI (`.github/workflows/ci.yml`) runs everything on each push, including
lint and the production build.

## Desktop apps

macOS and Windows apps bundle the web client, so the server can't change its code, and talk only to one pinned
server. See [desktop/README.md](desktop/README.md) for building, installing the unsigned apps, and the free Microsoft
Store route.

## Deployment

Vercel is the primary target (`vercel.json`): the React build is served statically and `wsgi.py` runs the API.
It is the only supported target: rate limiting and login history trust Vercel's `X-Real-IP`, which a client
cannot set there but can elsewhere.

## Security considerations

- **Web client trust**: the browser runs whatever JavaScript the server sends. The strict CSP blocks injected
  scripts, but a compromised server could still ship a key-stealing bundle. Signed or verified web bundles
  (WEBCAT/WAICT) are still experimental. The native app should bundle its own code to avoid this.
- **The MLS library is unaudited**: `ts-mls` has a single maintainer and no third-party audit. An internal
  review, with the status of each finding, is in `docs/security/ts-mls-review.md`. Commission an independent
  audit before relying on this for high-risk users.
- **A malicious member can interrupt a chat**: the server can't read commits, so it can't refuse a junk one, and
  every device then stops at the epoch before it. The chat's owner repairs it from the chat ("Repair chat"): the
  server takes the commit back with anything sent after it, for five minutes only the owner can change the group (time
  to remove whoever did it), and devices come back once the owner's next commit passes their usual checks, with a line
  in the chat saying so. What each device already had stays. Until the owner opens the chat it stays on hold, and
  repairing needs a device of theirs that was in it. An owner who does this can't be repaired around, only left. A
  device that had gone further than the owner's may have to leave and be invited again.
- **Blocking**: someone you blocked can still write in your direct chat. The server stores those messages for them
  alone and never delivers them, not even after you unblock them. Your friendship ends for both, as when you remove a
  friend, so they can tell that much. Timers and "delete for everyone" sent while blocked never arrive either.
- **A server that forgets a device** (or claims to) makes that browser enrol again. Its messages stay, and it rejoins its
  chats by itself. A server that says a chat is gone still makes devices erase that chat: that is how a deleted chat
  disappears. Before putting back a database backup, read `VERCEL_DEPLOYMENT.md`, section 5.
- **Lost responses**: if the network drops the server's reply to a sent message, the message is delivered to
  everyone else but may be missing from the sender's own local history (the sender can't decrypt its own
  ciphertext). Group changes are protected against this case.
- **Local data**: decrypted history and device keys sit in this browser's IndexedDB. Signing out keeps them
  (so the browser stays approved). Deleting the account or resetting the browser erases them.

## Running your own instance

Shield is free to self-host. A few files describe the official instance and should be changed for yours:

- `docs/legal/terms.md` and `docs/legal/privacy.md`: your Terms and Privacy Policy (they name the official
  hosting region and download location). Regenerate the in-app pages with `sh scripts/build-legal.sh` (needs pandoc),
  and bump `TERMS_VERSION` in `terms.py` with `frontend/src/pages/legal/version.js` so users accept them again.
- Desktop downloads: `RELEASES_URL` in `desktop/updates.js` (and its test), the download links in
  `frontend/src/pages/landing/markup.js`, and the `--repo` of the publish job in `.github/workflows/desktop.yml`.
  The desktop apps are pinned at build time to the server in the `SHIELD_SERVER_URL` repository variable.
- `client_policy.py`: the latest and minimum desktop versions your server accepts.
- `vercel.json`: the deployment region.

## License

[MIT](LICENSE). Third-party components and their licences are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
