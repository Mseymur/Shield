# Account keys: the person vouches for their own devices

Status: approved by the owner 2026-10-27, being built in phases. Fixes re-audit N1 at the root.

## Problem

Shield's server is the certificate authority for devices (`device_certificates.py`). A malicious or hacked server
can mint a device for any account, and members' devices accept it. Since 2ed0fed this is *detected* (the replaced
device says so, a line stays, the send gate asks), not *prevented*.

## Idea

Each account gets an **account key** (Ed25519). Its private half exists only on the person's devices and, sealed, on
the server. It is sealed with a key derived from the password, which the server never sees again. Every device's MLS
credential carries the account key's signature over that device. Members pin each person's account key and refuse
devices it didn't sign. The server can still refuse service; it can no longer add a device as someone.

Same sign-in as today: username, password, authenticator code. No recovery key to type.

## Keys from the password

- `K = scryptAsync(password, salt, N=2^16, r=8, p=1, dkLen=64)`, done on the device (`@noble/hashes`, pinned to the
  version already installed, 2.0.1; the async form, so the page doesn't freeze). About 1 s on a mid-range phone; the sign-in button shows "Signing in…".
- `auth = HKDF-SHA256(K, info="shield-auth-v1")` is sent to the server instead of the password, as hex. The server
  stores `scrypt(auth)` exactly as it stores password hashes now.
- `wrap = HKDF-SHA256(K, info="shield-wrap-v1")` never leaves the device. It seals the account key:
  AES-256-GCM, additional data `shield-account-key-v1|<userId>`.
- The client refuses KDF parameters below the hard-coded floor (N=2^16, r=8, p=1), whatever the server says, and
  pins each account's salt after its first sign-in on that device, alarming if it changes.

## Sign-in parameters without leaking usernames

`POST /api/auth/params {username}` returns `{ version, salt, kdf }` before sign-in.
- The answer for an unknown username and a real one has exactly the same shape, and the fake salt is stable.
- Unknown usernames get a stable fake salt, `HMAC(server key, username)[:16]`, with the same shape and version 2.
  Rate-limited like login.
- Accounts not yet upgraded answer `version: 1`. That reveals that an old account exists, for the handful of
  accounts made before this change and only until they next sign in. Accepted and temporary.

## Upgrading existing accounts

At the first sign-in after this ships, the device sends the raw password one last time (needed to check it against
the old hash) together with `auth`, a new salt, the account public key and the sealed private key. The server checks
the password and code, then replaces the hash with `scrypt(auth)` and sets version 2. From then on the password never
reaches the server. This one-time exposure is accepted: a server compromised at exactly that moment could learn it.

## Every endpoint that took the password

`/login`, `/signup`, `/api/change-password` and `/api/delete-account` all switch to `auth`. Password rules (length,
matching confirmation) move to the device; the server only checks that `auth` is 64 hex characters. After an
account is upgraded, a sign-in that sends the raw password fails (tested). Change-password also
re-seals the account key with the new `wrap`: the device opens it with the old `wrap` first, so the key itself never
changes and friends see no change.

## Devices

- After a password sign-in the device opens the account key (in memory only, never stored) and signs
  `shield-device-v2\n<userId>\n<deviceId>\n<device signature key>`. The signature and the account public key go
  into the device's MLS credential next to the server certificate.
- Devices already in chats carry their old credential in their leaf, and a normal key refresh can't change it
  (ts-mls reuses the leaf's credential). After signing, each device re-enters each of its chats once with an external
  commit replacing its own leaf: same device id, same signature key, new credential. It keeps its history, and no
  "new device" line appears because neither the device id nor the key changes.
- A sealed account key that won't open is **never** answered by making a new one: encrypted chats stay off on that
  device and it says why (tampering or corruption). A new account key is made only at sign-up, at upgrade, or when
  the server has none *and* this device has never seen one for this account.

## Members' devices (phase 2)

- Phase 1 already refuses a credential that *carries* an account signature that doesn't verify (a forgery); only a
  missing one is tolerated until phase 2.
- First account key seen for a person is pinned (trust on first use), across all chats, under the rule in "Where pins
  come from" below. Pins travel in the history backup, so a restored
  device inherits them instead of trusting whatever the server shows it first (restoring reports any pin that
  disagrees with one already on the device, as `pinConflicts`). If that person was already
  verified, the verified device key's credential carries the new account key, so the verification carries over.
- A leaf for a person with a pinned account key must carry a valid signature by that key, or the commit is refused.
  This covers adds, external commits (self-join) and Welcomes.
- A different account key for a pinned person is refused and shown as "<name>'s account key changed", like a
  safety-number change. It only legitimately happens if the person loses their password and starts over.
- Safety numbers are computed from account keys, so they no longer change when someone switches devices.

## Phase 2 details (from the independent review, 2026-10-27)

- **Where pins come from.** At the start of phase 2 each device pins every account key it already sees in its own
  local trees. After that, a validly signed leaf pins its person without asking only when it is safe
  (`mls.js pinnableKeys`): in a tree the device joins whole (Welcome or GroupInfo), for someone new to the group, or
  when the person's devices are the very ones the group already held (same device id and signature key: their own
  device re-entering signed). When a person not yet pinned has their device swapped for a different one, the key is
  held back (`account-pins-pending`) until the person on this device accepts the change ("send anyway") or verifies
  them. Anyone can make an account key and sign a device with it, so otherwise the server could make its own device
  someone's pin and lock the real person out (re-audit P1). Pins never come from a server answer on its own.
- **Where pins live.** Next to the server-key pin. Nothing a server answers erases them. They travel in the history backup; a restored pin that disagrees with a current one raises an alarm
  and is never merged silently.
- **Unsigned devices.** None, anywhere: `verifyCredential` refuses any device without a valid account signature,
  so an unsigned device can't be added, can't join by itself, and a tree holding one can't be joined. Every account
  has an account key from sign-up (the server refuses sign-ups, sign-ins, password changes and deletions that carry
  a password instead of `auth`, and accounts from before account keys were wiped on 2026-10-27), and every device
  signs itself before it joins anything. A rejoin after removal compares with the tree held then, so a person swapped
  in meanwhile is held back rather than pinned, and the send gate says when accepting a change also accepts a new
  account key (`keyChanges` → `newAccountKey`).
- **Passkey sign-in.** A device signed in with a passkey has no password, so no account signature. If the account has
  an account key, the device joins nothing and offers no key packages until the person types their password once
  (`needsPassword` / `unlockWithPassword`); otherwise members would refuse it. A device that just got its signature
  replaces its key packages on the server, so no unsigned one is handed out after that.
- **What a refusal looks like.** The receiving device can't follow the chat past that commit and shows it as broken,
  with the reason. The fake device never reads anything. A Welcome back into a chat this device stopped following
  is held to the strict rule (no unsigned device for a pinned person at all), so a re-add can't bring the refused
  device in through the side door. An adder declines a join request whose device a pin rules out, so it can ask
  again once that device is signed.
- **A new account key for a pinned person** is refused, and the person is shown as "<name>'s account key changed".
  The new key is accepted only after the safety number is compared again.
- **No account key on a version-2 account** is an error on the device (never answered by making a new key), except
  right after sign-up or upgrade.
- **Revocation.** A device signature never expires on its own, and there is no signed list of revoked devices. The
  server stops serving a revoked device and names it to the chat owner's device, which removes its keys from the group.
  So revocation relies on the server: a malicious one could hide it, or offer the revoked device again. A device that
  comes back does show in the chat, as "<name> signed in on a new device".
- **Limits of trust on first use.** A brand-new device with no backup takes its first pins from what the server
  shows it. Comparing safety numbers is what closes that.

## Phases

1. Sign-in split, upgrade, account key made, sealed and stored, devices sign their credentials and re-enter their
   chats once with the signed credential. Members' devices accept both kinds of credential (observe mode) but refuse
   a wrong signature. Nothing visible changes. Ships with desktop 1.0.5 as the required minimum.
2. Pinning, refusal of unsigned or wrongly signed devices, safety numbers from account keys, and the password prompt
   on a new device after a passkey sign-in (so passkey users aren't locked out). `replaced.test.mjs`
   attack case flips from "detected" to "refused by Bob's device".
3. Passkey and security-key sign-in without the password prompt: WebAuthn PRF derives `wrap` where supported.

## Limits

- A weak password can be guessed offline by someone holding the server's data (the sealed key and `scrypt(auth)`).
  The KDF slows that down; it doesn't stop it for a password like "password1".
- The web app runs code the server sends: a malicious server could serve code that captures the password. The
  desktop app bundles its code and is not exposed to this.
- Losing the password means a new account key: friends see it change.
