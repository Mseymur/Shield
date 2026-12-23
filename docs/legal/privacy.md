# Shield Privacy Policy

Last updated: 23 December 2026 (encryption on your device, photos, blocking, notifications)

This policy describes what Shield's server actually stores and sees, as the code works today, for the Shield web app at the address this instance is served from and the desktop apps. Shield is run anonymously ("we"): no company, no office address.

**Contact:** we don't offer a contact address. What you'd usually write to ask for, you can do yourself in Shield: see everything stored about you (Account → What Shield stores), delete your account, block people, and remove devices.

Shield is for people **18 and older**. We don't knowingly keep accounts of anyone younger.

## The short version

- No email, no phone number. You sign up with a username, a password and an authenticator app.
- Messages in end-to-end encrypted chats are encrypted on your device. The server stores and relays ciphertext it can't read.
- The server still sees metadata: who is in which chat, which account sent each message, and when.
- No ads, no analytics, no tracking cookies.

## What we store about you

| What | Why | Kept until |
|---|---|---|
| Username | Your identity in Shield; other people see it | You delete your account |
| Password hash (scrypt), never the password | Signing in | You delete your account |
| Authenticator (2FA) secret, encrypted with a server key | Checking your codes. The server can decrypt it, because it has to check them | You delete your account |
| Passkeys: credential id, public key, the name you gave it, whether it's synced or a security key, when added and last used | Passkey sign-in | You remove it or delete your account |
| Sessions: when started, locked or ended | Keeping you signed in; signing out for real | 30 days at most; sooner if you sign out |
| Sign-in history: time, your network (an IPv4 /24 or IPv6 /48 block, not your full address), your browser's user-agent string, country (when the server can look it up), success or failure | So you can spot a sign-in that wasn't you. Failed attempts on your username are recorded too | 30 days |
| Devices: public signing key, a server-signed certificate, when added, last seen, revoked | Encryption between devices | You delete your account |
| Encryption setup: one-time key packages, chat invitations ("welcomes"), each chat's public group info | Adding devices to chats | Key packages: 50 days at most |
| Chats you're in, your role, join requests | Delivering messages to members | The chat is deleted, or you leave or delete your account |
| Friends: who you're friends with, and a proof only your devices can check | Direct chats | You remove the friend, block them, or delete your account |
| Friend code: only its SHA-256 hash. The code itself never reaches the server | Letting a friend add you | 24 hours, or when used or revoked |
| People you blocked | Blocking. We don't tell them. They can see that you're no longer friends, as if you had removed them | You unblock them or delete your account |
| Messages a blocked person sends in your direct chat, encrypted like any other, and that they were held back | So that what the server shows them doesn't give the block away. They're never delivered, even after you unblock them | They delete the message or their account, the message expires, or the chat is deleted |
| Settings: auto-lock, "delete my account if I'm away", your pattern choice, last active day | Those features | You delete your account |
| History backup, if you turn it on | Restoring your history on a new device | You delete it or your account |
| Photos you send: encrypted on your device, so the server keeps only the encrypted file. It never has the key, and doesn't know the type, size in pixels or file name | Delivering them to the chat's devices | Every device in the chat has saved it, and 7 days at most. If photo storage is full, the oldest photos of whoever stores the most are deleted sooner |

## Messages

**End-to-end encrypted chats** (every new chat). The server stores each message as ciphertext, along with its chat, the account that sent it, the time, and when it expires (if it disappears). Messages are padded to fixed size classes, so the server learns only a rough size. The server never has the keys. Chat names are encrypted too.

**Disappearing messages.** The server deletes its copy at the next daily clean-up after the message expires. The expiry time is visible to the server; the timer setting itself is inside the encrypted message.

**Older chats** (created before end-to-end encryption). These are encrypted with keys the server holds, so the server *can* read their messages and names. They are read-only now. Members can read and delete their history.

**History backup.** Your device seals the backup with a recovery key only you hold. The server stores the sealed file but can't open it. If you lose the recovery key, nobody can open the backup, including us.

## What the server sees on every request

Your full IP address reaches the server, as with any website. Shield doesn't keep it with your account. It uses it to:

- **Limit abuse.** Counters are keyed by your IP address (an IPv6 address is reduced to its /64 block), your network block, or, for some actions, your account. They are kept about a day.
- **Record sign-ins**, reduced to the network block and country described above.

## Cookies and storage on your device

Shield sets one cookie: a signed session cookie that keeps you signed in. It is strictly necessary. It is HttpOnly and secure, expires 30 minutes after Shield last contacted the server (an open chat list or notifications keep contacting it), and holds your user id, username and a session id, plus, briefly, an id for a pending sign-up or passkey check.

Your browser (or the desktop app) also stores, on your device only: your encryption keys and message history, a few display settings, whether you want notifications, and the time of your last activity (for auto-lock). Shield encrypts the keys and history with a key that only your password opens. Some details stay readable: chat and message numbers, the account numbers of people in your chats, which chats you pinned, setting names, display settings, whether you want notifications, and the activity time. This protects copied files and a locked Shield. It doesn't protect you from someone using your device while Shield is open and unlocked, or from someone who knows your password.

We use no analytics, advertising or tracking. The web app loads its scripts and fonts only from Shield's own server, and its security policy blocks connections to anywhere else.

## Who else handles data

- **Vercel** hosts the app and its server functions, in Frankfurt (region fra1). Vercel runs the server itself, so technically it can see everything the server can, including traffic in transit, IP addresses and the server's secret keys. It keeps its own request logs under its own rules.
- **Neon** hosts the database, on AWS in Frankfurt (eu-central-1). Neon stores everything in the table above. For end-to-end encrypted chats, that means ciphertext.
- **GitHub** hosts the desktop app downloads (github.com/Mseymur/shield-releases), so it sees who downloads them.

We don't sell or share your data with anyone else. The app's error logs, kept by Vercel, are meant to hold technical details only, but may occasionally include an identifier.

If a host, a court or an authority compels us, we can only hand over what we have: the data described here. We can't hand over the content of end-to-end encrypted messages, because we don't have the keys.

## Desktop apps

The macOS and Windows apps use the same server, store the same data, and contact nothing but Shield's server. They keep your session cookie in your system's encrypted store (Keychain or DPAPI). To use a passkey or security key, they open Shield's website in your browser, and the answer goes straight back to the app on the same computer. Your browser's history keeps that page's address, which can include your username when you add a key. Builds aren't code-signed yet.

## Your controls

You can do these yourself in the app, without asking us:

- **See what we store.** *What Shield stores about you* lists the records tied to your account, and says what it leaves out. Secrets are shown in reduced form: the password hash as its algorithm, keys as short fingerprints.
- **Delete your account.** Needs your password and a 2FA code.
- **Delete your account if you're away.** Choose 30, 90, 180 or 365 days. If you don't open Shield for that long, the daily clean-up erases your account.
- **Delete your messages for everyone, remove your history backup, block people, revoke devices, and remove friends.**

## What deleting your account does

Your account row, sessions, passkeys, devices, sign-in history, backup, friends and blocks are deleted. So are your messages on the server, and every chat you own, for everyone in it. In chats you didn't own, members' devices are told to delete your messages.

A few things stay:

- Your username is retired so nobody can sign up as you later. We keep a reduced form of it.
- A marker in the chats you didn't own, holding the chat number and your account number, so members' devices know to delete your messages.
- Encryption membership updates you made, with your account removed from them. Other members need them to keep reading their chat.

Copies other people already have, such as screenshots, or messages kept by modified apps, are out of our reach.

## Changes

We'll post changes here and update the date at the top. We have no way to notify you directly.
