# Security policy

Shield is a secure-messaging product, so we treat security reports as our highest priority.

## Reporting a vulnerability

**Please do not open a public issue.** Report privately through GitHub: go to the repository's **Security**
tab and choose **Report a vulnerability**. Include steps to reproduce, the affected version or commit, and
the impact you observed.

We aim to acknowledge reports within 3 business days and to ship fixes for critical issues as fast as
possible. We will credit you in the release notes unless you ask us not to. Good-faith research that
respects user privacy is welcome. Do not access other people's data, degrade the service, or use social
engineering.

## Supported versions

Only the latest release on the default branch receives security fixes.

## What we protect, and what we don't

- **End-to-end encrypted chats** (all new chats): message content is readable only by members' devices
  (MLS, RFC 9420). The server cannot read it.
- **Older server-encrypted chats**: encrypted at rest, but the server can decrypt them.
- **Metadata**: chat names are end-to-end encrypted, but the server sees who is in which chat, message timing and sizes (padded), and IP addresses
  (sign-in history keeps only the network and country, for 30 days).
- **Web client trust**: the browser runs the JavaScript the server sends. A compromised server could ship
  malicious code. See *Security considerations* in the README.

Especially valuable reports: anything that lets the server or a non-member read E2EE content, impersonate a
member, add a device to a group without a member's approval, bypass 2FA, rate limits or CSRF checks, or
access another user's chat.

## Our own process

- Every push runs CI: server and E2EE test suites, lint, `pip-audit`, and an audit that fails on any known
  advisory in code shipped to browsers.
- Dependabot opens weekly update PRs.
- The MLS library has had an internal review (`docs/security/ts-mls-review.md`). An independent third-party
  audit is planned before Shield is recommended to high-risk users.
