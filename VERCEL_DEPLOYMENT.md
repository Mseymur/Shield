# Deploying Shield to Vercel

`vercel.json` builds the React app (`frontend/`, served statically) and runs the Flask API from `wsgi.py`
as a Python function. Security headers (CSP, HSTS, frame denial) are set there for every response.

## 1. Project settings

- Node.js version: **22.x**. Vercel no longer accepts Node 18 for new deployments.
- Python: 3.12 (`.python-version`).
- Leave the build and output settings empty: `vercel.json` defines them.

## 2. Database

Use a managed PostgreSQL 13+ database: Neon, Supabase, or Vercel's Postgres integration. Use the **pooled**
connection string. Every authenticated request opens a short-lived connection, and serverless instances
multiply quickly.

Give **Preview deployments their own database**, never the production one: anyone with a preview URL can
create accounts there.

Run migrations at deploy time, from CI or your machine, with the production `DATABASE_URL`:

```bash
python migrate.py
```

The app also applies pending migrations on start-up, under an advisory lock, so a forgotten step doesn't
take the site down.

## 3. Environment variables

| Variable | Required | Notes |
|---|---|---|
| `DATABASE_URL` | yes | Pooled PostgreSQL URL. |
| `SECRET_KEY` | yes | `openssl rand -hex 32`. Changing it logs everyone out. |
| `MASTER_KEY` | yes | Fernet key: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. It encrypts legacy chat keys and TOTP secrets, and it derives the E2EE device-certificate key. **Rotating it forces every device to enrol again and breaks existing end-to-end encrypted chats**, so treat it as permanent and back it up. |
| `ALLOWED_ORIGINS` | no | Comma-separated extra origins allowed to make state-changing requests, for example a native app shell. |
| `GEOIP_DB` | no | Path to a GeoLite2 City database, used for login locations. |
| `WEBAUTHN_RP_ID` | for passkeys | The site's host name exactly, for example `shield-yourname.vercel.app`. Passkeys are bound to it: changing it later makes every existing passkey stop working. |
| `WEBAUTHN_ORIGIN` | for passkeys | The full origin, for example `https://shield-yourname.vercel.app`. Without both, passkey endpoints answer 503 and password sign-in is unaffected. |

## 4. Deploy

Use the dashboard: import the GitHub repository and add the variables above. Or use the CLI:

```bash
npm i -g vercel
vercel --prod
```

## 5. Notes and limits

- **Realtime is polling.** E2EE chats sync new ciphertext every few seconds; legacy chats poll a change
  cursor. Socket.IO was removed.
- **Rate limits** key on `X-Real-IP`, which Vercel sets. Behind another proxy, check that it can't be spoofed.
- **Cold starts** run one migration check and some housekeeping. It expires stale registrations and rate-limit
  rows, and deletes login history older than 90 days.
- **Local development**: run `./start.sh`, which starts Flask on :5002 and React on :3000, with React
  proxying `/api` to Flask.
