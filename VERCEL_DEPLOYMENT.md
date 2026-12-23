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
| `KEEP_DEVICE_CHATS` | after a restore | `1` before you put back a database backup: see section 5. |
| `WEBAUTHN_RP_ID` | for passkeys | The site's host name exactly, for example `shield-yourname.vercel.app`. Passkeys are bound to it: changing it later makes every existing passkey stop working. |
| `WEBAUTHN_ORIGIN` | for passkeys | The full origin, for example `https://shield-yourname.vercel.app`. Without both, passkey endpoints answer 503 and password sign-in is unaffected. |

## 4. Deploy

Use the dashboard: import the GitHub repository and add the variables above. Or use the CLI:

```bash
npm i -g vercel
vercel --prod
```

## 5. Putting back a database backup

Messages people already have live on their devices, and a restored server no longer knows what it has lost. Two steps
keep it from harming them:

1. **Before** restoring, set `KEEP_DEVICE_CHATS=1` and deploy. Devices erase a chat only when the server says it is
   gone; with this set it never says so. While it is set, a chat its owner deletes stays on the others' devices.
   Leave it set: once it is off, devices erase the chats started after the backup as soon as they come online.
2. **Right after** restoring, before anyone writes, move every number the server gives out past the ones it gave out
   before, so that no new message, chat or device gets the number of a lost one:

```sql
DO $$ DECLARE s record; BEGIN
  FOR s IN SELECT schemaname, sequencename, last_value FROM pg_sequences WHERE schemaname = 'public' LOOP
    PERFORM setval(format('%I.%I', s.schemaname, s.sequencename), coalesce(s.last_value, 0) + 1000000);
  END LOOP;
END $$;
```

Devices signed in after the backup enrol again by themselves and keep their messages. A chat whose members changed
after the backup may stop until its owner uses "Repair chat". Chats started after it are
gone from the server, so no screen lists them. Their messages stay stored on the devices, and people have to start those
chats again.

## 6. Notes and limits

- **Realtime is polling.** An open app asks one small question (`/api/pulse`) every 5 to 20 seconds and loads only
  what changed. In a real browser that came to about 20 requests a minute in all for
  someone chatting, 6 after a quiet minute and 3 for an app left open.
- **Rate limits** key on `X-Real-IP`, which Vercel sets. Behind another proxy, check that it can't be spoofed.
- **Cold starts** run one migration check and some housekeeping. It expires stale registrations and rate-limit
  rows, and deletes login history older than 90 days.
- **Local development**: run `./start.sh`, which starts Flask on :5002 and React on :3000, with React
  proxying `/api` to Flask.
