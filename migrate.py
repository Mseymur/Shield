"""Apply numbered SQL migrations once each. Run `python migrate.py` at deploy; the app also calls migrate() at
start-up, which costs one SELECT when nothing is pending. An advisory lock serializes concurrent cold starts."""
import logging
from pathlib import Path

from db import db
from erasure import erase_account
from security import SESSION_MAX_AGE_DAYS

log = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).resolve().parent / 'migrations'
MIGRATION_LOCK_ID = 7274501  # any constant shared by every instance of this app
LOGIN_HISTORY_RETENTION = '30 days'
KEY_PACKAGE_SERVE_DAYS = 50  # clients sign KeyPackages for 60 days; e2ee.py never serves one older than this
MAX_ERASURES_PER_RUN = 100  # the rest wait for the next run (start-up or the daily cron)
# People who chose "delete my account if I'm away" (safety.py) and stayed away longer than that
AWAY_TOO_LONG = '''SELECT id FROM users WHERE inactive_delete_days IS NOT NULL
                   AND last_active_at < CURRENT_TIMESTAMP - make_interval(days => inactive_delete_days)'''


def migrate():
    applied_now = []
    with db() as cur:
        cur.execute('SELECT pg_advisory_xact_lock(%s)', (MIGRATION_LOCK_ID,))
        cur.execute('''CREATE TABLE IF NOT EXISTS schema_migrations (
                           version TEXT PRIMARY KEY,
                           applied_at TIMESTAMPTZ NOT NULL DEFAULT now())''')
        cur.execute('SELECT version FROM schema_migrations')
        applied = {row['version'] for row in cur.fetchall()}
        for path in sorted(MIGRATIONS_DIR.glob('*.sql')):
            if path.stem in applied:
                continue
            cur.execute(path.read_text())
            cur.execute('INSERT INTO schema_migrations (version) VALUES (%s)', (path.stem,))
            applied_now.append(path.stem)
    return applied_now


def housekeeping():
    """Expire short-lived rows and old personal data (sign-in networks and countries are kept 30 days), and erase accounts
    whose owners asked for that if they stayed away."""
    with db() as cur:
        cur.execute('DELETE FROM temporary_registrations WHERE expires_at < CURRENT_TIMESTAMP')
        cur.execute("DELETE FROM rate_limits WHERE window_start < CURRENT_TIMESTAMP - INTERVAL '1 day'")
        cur.execute(f"DELETE FROM login_history WHERE timestamp::timestamp < now() - INTERVAL '{LOGIN_HISTORY_RETENTION}'")
        cur.execute('DELETE FROM key_packages WHERE created_at < CURRENT_TIMESTAMP - make_interval(days => %s)',
                    (KEY_PACKAGE_SERVE_DAYS,))
        cur.execute('DELETE FROM webauthn_challenges WHERE expires_at < CURRENT_TIMESTAMP')
        cur.execute('DELETE FROM friend_codes WHERE expires_at < CURRENT_TIMESTAMP')
        # Disappearing messages: the server's ciphertext goes when the sender said (members' devices enforce it too)
        cur.execute("DELETE FROM mls_messages WHERE kind = 'application' AND expires_at < CURRENT_TIMESTAMP")
        # Photos never stay: whatever some device didn't fetch within a week goes too
        cur.execute("DELETE FROM media_blobs WHERE created_at < CURRENT_TIMESTAMP - INTERVAL '7 days'")
        cur.execute('DELETE FROM sessions WHERE created_at < CURRENT_TIMESTAMP - make_interval(days => %s)',
                    (SESSION_MAX_AGE_DAYS,))
        # Ended by a sign-in elsewhere: kept only to tell that device why, if it comes back within a day
        cur.execute("DELETE FROM sessions WHERE ended_at < CURRENT_TIMESTAMP - INTERVAL '1 day'")
    erase_inactive_accounts()


def erase_inactive_accounts():
    """One transaction per account, so one failure never undoes the others. Each is checked again under a row lock:
    someone who opens Shield at that moment is spared. Only counts are logged, never who."""
    with db() as cur:
        cur.execute(f'{AWAY_TOO_LONG} ORDER BY last_active_at LIMIT %s', (MAX_ERASURES_PER_RUN,))
        user_ids = [row['id'] for row in cur.fetchall()]
    erased = failed = 0
    for user_id in user_ids:
        try:
            with db() as cur:
                cur.execute(f'{AWAY_TOO_LONG} AND id = %s FOR UPDATE', (user_id,))
                if cur.fetchone():
                    erase_account(cur, user_id)
                    erased += 1
        except Exception:  # noqa: BLE001 - counted below; the error text could name the account
            failed += 1
    if erased:
        log.info(f'Erased {erased} inactive account(s)')
    if failed:
        log.error(f'{failed} inactive account erasure(s) failed; the next run retries them')


if __name__ == '__main__':
    done = migrate()
    print(f"Applied {len(done)} migration(s): {', '.join(done) or 'none pending'}")
