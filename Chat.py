"""Shield web application: configuration, security hooks, schema migrations and blueprints.

Routes live in auth.py (accounts), passkeys.py, safety.py (blocking, app lock, erase-if-away), chats.py (chats;
legacy server-encrypted messages) and e2ee.py (end-to-end encrypted chats). Security invariants live in security.py; database access goes through db.db().
"""
import logging
import os

from flask import Flask, jsonify, request

import account_keys
import auth
import chats
import client_policy
import contacts
import e2ee
import account
import media
import passkeys
import pulse
import removal_votes
import safety
import terms
from db import close_idle_connection
from error_handlers import register_error_handlers
from migrate import housekeeping, migrate
from security import init_security, secure_equals

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')

SESSION_LIFETIME_SECONDS = 1800  # only enforced because start_session sets session.permanent
MAX_REQUEST_BYTES = 64 * 1024  # e2ee.py raises this for MLS commits

app = Flask(__name__)

# Always required, even in development: a fallback key that reached production would let anyone forge sessions
app.secret_key = os.environ.get('SECRET_KEY')
if not app.secret_key:
    raise RuntimeError('SECRET_KEY environment variable not set')

app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get('FLASK_ENV') != 'development',
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=SESSION_LIFETIME_SECONDS,
    MAX_CONTENT_LENGTH=MAX_REQUEST_BYTES,
)

register_error_handlers(app)
app.teardown_appcontext(close_idle_connection)
init_security(app)
client_policy.init_client_policy(app)  # after the session checks: 401/423 still come first
terms.init_terms(app)  # likewise

# Fail loudly: serving against a half-migrated schema is worse than not serving
applied = migrate()
if applied:
    app.logger.info(f"Applied migrations: {', '.join(applied)}")
try:
    housekeeping()
except Exception as e:
    app.logger.error(f"Housekeeping failed: {e}")

app.register_blueprint(auth.bp)
app.register_blueprint(account_keys.bp)
app.register_blueprint(chats.bp)
app.register_blueprint(e2ee.bp)
app.register_blueprint(passkeys.bp)
app.register_blueprint(account.bp)
app.register_blueprint(safety.bp)
app.register_blueprint(contacts.bp)
app.register_blueprint(removal_votes.bp)
app.register_blueprint(media.bp)
app.register_blueprint(pulse.bp)


@app.route('/api/internal/housekeeping', methods=['GET'])
def scheduled_housekeeping():
    """Vercel Cron calls this daily (vercel.json) with "Authorization: Bearer $CRON_SECRET". Start-up also runs
    housekeeping, but a busy serverless app may not cold-start for days; timed deletions can't depend on that."""
    secret = os.environ.get('CRON_SECRET')
    if not secret:
        return jsonify({'error': 'Scheduled housekeeping is not configured.'}), 503
    if not secure_equals(request.headers.get('Authorization', ''), f'Bearer {secret}'):
        return jsonify({'error': 'Not authorized.'}), 401
    housekeeping()
    return jsonify({'success': True})


if __name__ == '__main__':
    # Never expose the Werkzeug debugger beyond localhost: it is remote code execution
    app.run(debug=os.environ.get('FLASK_ENV') == 'development', host='127.0.0.1', port=5002)
