"""Terms acceptance. Sign-up needs the current Terms accepted (the same box confirms the person is 18 or older), and
a new TERMS_VERSION asks everyone again: until they accept, the API answers 428, except what they need to read the
Terms, accept them, sign out or delete their account. Kept out of auth.py and security.py: request hooks registered
after the session checks, so an ended or locked session still answers 401/423 first. Tested in tests/test_terms.py."""
import json

from flask import Blueprint, g, jsonify, request, session

from db import db
from security import SIGN_IN_ENDPOINTS, UNLOCK_ENDPOINTS, json_body, require_login

# The "Last updated" date of docs/legal/terms.md. Bump it together with frontend/src/pages/legal/version.js whenever
# docs/legal changes: everyone is then asked to accept again.
TERMS_VERSION = '2026-10-27.2'
ACCEPT_TERMS = 'Please accept the Terms to continue'
TERMS_REQUIRED = 'Please accept the updated Terms to continue'

# Usable without having accepted the current Terms: signing in or up, unlocking, accepting, leaving, deleting
ALLOWED_ENDPOINTS = SIGN_IN_ENDPOINTS | UNLOCK_ENDPOINTS | {
    'auth.cancel_registration', 'auth.delete_account', 'terms.accept_terms', 'client_policy.client_policy'}
ALLOWED_PATHS = {'/api/auth/params'}  # account keys: fetched before signing in

bp = Blueprint('terms', __name__, url_prefix='/api/account')


def accepted_version(user_id):
    """The Terms version this account accepted. Once it's current, the signed session remembers, so most requests
    need no lookup."""
    if session.get('terms_version') == TERMS_VERSION:
        return TERMS_VERSION
    with db() as cur:
        cur.execute('SELECT terms_version FROM users WHERE id = %s', (user_id,))
        row = cur.fetchone()
    version = row['terms_version'] if row else None
    if version == TERMS_VERSION:
        session['terms_version'] = version
    return version


def status(user_id):
    """For /api/check-auth: whether this account must accept the current Terms first."""
    return {'terms_required': accepted_version(user_id) != TERMS_VERSION, 'terms_version': TERMS_VERSION}


def _record(cur, user_id, version):
    cur.execute('UPDATE users SET terms_version = %s, terms_accepted_at = CURRENT_TIMESTAMP WHERE id = %s',
                (version, user_id))
    session['terms_version'] = version


def check_terms():
    if request.endpoint == 'auth.signup' and request.method == 'POST':
        if request.form.get('accept_terms') == '1' and request.form.get('terms_version') == TERMS_VERSION:
            return None
        return jsonify({'error': ACCEPT_TERMS}), 400
    if request.endpoint == 'auth.verify_2fa':
        g.signup_terms = session.get('signup_terms_version')  # the account is created here; the session restarts
    user_id = session.get('user_id')
    if user_id is None or request.endpoint in ALLOWED_ENDPOINTS or request.path in ALLOWED_PATHS:
        return None
    if accepted_version(user_id) == TERMS_VERSION:
        return None
    return jsonify({'error': TERMS_REQUIRED, 'code': 'terms_required'}), 428


def record_signup_terms(response):
    """Sign-up's first step remembers which Terms were accepted; the step that creates the account records them."""
    if response.status_code != 200:
        return response
    if request.endpoint == 'auth.signup':
        session['signup_terms_version'] = TERMS_VERSION
    elif request.endpoint == 'auth.verify_2fa' and g.get('signup_terms') and session.get('user_id'):
        with db() as cur:
            _record(cur, session['user_id'], g.signup_terms)
    elif request.endpoint == 'auth.check_auth' and session.get('user_id'):
        body = response.get_json(silent=True)
        if body and body.get('authenticated'):
            response.set_data(json.dumps({**body, **status(session['user_id'])}))
    return response


@bp.route('/accept-terms', methods=['POST'])
@require_login
def accept_terms(user_id):
    data = json_body()
    if data.get('terms_version') != TERMS_VERSION:
        return jsonify({'error': 'These aren’t the current Terms. Reload Shield and try again.'}), 400
    with db() as cur:
        _record(cur, user_id, TERMS_VERSION)
    return jsonify({'success': True, 'terms_version': TERMS_VERSION})


def init_terms(app):
    app.register_blueprint(bp)
    app.before_request(check_terms)
    app.after_request(record_signup_terms)
