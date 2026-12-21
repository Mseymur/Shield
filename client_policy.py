"""Which client versions are current and which are still safe (GET /api/client-policy, no login needed), and the
gate that refuses desktop apps older than the minimum. The server only names versions: the desktop app downloads
from its own fixed releases page, never from anything the server sends. Tested in tests/test_client_policy.py."""
import os
import re

from flask import Blueprint, jsonify, request

bp = Blueprint('client_policy', __name__, url_prefix='/api')

# Bump DESKTOP_LATEST once a release is published; raise DESKTOP_MINIMUM when older apps must stop (a security fix).
DESKTOP_LATEST = '1.0.14'
DESKTOP_MINIMUM = '1.0.12'
VERSION = re.compile(r'(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})')  # ASCII digits only
DESKTOP_CLIENT = 'desktop/'  # X-Shield-Client, set by the desktop app's main process on every request
# 1.0.2 sends no X-Shield-Client; its User-Agent starts "ShieldDesktop/<version> (" (main.js setUserAgent)
DESKTOP_USER_AGENT = re.compile(r'ShieldDesktop/(\S*) \(')
UPDATE_REQUIRED = 'This version of Shield is no longer safe to use. Update to continue.'


def parse_version(text):
    """(major, minor, patch) for a strict "1.2.3", else None."""
    match = VERSION.fullmatch(text) if isinstance(text, str) else None
    return tuple(int(part) for part in match.groups()) if match else None


@bp.route('/client-policy', methods=['GET'])
def client_policy():
    return jsonify({
        'desktop': {'latest': DESKTOP_LATEST, 'minimum': DESKTOP_MINIMUM},
        # Web builds are commits, not ordered versions: a running page whose build differs offers a reload, and
        # WEB_RELOAD_REQUIRED=1 (set for a security fix) makes that reload non-optional
        'web': {'build': os.environ.get('VERCEL_GIT_COMMIT_SHA') or None,
                'reload_required': os.environ.get('WEB_RELOAD_REQUIRED') == '1'},
    })


def desktop_version():
    """The desktop app's version text from this request, or None for anything that isn't the desktop app."""
    client = request.headers.get('X-Shield-Client', '')
    if client.startswith(DESKTOP_CLIENT):
        return client[len(DESKTOP_CLIENT):]
    agent = DESKTOP_USER_AGENT.match(request.headers.get('User-Agent', ''))
    return agent.group(1) if agent else None


def refuse_old_desktop():
    """Desktop apps below the minimum get 426 everywhere but the policy itself; a version that doesn't parse counts
    as too old. Web clients are never refused by version."""
    claimed = desktop_version()
    if claimed is None or request.endpoint == 'client_policy.client_policy':
        return None
    version = parse_version(claimed)
    if version is not None and version >= parse_version(DESKTOP_MINIMUM):
        return None
    return jsonify({'error': UPDATE_REQUIRED, 'code': 'update_required', 'minimum': DESKTOP_MINIMUM}), 426


def init_client_policy(app):
    app.register_blueprint(bp)
    app.before_request(refuse_old_desktop)
