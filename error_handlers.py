"""Flask is a JSON API only (the SPA is served from the static build), so every error is JSON too."""
import traceback

from flask import jsonify
from werkzeug.exceptions import HTTPException

ERROR_MESSAGES = {
    401: 'Sign in to continue.',
    403: 'You don’t have access to this.',
    404: 'Not found',
    405: 'That request isn’t allowed.',
    429: 'Too many attempts. Wait a few minutes, then try again.',
    500: 'Shield couldn’t finish that request. Try again in a moment.',
}


def register_error_handlers(app):
    @app.errorhandler(HTTPException)
    def http_error(error):  # every status Werkzeug raises (400, 413, 415, ...), not just the common ones
        return jsonify({'error': ERROR_MESSAGES.get(error.code, error.name)}), error.code

    @app.errorhandler(500)
    def server_error(error):
        app.logger.error(f"500 error: {traceback.format_exc()}")
        return jsonify({'error': ERROR_MESSAGES[500]}), 500
