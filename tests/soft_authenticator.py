"""A software WebAuthn authenticator (ES256, "none" attestation) that produces real, verifiable responses.
Knobs let tests produce the malformed responses an attacker or a broken authenticator would send."""
import base64
import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

FLAG_UP, FLAG_UV, FLAG_AT = 0x01, 0x04, 0x40


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def from_b64url(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


class SoftAuthenticator:
    def __init__(self, rp_id='localhost', origin='http://localhost:3000'):
        self.rp_id = rp_id
        self.origin = origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.user_handle = None
        self.sign_count = 0

    def _cose_key(self):
        numbers = self.key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, 'big'), -3: numbers.y.to_bytes(32, 'big')})

    def _client_data(self, kind, challenge, origin=None):
        return json.dumps({'type': kind, 'challenge': challenge, 'origin': origin or self.origin,
                           'crossOrigin': False}).encode()

    def register(self, options, origin=None, rp_id=None, flags=FLAG_UP | FLAG_UV | FLAG_AT, attachment='platform',
                 transports=('internal',)):
        """Answer navigator.credentials.create() for the server's options (as parsed JSON). A USB security key:
        attachment='cross-platform', transports=('usb',); None leaves the field out, as some browsers do."""
        self.user_handle = options['user']['id']
        rp_hash = hashlib.sha256((rp_id or self.rp_id).encode()).digest()
        attested = bytes(16) + struct.pack('>H', len(self.credential_id)) + self.credential_id + self._cose_key()
        auth_data = rp_hash + bytes([flags]) + struct.pack('>I', self.sign_count) + attested
        attestation = cbor2.dumps({'fmt': 'none', 'attStmt': {}, 'authData': auth_data})
        response = {
            'id': b64url(self.credential_id), 'rawId': b64url(self.credential_id), 'type': 'public-key',
            'response': {
                'clientDataJSON': b64url(self._client_data('webauthn.create', options['challenge'], origin)),
                'attestationObject': b64url(attestation),
            },
            'clientExtensionResults': {},
        }
        if transports is not None:
            response['response']['transports'] = list(transports)
        if attachment is not None:
            response['authenticatorAttachment'] = attachment
        return response

    def assert_(self, options, origin=None, rp_id=None, flags=FLAG_UP | FLAG_UV, user_handle=None, bump=True):
        """Answer navigator.credentials.get() for the server's options (as parsed JSON)."""
        if bump:
            self.sign_count += 1
        rp_hash = hashlib.sha256((rp_id or self.rp_id).encode()).digest()
        auth_data = rp_hash + bytes([flags]) + struct.pack('>I', self.sign_count)
        client_data = self._client_data('webauthn.get', options['challenge'], origin)
        signature = self.key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            'id': b64url(self.credential_id), 'rawId': b64url(self.credential_id), 'type': 'public-key',
            'response': {
                'clientDataJSON': b64url(client_data), 'authenticatorData': b64url(auth_data),
                'signature': b64url(signature), 'userHandle': user_handle or self.user_handle,
            },
            'clientExtensionResults': {}, 'authenticatorAttachment': 'platform',
        }
