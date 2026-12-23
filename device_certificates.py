"""The server's signature over each device it registers, which members' devices check (frontend/src/e2ee/mls.js)."""
import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from keys import MASTER_KEY


def _server_signing_key():
    # Derived from MASTER_KEY so deployments need no new secret. Rotating MASTER_KEY re-keys device
    # certificates: every device must enrol again and existing E2EE groups stop validating.
    seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b'shield device certificate signing key v1').derive(MASTER_KEY.encode())
    return Ed25519PrivateKey.from_private_bytes(seed)


SIGNING_KEY = _server_signing_key()
SERVER_PUBLIC_KEY = base64.b64encode(SIGNING_KEY.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def device_certificate(user_id, username, device_id, signature_key_b64):
    message = f"shield-device-v1\n{user_id}\n{username}\n{device_id}\n{signature_key_b64}".encode()
    return base64.b64encode(SIGNING_KEY.sign(message)).decode()
