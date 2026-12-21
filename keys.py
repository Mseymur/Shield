"""MASTER_KEY handling: wraps legacy per-chat keys and TOTP secrets at rest, and seeds the E2EE certificate key."""
import os

from cryptography.fernet import Fernet

FERNET_KEY_LENGTH = 44
FERNET_TOKEN_PREFIX = 'gAAAAA'  # every Fernet token starts with version byte 0x80; base32 TOTP secrets never do

MASTER_KEY = (os.environ.get('MASTER_KEY') or '').strip()
if not MASTER_KEY:
    raise RuntimeError('MASTER_KEY environment variable not set')
if len(MASTER_KEY) != FERNET_KEY_LENGTH:
    raise RuntimeError(f'MASTER_KEY must be exactly {FERNET_KEY_LENGTH} characters, got {len(MASTER_KEY)}')
try:
    master_cipher = Fernet(MASTER_KEY)
except Exception as e:
    raise RuntimeError(f'Invalid MASTER_KEY format: {e}. Key must be 32 url-safe base64-encoded bytes.')


def encrypt_text(value: str) -> str:
    return master_cipher.encrypt(value.encode()).decode()


def decrypt_text(token: str) -> str:
    return master_cipher.decrypt(token.encode()).decode()


def seal_totp_secret(secret: str) -> str:
    return encrypt_text(secret)


def open_totp_secret(stored: str) -> str:
    """Accept both sealed secrets and plaintext ones written before secrets were encrypted at rest."""
    return decrypt_text(stored) if stored.startswith(FERNET_TOKEN_PREFIX) else stored


def is_sealed(stored: str) -> bool:
    return stored.startswith(FERNET_TOKEN_PREFIX)
