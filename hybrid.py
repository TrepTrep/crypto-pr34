"""CHYB v1: RSA-OAEP for the content key, AES-GCM for the payload."""

from secrets import token_bytes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import asym

MAGIC = b"CHYB\x01"


def encrypt(pub, data):
    key, nonce = token_bytes(32), token_bytes(12)
    wrapped = asym.encrypt(pub, key, label=MAGIC)
    head = MAGIC + len(wrapped).to_bytes(2, "big") + wrapped + nonce
    return head + AESGCM(key).encrypt(nonce, data, head)


def decrypt(priv, blob):
    size = int.from_bytes(blob[5:7], "big")
    end = 7 + size + 12
    if not blob.startswith(MAGIC) or size != priv.key_size // 8 or len(blob) < end + 16:
        raise ValueError("Invalid CHYB container")
    key = asym.decrypt(priv, blob[7 : 7 + size], label=MAGIC)
    if len(key) != 32:
        raise ValueError("Invalid content key")
    return AESGCM(key).decrypt(blob[end - 12 : end], blob[end:], blob[:end])
