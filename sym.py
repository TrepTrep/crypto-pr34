"""CSYM v1. A fresh salt derives per-message keys. All headers are authenticated."""

from secrets import token_bytes
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

BITS = (128, 192, 256)
MODES = {"gcm": b"G", "cbc": b"C"}
MAGIC = b"CSYM\x01"
HEADER = 5 + 1 + 1 + 16 + 16


def header(blob):
    if len(blob) < HEADER or not blob.startswith(MAGIC):
        raise ValueError("Invalid CSYM format")
    mode = {v: k for k, v in MODES.items()}.get(blob[5:6])
    bits = blob[6] * 8
    if not mode or bits not in BITS:
        raise ValueError("Invalid parameters")
    return mode, bits, blob[7:23], blob[23:HEADER]


def derive(root, salt, mode):
    n = len(root)
    if n * 8 not in BITS:
        raise ValueError("Invalid AES key")
    material = HKDF(
        algorithm=hashes.SHA256(), length=n + 32, salt=salt, info=MAGIC + MODES[mode] + bytes([n])
    ).derive(root)
    return material[:n], material[n:]


def mac(key, data):
    tag = hmac.HMAC(key, hashes.SHA256())
    tag.update(data)
    return tag


def cbc_transform(key, iv, data, encrypting):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    ctx = cipher.encryptor() if encrypting else cipher.decryptor()
    chunk = 1024 * 1024
    result = bytearray()
    for offset in range(0, len(data), chunk):
        result.extend(ctx.update(data[offset : offset + chunk]))
    result.extend(ctx.finalize())
    return bytes(result)


def encrypt(root, kid, data, mode="gcm"):
    if len(kid) != 16 or mode not in MODES:
        raise ValueError("Invalid parameters")
    salt = token_bytes(16)
    aes, auth = derive(root, salt, mode)
    head = MAGIC + MODES[mode] + bytes([len(root)]) + kid + salt
    if mode == "gcm":
        nonce = token_bytes(12)
        return head + nonce + AESGCM(aes).encrypt(nonce, data, head)
    iv = token_bytes(16)
    pad = padding.PKCS7(128).padder()
    padded = pad.update(data) + pad.finalize()
    body = head + iv + cbc_transform(aes, iv, padded, True)
    return body + mac(auth, body).finalize()


def decrypt(root, blob):
    mode, bits, _, salt = header(blob)
    if len(root) * 8 != bits:
        raise ValueError("Invalid key size")
    aes, auth = derive(root, salt, mode)
    if mode == "gcm":
        if len(blob) < HEADER + 28:
            raise ValueError("Truncated GCM")
        return AESGCM(aes).decrypt(blob[HEADER : HEADER + 12], blob[HEADER + 12 :], blob[:HEADER])
    if len(blob) < HEADER + 64 or (len(blob) - HEADER - 48) % 16:
        raise ValueError("Truncated CBC")
    # Verify the full header, IV and ciphertext before decryption or unpadding.
    mac(auth, blob[:-32]).verify(blob[-32:])
    raw = cbc_transform(aes, blob[HEADER : HEADER + 16], blob[HEADER + 16 : -32], False)
    unpad = padding.PKCS7(128).unpadder()
    return unpad.update(raw) + unpad.finalize()
