"""Password-encrypted, versioned local vault, for a single OS account on macOS/Linux."""

import fcntl
import json
import os
import secrets
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import asym
import sym

MAGIC = b"KEYS\x01"
MAX_USES = 1000
MAX_AGE = 90 * 86400


def protect_key(password, salt):
    if not 12 <= len(password) <= 1024:
        raise ValueError("Use a passphrase of 12–1024 bytes")
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password)


def write_new(path, data):
    # No overwrite, even when the output is a symlink or another process wins.
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def seal(path, obj, password):
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    head = MAGIC + salt + nonce
    raw = json.dumps(obj, separators=(",", ":")).encode()
    blob = head + AESGCM(protect_key(password, salt)).encrypt(nonce, raw, head)
    if len(blob) > 4 * 1024 * 1024:
        raise ValueError("Vault capacity exceeded")
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(blob)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def unseal(path, password):
    with path.open("rb") as stream:
        blob = stream.read(4 * 1024 * 1024 + 1)
    if not blob.startswith(MAGIC) or not 49 <= len(blob) <= 4 * 1024 * 1024:
        raise ValueError("Invalid vault")
    key = protect_key(password, blob[5:21])
    return json.loads(AESGCM(key).decrypt(blob[21:33], blob[33:], blob[:33]))


@contextmanager
def locked(home, password, create=False):
    home = Path(home)
    home.mkdir(mode=0o700, exist_ok=True)
    if home.is_symlink() or home.stat().st_mode & 0o077 or home.stat().st_uid != os.getuid():
        raise PermissionError("Unsafe vault directory")
    path = home / "keys.vault"
    fd = os.open(home / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+b") as lock:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if path.is_symlink():
            raise PermissionError("Unexpected link")
        if path.exists():
            data = unseal(path, password)
        elif create:
            data = {"active": None, "keys": {}, "rsa": {}}
        else:
            raise FileNotFoundError("Missing vault")
        before = json.dumps(data)
        yield data
        if json.dumps(data) != before:
            seal(path, data, password)


def new_key(store, bits, rotate=False):
    if bits not in sym.BITS or bool(store["active"]) != rotate:
        raise ValueError("Use new once, then rotate")
    kid = secrets.token_hex(16)
    store["keys"][kid] = dict(key=secrets.token_hex(bits // 8), created=int(time.time()), uses=0)
    store["active"] = kid
    return kid


def reserve(store):
    kid = store["active"]
    if not kid:
        raise ValueError("Missing active AES key")
    entry = store["keys"][kid]
    elapsed = time.time() - entry["created"]
    if entry["uses"] >= MAX_USES or not 0 <= elapsed < MAX_AGE:
        raise ValueError("Rotate key")
    entry["uses"] += 1
    return bytes.fromhex(entry["key"]), bytes.fromhex(kid)


def old_key(store, kid):
    return bytes.fromhex(store["keys"][kid.hex()]["key"])


def add_pair(store, name, bits, password):
    if name in store["rsa"]:
        raise ValueError("Use a fresh name")
    private = asym.generate(bits)
    pub = private.public_key()
    store["rsa"][name] = {
        "private": asym.private_pem(private, password).decode(),
        "public": asym.public_pem(pub).decode(),
    }
    return asym.fingerprint(pub)
