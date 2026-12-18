"""Small messages, key transport and detached signatures."""

import hashlib
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa

BITS = (2048, 3072, 4096)


def generate(bits=3072):
    if bits not in BITS:
        raise ValueError("Invalid RSA size")
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def public_pem(key):
    return key.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)


def private_pem(key, password):
    if len(password) < 12:
        raise ValueError("Short password")
    return key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(password)
    )


def load_pub(data):
    key = ser.load_pem_public_key(data)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size not in BITS:
        raise ValueError("Expected RSA public key")
    if key.public_numbers().e != 65537:
        raise ValueError("Invalid exponent")
    return key


def load_priv(data, password):
    key = ser.load_pem_private_key(data, password=password)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size not in BITS:
        raise ValueError("Expected RSA private key")
    if key.public_key().public_numbers().e != 65537:
        raise ValueError("Invalid exponent")
    return key


def fingerprint(pub):
    return hashlib.sha256(public_pem(pub)).hexdigest()


def oaep(label=None):
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=label)


def capacity(key):
    return key.key_size // 8 - 2 * hashes.SHA256.digest_size - 2


def encrypt(pub, data, label=None):
    if len(data) > capacity(pub):
        raise ValueError("Message too long for OAEP")
    return pub.encrypt(data, oaep(label))


def decrypt(priv, blob, label=None):
    if len(blob) != priv.key_size // 8:
        raise ValueError("Invalid RSA length")
    return priv.decrypt(blob, oaep(label))


def pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


def sign(priv, data):
    return priv.sign(data, pss(), hashes.SHA256())


def verify(pub, data, signature):
    # InvalidSignature propagates to the caller; verification must fail closed.
    pub.verify(signature, data, pss(), hashes.SHA256())
    return True
