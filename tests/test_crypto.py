from pathlib import Path
import os
import secrets
import tempfile
import unittest
from unittest.mock import patch
from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
import asym
import demo
import hybrid
import sym
import vault


def flip(blob, pos):
    altered = bytearray(blob)
    altered[pos] ^= 1
    return bytes(altered)


class Symmetric(unittest.TestCase):
    def setUp(self):
        self.root, self.kid = secrets.token_bytes(32), secrets.token_bytes(16)

    def test_modes_and_boundaries(self):
        for bits in sym.BITS:
            for mode in sym.MODES:
                for size in (0, 1, 15, 16, 17, 1048577):
                    with self.subTest(bits=bits, mode=mode, size=size):
                        key = self.root[: bits // 8]
                        data = os.urandom(size)
                        self.assertEqual(
                            sym.decrypt(key, sym.encrypt(key, self.kid, data, mode)), data
                        )

    def test_randomization(self):
        for m in sym.MODES:
            a, b = [sym.encrypt(self.root, self.kid, b"same", m) for _ in range(2)]
            self.assertNotEqual(sym.header(a)[3], sym.header(b)[3])
            self.assertNotEqual(a[sym.HEADER : sym.HEADER + 12], b[sym.HEADER : sym.HEADER + 12])

    def test_authenticate_metadata_and_body(self):
        for m in sym.MODES:
            b = sym.encrypt(self.root, self.kid, bytes(80), m)
            for pos in (0, 4, 5, 6, 7, 23, 39, 60, -1):
                with self.subTest(mode=m, pos=pos), self.assertRaises(
                    (InvalidTag, InvalidSignature, ValueError)
                ):
                    sym.decrypt(self.root, flip(b, pos))

    def test_wrong_key(self):
        for m in sym.MODES:
            with self.assertRaises((InvalidSignature, InvalidTag)):
                sym.decrypt(os.urandom(32), sym.encrypt(self.root, self.kid, b"text", m))

    def test_cbc_rejects_before_decrypt(self):
        blob = sym.encrypt(self.root, self.kid, b"123", "cbc")
        with patch("sym.cbc_transform") as operation:
            with self.assertRaises(InvalidSignature):
                sym.decrypt(self.root, flip(blob, -1))
            operation.assert_not_called()

    def test_independent_keys(self):
        salt = os.urandom(16)
        a, b = sym.derive(self.root, salt, "cbc")
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, sym.derive(self.root, salt, "gcm")[0])

    def test_truncation(self):
        for m in sym.MODES:
            b = sym.encrypt(self.root, self.kid, b"test", m)
            for n in [0, 10, 39, 40, len(b) - 1]:
                with self.assertRaises((ValueError, InvalidTag, InvalidSignature)):
                    sym.decrypt(self.root, b[:n])


class PublicKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv = asym.generate(2048)
        cls.pub = cls.priv.public_key()
        cls.other = asym.generate(2048)

    def test_oaep_boundary(self):
        for bits in asym.BITS:
            k = asym.generate(bits)
            n = bits // 8 - 66
            self.assertEqual(asym.capacity(k), n)
            self.assertEqual(asym.decrypt(k, asym.encrypt(k.public_key(), bytes(n))), bytes(n))
            with self.assertRaises(ValueError):
                asym.encrypt(k.public_key(), bytes(n + 1))

    def test_reject_small_key(self):
        with self.assertRaises(ValueError):
            asym.generate(1024)

    def test_encrypted_pem_roundtrip(self):
        password = os.urandom(24)
        pem = asym.private_pem(self.priv, password)
        self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", pem)
        self.assertEqual(asym.load_priv(pem, password).public_key(), self.pub)
        self.assertEqual(asym.load_pub(asym.public_pem(self.pub)), self.pub)
        with self.assertRaises(ValueError):
            asym.load_priv(pem, b"incorrect")

    def test_bad_pem_and_wrong_type(self):
        for pem in (
            b"bad",
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo),
        ):
            with self.assertRaises(ValueError):
                asym.load_pub(pem)

    def test_signature(self):
        message = b"message"
        sig = asym.sign(self.priv, message)
        self.assertTrue(asym.verify(self.pub, message, sig))
        for pub, data, s in [
            (self.pub, b"changed", sig),
            (self.pub, message, flip(sig, 0)),
            (self.other.public_key(), message, sig),
        ]:
            with self.assertRaises(InvalidSignature):
                asym.verify(pub, data, s)

    def test_hybrid(self):
        for data in (b"", os.urandom(2**20)):
            b = hybrid.encrypt(self.pub, data)
            self.assertNotEqual(b, hybrid.encrypt(self.pub, data))
            self.assertEqual(hybrid.decrypt(self.priv, b), data)

    def test_hybrid_rejects_changes(self):
        b = hybrid.encrypt(self.pub, b"example")
        for pos in (0, 5, 7, 263, -17, -1):
            with self.assertRaises((ValueError, InvalidTag)):
                hybrid.decrypt(self.priv, flip(b, pos))
        with self.assertRaises(ValueError):
            hybrid.decrypt(self.other, b)
        with self.assertRaises(ValueError):
            hybrid.decrypt(self.priv, b[:10])

    def test_oaep_label_separation(self):
        blob = hybrid.encrypt(self.pub, b"ok")
        with self.assertRaises(ValueError):
            asym.decrypt(self.priv, blob[7:263])


class Storage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.password = secrets.token_urlsafe(24).encode()

    def test_no_plain_keys_and_permissions(self):
        with vault.locked(self.path, self.password, True) as s:
            kid = vault.new_key(s, 256)
            root = s["keys"][kid]["key"]
            vault.add_pair(s, "local", 2048, self.password)
        path = self.path / "keys.vault"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        for item in [
            root.encode(),
            bytes.fromhex(root),
            self.password,
            b"BEGIN PUBLIC KEY",
            b"PRIVATE KEY",
        ]:
            self.assertNotIn(item, path.read_bytes())
        with self.assertRaises(InvalidTag):
            vault.unseal(path, os.urandom(24))
        path.write_bytes(flip(path.read_bytes(), -1))
        with self.assertRaises(InvalidTag):
            vault.unseal(path, self.password)

    def test_rotate_and_keep_decryption(self):
        with vault.locked(self.path, self.password, True) as s:
            old = vault.new_key(s, 128)
            key, kid = vault.reserve(s)
            b = sym.encrypt(key, kid, b"archive")
            new = vault.new_key(s, 256, rotate=True)
        with vault.locked(self.path, self.password) as s:
            self.assertNotEqual(old, new)
            self.assertEqual(s["keys"][old]["uses"], 1)
            self.assertEqual(vault.reserve(s)[1].hex(), new)
            self.assertEqual(sym.decrypt(vault.old_key(s, kid), b), b"archive")

    def test_rotation_limits(self):
        store = {"keys": {}, "active": None}
        kid = vault.new_key(store, 256)
        entry = store["keys"][kid]
        entry["uses"] = vault.MAX_USES - 1
        vault.reserve(store)
        with self.assertRaises(ValueError):
            vault.reserve(store)
        entry["uses"] = 0
        entry["created"] -= vault.MAX_AGE
        with self.assertRaises(ValueError):
            vault.reserve(store)

    def test_no_overwrite(self):
        path = self.path / "input"
        vault.write_new(path, b"original")
        with self.assertRaises(FileExistsError):
            vault.write_new(path, b"changed")
        self.assertEqual(path.read_bytes(), b"original")

    def test_rollback_on_error(self):
        with self.assertRaises(RuntimeError):
            with vault.locked(self.path, self.password, True) as s:
                vault.new_key(s, 128)
                raise RuntimeError("cancel")
        self.assertFalse((self.path / "keys.vault").exists())

    def test_end_to_end_cli_and_log(self):
        rows, audit = demo.run()
        self.assertEqual(sum(x["status"] == "error" for x in rows), 9)
        self.assertEqual(len(rows), len(audit.splitlines()))

    def test_import_encrypted_key_into_new_vault(self):
        import cli
        from contextlib import redirect_stdout
        from io import StringIO

        key = asym.generate(2048)
        pwd = secrets.token_urlsafe(20)
        local = secrets.token_urlsafe(20)
        backup = self.path / "backup.pem"
        vault.write_new(backup, asym.private_pem(key, pwd.encode()))
        home = self.path / "new"
        args = ["--home", str(home), "rsa", "import", "--name", "new", "-i", str(backup)]
        with redirect_stdout(StringIO()), patch("cli.getpass", side_effect=[local, local, pwd]):
            self.assertEqual(cli.main(args), 0)
        with vault.locked(home, local.encode()) as s:
            restored = asym.load_priv(s["rsa"]["new"]["private"].encode(), local.encode())
            self.assertEqual(restored.public_key(), key.public_key())

    def test_reject_invalid_key_length(self):
        with self.assertRaises(ValueError):
            sym.encrypt(bytes(17), bytes(16), b"message")

    def test_reject_plaintext_private_import(self):
        from contextlib import redirect_stdout
        from io import StringIO
        import cli

        path = self.path / "bad.pem"
        vault.write_new(path, b"-----BEGIN PRIVATE KEY-----\ninvalid")
        with redirect_stdout(StringIO()), patch("cli.getpass") as prompt:
            self.assertEqual(
                cli.main(
                    ["--home", str(self.path), "rsa", "import", "--name", "test", "-i", str(path)]
                ),
                2,
            )
            prompt.assert_not_called()
