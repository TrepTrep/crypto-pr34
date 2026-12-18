"""Single-file encryption and detached signatures for a local teaching lab."""

import argparse
from getpass import getpass
import json
import os
from pathlib import Path
import re
import sys
from time import perf_counter_ns
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
import asym
import bench
import hybrid
import logger
import sym
import vault

LIMIT = 32 * 1024 * 1024


class InputError(Exception):
    pass


def read(path, limit=LIMIT):
    if not path.is_file():
        raise FileNotFoundError
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise InputError("size_limit")
    return data


def parser():
    root = argparse.ArgumentParser(description="ПР 3–4 • Захист окремого файлу")
    root.add_argument("--home", type=Path, default=Path(".crypto"), help="Приватний каталог 0700")
    family = root.add_subparsers(dest="group", required=True)
    actions = {}
    for group, ops in {
        "sym": "new rotate status enc dec",
        "rsa": "gen import export enc dec sign verify",
        "hybrid": "enc dec",
    }.items():
        sub = family.add_parser(group).add_subparsers(dest="op", required=True)
        for op in ops.split():
            actions[group, op] = sub.add_parser(op)
    for (group, op), cmd in actions.items():
        if op in ("new", "rotate", "gen"):
            choices = sym.BITS if group == "sym" else asym.BITS
            cmd.add_argument(
                "--bits", type=int, choices=choices, default=256 if group == "sym" else 3072
            )
        if group != "sym" and op in ("gen", "import", "export", "dec", "sign"):
            cmd.add_argument("--name", required=True, help="Назва пари у сховищі")
        if op == "export":
            cmd.add_argument("--kind", choices=["public", "private"], default="public")
        if group != "sym" and op in ("enc", "verify"):
            cmd.add_argument("--public", type=Path, required=True, help="Публічний ключ PEM")
        if group == "sym" and op == "enc":
            cmd.add_argument("--mode", choices=list(sym.MODES), default="gcm")
        if op in ("enc", "dec", "sign", "verify", "import"):
            cmd.add_argument("-i", "--input", type=Path, required=True)
        if op == "verify":
            cmd.add_argument("--signature", type=Path, required=True)
        if op in ("enc", "dec", "sign", "export"):
            cmd.add_argument("-o", "--output", type=Path, required=True)
    b = family.add_parser("bench")
    b.add_argument("--dest", type=Path, default=Path("measurements"))
    b.add_argument("--repeats", type=int, default=9)
    return root


def execute(a, event):
    def timed(fn, *args):
        start = perf_counter_ns()
        try:
            return fn(*args)
        finally:
            event["crypto_ms"] = round((perf_counter_ns() - start) / 1e6, 6)

    g, op = a.group, getattr(a, "op", "run")
    if g == "bench":
        event.update(algorithm="AES/RSA/CHYB")
        event.update(bench.run(a.dest, a.repeats))
        return
    if hasattr(a, "name") and not re.fullmatch("[a-zA-Z0-9_-]{1,40}", a.name):
        raise InputError("invalid_label")
    if hasattr(a, "output"):
        if a.output.is_symlink() or a.output.exists():
            raise FileExistsError
        if a.output.resolve().is_relative_to(a.home.resolve()):
            raise InputError("protected_directory")
    if hasattr(a, "input"):
        data = read(a.input, LIMIT + 1024 if op == "dec" else LIMIT)
        event["bytes_in"] = len(data)
    if op == "import":
        if len(data) > 16384 or not data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
            raise InputError("invalid_encrypted_pem")
    if hasattr(a, "public"):
        try:
            public = asym.load_pub(read(a.public, 16384))
        except (TypeError, ValueError, UnsupportedAlgorithm):
            raise InputError("invalid_public_pem") from None
        event.update(bits=public.key_size, fingerprint=asym.fingerprint(public))
        if g == "hybrid":
            event.update(algorithm="RSA-OAEP + AES-256-GCM")
            result = timed(hybrid.encrypt, public, data)
        elif op == "enc":
            event.update(algorithm="RSA-OAEP-SHA256")
            if len(data) > asym.capacity(public):
                raise InputError("oaep_too_long_use_hybrid")
            result = timed(asym.encrypt, public, data)
        else:
            event.update(algorithm="RSA-PSS-SHA256")
            timed(asym.verify, public, data, read(a.signature, 1024))
            return
    else:
        password = getpass("Пароль сховища: ").encode()
        if not 12 <= len(password) <= 1024:
            raise InputError("password_length")
        if op in ("new", "gen", "import") and not (a.home / "keys.vault").exists():
            if getpass("Повторіть пароль: ").encode() != password:
                raise InputError("password_mismatch")
        with vault.locked(a.home, password, create=op in ("new", "gen", "import")) as store:
            if g == "sym":
                if op in ("new", "rotate"):
                    event.update(
                        algorithm="AES",
                        bits=a.bits,
                        key_id=vault.new_key(store, a.bits, op == "rotate"),
                    )
                    return
                if op == "status":
                    kid = store["active"]
                    entry = store["keys"][kid]
                    event.update(
                        algorithm="AES",
                        bits=len(entry["key"]) * 4,
                        key_id=kid,
                        uses=entry["uses"],
                        created=entry["created"],
                    )
                    return
                if op == "enc":
                    try:
                        root, kid = vault.reserve(store)
                    except ValueError:
                        raise InputError("rotation_required_or_no_key") from None
                    mode = a.mode
                else:
                    mode, _, kid, _ = sym.header(data)
                    root = vault.old_key(store, kid)
                event.update(
                    algorithm="AES-GCM" if mode == "gcm" else "AES-CBC+HMAC-SHA256",
                    bits=len(root) * 8,
                )
            elif op == "import":
                if a.name in store["rsa"]:
                    raise InputError("label_exists")
                key = asym.load_priv(data, getpass("Пароль PEM: ").encode())
                pub = key.public_key()
                store["rsa"][a.name] = {
                    "public": asym.public_pem(pub).decode(),
                    "private": asym.private_pem(key, password).decode(),
                }
                event.update(
                    algorithm="PKCS8-encrypted",
                    bits=key.key_size,
                    fingerprint=asym.fingerprint(pub),
                )
                return
            elif op == "gen":
                event.update(
                    algorithm="RSA",
                    bits=a.bits,
                    fingerprint=vault.add_pair(store, a.name, a.bits, password),
                )
                return
            else:
                pair = store["rsa"][a.name]
                key = asym.load_priv(pair["private"].encode(), password)
                event.update(bits=key.key_size)
                if op == "export":
                    event["algorithm"] = "SPKI" if a.kind == "public" else "PKCS8-encrypted"
                    result = pair[a.kind].encode()
                elif op == "sign":
                    event["algorithm"] = "RSA-PSS-SHA256"
                    result = timed(asym.sign, key, data)
                elif g == "hybrid":
                    event["algorithm"] = "RSA-OAEP + AES-256-GCM"
                    result = timed(hybrid.decrypt, key, data)
                else:
                    event["algorithm"] = "RSA-OAEP-SHA256"
                    result = timed(asym.decrypt, key, data)
        if g == "sym":
            # The key reservation is durably committed before emitting ciphertext.
            result = (
                timed(sym.encrypt, root, kid, data, mode)
                if op == "enc"
                else timed(sym.decrypt, root, data)
            )
    if op == "dec" and len(result) > LIMIT:
        raise InputError("size_limit")
    vault.write_new(a.output, result)


def main(argv=None):
    a = parser().parse_args(argv)
    event = {"operation": a.group + "." + getattr(a, "op", "run"), "status": "error"}
    start = perf_counter_ns()
    try:
        a.home.mkdir(mode=0o700, exist_ok=True)
        if (
            a.home.is_symlink()
            or a.home.stat().st_mode & 0o077
            or a.home.stat().st_uid != os.getuid()
        ):
            raise PermissionError
        execute(a, event)
        event["status"] = "ok"
    except InputError as exc:
        event["reason"] = str(exc)
    except FileNotFoundError:
        event["reason"] = "missing_file_or_vault"
    except FileExistsError:
        event["reason"] = "output_exists"
    except (OSError, EOFError):
        event["reason"] = "io_or_permissions"
    except (ValueError, TypeError, KeyError, InvalidSignature, InvalidTag, UnsupportedAlgorithm):
        event["reason"] = "authentication_or_format"
    event["ms"] = round((perf_counter_ns() - start) / 1e6, 3)
    try:
        if (
            a.home.is_symlink()
            or a.home.stat().st_mode & 0o077
            or a.home.stat().st_uid != os.getuid()
        ):
            raise PermissionError
        logger.record(a.home, event)
    except OSError:
        event["warning"] = "log_unavailable"
    print(json.dumps(event, ensure_ascii=False))
    return 0 if event["status"] == "ok" else 2


if __name__ == "__main__":
    sys.exit(main())
