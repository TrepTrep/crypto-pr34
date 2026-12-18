"""Check the supplied 18-byte course sample through the CLI, using disposable keys."""

from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from unittest.mock import patch

import cli


SAMPLE = Path(__file__).resolve().parent / "data" / "sample.txt"
EXPECTED = "c89a7382b7f324864b5f722d4e103d5bf91bab3ecefde47860669f8ceed40de5"


def check():
    original = SAMPLE.read_bytes()
    if sha256(original).hexdigest() != EXPECTED:
        raise ValueError("Course sample differs from the original")
    results = {}
    with TemporaryDirectory() as directory:
        folder = Path(directory)
        state = folder / "state"
        password = secrets.token_urlsafe(24)

        def invoke(*args, expected=0):
            output = StringIO()
            with patch("cli.getpass", return_value=password), redirect_stdout(output):
                code = cli.main(["--home", str(state), *map(str, args)])
            event = json.loads(output.getvalue())
            if code != expected or event.get("warning"):
                raise RuntimeError(event.get("reason", "Unexpected CLI result"))
            if code == 2 and event.get("reason") != "authentication_or_format":
                raise RuntimeError("Unexpected rejection")
            return code

        invoke("sym", "new", "--bits", "256")
        for name in ("receiver", "author"):
            invoke("rsa", "gen", "--name", name, "--bits", "3072")
            invoke("rsa", "export", "--name", name, "-o", folder / (name + ".pem"))

        for mode in ("gcm", "cbc", "rsa", "hybrid"):
            target = folder / (mode + ".enc")
            restored = folder / (mode + ".txt")
            if mode in ("gcm", "cbc"):
                encrypt = ["sym", "enc", "--mode", mode]
                decrypt = ["sym", "dec"]
            else:
                encrypt = [mode, "enc", "--public", folder / "receiver.pem"]
                decrypt = [mode, "dec", "--name", "receiver"]
            invoke(*encrypt, "-i", SAMPLE, "-o", target)
            invoke(*decrypt, "-i", target, "-o", restored)
            data = restored.read_bytes()
            if data != original:
                raise RuntimeError("Round trip failed for " + mode)
            results[mode] = {
                "encrypted_bytes": target.stat().st_size,
                "restored_bytes": len(data),
                "sha256": sha256(data).hexdigest(),
                "equal": True,
            }
            if mode == "cbc":
                changed = bytearray(target.read_bytes())
                changed[-1] ^= 1
                damaged = folder / "changed.enc"
                damaged.write_bytes(changed)
                refused = folder / "refused.txt"
                results[mode]["changed_mac_exit"] = invoke(
                    *decrypt, "-i", damaged, "-o", refused, expected=2
                )
                if refused.exists():
                    raise RuntimeError("Plaintext released on MAC failure")

        signature = folder / "sample.sig"
        invoke("rsa", "sign", "--name", "author", "-i", SAMPLE, "-o", signature)
        verify = ["rsa", "verify", "--public", folder / "author.pem", "--signature", signature]
        changed_file = folder / "changed.txt"
        changed_file.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        pss = {
            "signature_bytes": signature.stat().st_size,
            "valid_exit": invoke(*verify, "-i", SAMPLE),
            "changed_message_exit": invoke(*verify, "-i", changed_file, expected=2),
        }
        log = (state / "logs" / "crypto.jsonl").read_text().splitlines()
        if len(log) != 17 or sum(json.loads(x)["status"] == "error" for x in log) != 2:
            raise RuntimeError("Unexpected audit stream")
    return {
        "file": "data/sample.txt",
        "bytes": len(original),
        "sha256": EXPECTED,
        "roundtrips": results,
        "rsa_pss": pss,
        "log_entries": len(log),
    }


if __name__ == "__main__":
    print(json.dumps(check(), indent=2))
