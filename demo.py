"""Run the real CLI handlers with randomly generated, non-interactive test input."""

from contextlib import redirect_stdout
from unittest.mock import patch
from io import StringIO
import json
from pathlib import Path
import secrets
import tempfile
import cli


def run():
    events = []
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        home = work / "state"
        password = secrets.token_urlsafe(24)

        def invoke(args, failure=False, bad_password=False):
            command = ["--home", str(home)] + [
                str(work / a[1:]) if a.startswith("@") else a for a in args.split()
            ]
            stream = StringIO()
            with patch(
                "cli.getpass", return_value=secrets.token_urlsafe(24) if bad_password else password
            ):
                with redirect_stdout(stream):
                    rc = cli.main(command)
            if rc != (2 if failure else 0):
                raise RuntimeError(args + " " + stream.getvalue())
            event = json.loads(stream.getvalue())
            if failure and "-o" in command and event.get("reason") != "output_exists":
                if Path(command[command.index("-o") + 1]).exists():
                    raise RuntimeError("Output appeared on failure")
            events.append(
                {
                    "command": args.replace("@", ""),
                    "test_password": "wrong" if bad_password else "normal",
                    **{k: v for k, v in event.items() if k not in ("key_id", "fingerprint")},
                }
            )
            return event

        clear = "Захищене повідомлення для ПР 3–4.".encode()
        (work / "note.txt").write_bytes(clear)
        invoke("sym new --bits 256")
        for mode in ["gcm", "cbc"]:
            invoke(f"sym enc --mode {mode} -i @note.txt -o @{mode}.enc")
        invoke("sym status")
        invoke("sym rotate --bits 256")
        for mode in ["gcm", "cbc"]:
            invoke(f"sym dec -i @{mode}.enc -o @{mode}.txt")
        invoke("rsa gen --bits 3072 --name receiver")
        invoke("rsa gen --bits 3072 --name author")
        invoke("rsa export --name receiver -o @receiver.pem")
        invoke("rsa export --name receiver --kind private -o @protected.pem")
        invoke("rsa export --name author -o @author.pem")
        invoke("rsa enc --public @receiver.pem -i @note.txt -o @rsa.enc")
        invoke("rsa dec --name receiver -i @rsa.enc -o @rsa.txt")
        invoke("hybrid enc --public @receiver.pem -i @note.txt -o @hybrid.enc")
        invoke("rsa sign --name author -i @hybrid.enc -o @note.sig")
        invoke("rsa verify --public @author.pem -i @hybrid.enc --signature @note.sig")
        invoke("hybrid dec --name receiver -i @hybrid.enc -o @hybrid.txt")
        for label in ("gcm", "cbc", "rsa", "hybrid"):
            if (work / (label + ".txt")).read_bytes() != clear:
                raise RuntimeError("Mismatched plaintext")
        for mode in ["gcm", "cbc", "hybrid"]:
            corrupted = bytearray((work / (mode + ".enc")).read_bytes())
            corrupted[-1] ^= 1
            (work / "changed.enc").write_bytes(corrupted)
            action = "hybrid dec --name receiver" if mode == "hybrid" else "sym dec"
            invoke(action + " -i @changed.enc -o @refused.txt", True)
        invoke("rsa verify --public @author.pem -i @changed.enc --signature @note.sig", True)
        invoke("rsa dec --name author -i @rsa.enc -o @refused.txt", True)
        invoke("sym dec -i @gcm.enc -o @refused.txt", True, True)
        invoke("rsa enc --public @note.txt -i @note.txt -o @refused.txt", True)
        invoke("sym enc -i @missing.txt -o @refused.txt", True)
        invoke("sym enc -i @note.txt -o @note.txt", True)
        if (work / "note.txt").read_bytes() != clear:
            raise RuntimeError("Input was overwritten")
        audit = (home / "logs/crypto.jsonl").read_text()
        if any(
            s in audit
            for s in [password, clear.decode(), folder, "note.txt", "receiver", "PRIVATE KEY"]
        ):
            raise RuntimeError("Sensitive log content")
        if len(audit.splitlines()) != len(events):
            raise RuntimeError("Incomplete log")
    return events, audit


if __name__ == "__main__":
    records, audit = run()
    print(json.dumps({"identical_roundtrips": 4, "events": records}, ensure_ascii=False, indent=2))
