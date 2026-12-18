"""Only a fixed allowlist is persisted; never record arguments or exception text."""

from datetime import datetime, timezone
import json
import os


def record(home, event):
    logs = home / "logs"
    logs.mkdir(mode=0o700, exist_ok=True)
    if logs.is_symlink():
        raise PermissionError
    fields = ("operation", "algorithm", "bits", "bytes_in", "status", "ms", "crypto_ms", "reason")
    row = {k: event[k] for k in fields if k in event}
    row["utc"] = datetime.now(timezone.utc).isoformat()
    fd = os.open(
        logs / "crypto.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(fd, "a") as log:
        log.write(json.dumps(row, ensure_ascii=False) + "\n")
