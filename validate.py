"""Check the coverage and all summary statistics against raw samples."""

import csv
import json
from pathlib import Path
from statistics import median
import sys


def validate(folder):
    folder = Path(folder)
    meta = json.loads((folder / "environment.json").read_text())
    groups = {}

    def ident(r):
        return r["algorithm"], int(r["key_bits"]), int(r["bytes"]), r["operation"]

    def check(condition):
        if not condition:
            raise ValueError("Invalid measurement set")

    with (folder / "raw.csv").open(newline="") as raw:
        for r in csv.DictReader(raw):
            seq = groups.setdefault(ident(r), [])
            check(int(r["trial"]) == len(seq) + 1 and int(r["ns"]) > 0)
            seq.append(int(r["ns"]))
    expected = set()
    for a, bits, sizes, ops in [
        ("AES-CBC", (128, 192, 256), (1024, 2**20, 10 * 2**20), ("enc", "dec")),
        ("AES-GCM", (128, 192, 256), (1024, 2**20, 10 * 2**20), ("enc", "dec")),
        ("RSA", (2048, 3072, 4096), (0,), ("keygen",)),
        ("OAEP", (2048, 3072, 4096), (32, 128), ("enc", "dec")),
        ("PSS", (2048, 3072, 4096), (1024,), ("sign", "verify")),
        ("HYBRID", (2048, 3072, 4096), (1024, 2**20, 10 * 2**20), ("enc", "dec")),
    ]:
        expected.update((a, k, n, op) for k in bits for n in sizes for op in ops)
    check(set(groups) == expected and len(groups) == meta["groups"])
    check(sum(map(len, groups.values())) == meta["observations"])
    with (folder / "summary.csv").open(newline="") as summary:
        for r in csv.DictReader(summary):
            key = ident(r)
            seq = groups.pop(key)
            check(len(seq) == int(r["trials"]) == (3 if key[-1] == "keygen" else meta["repeats"]))
            for stat, fn in [("median_ms", median), ("min_ms", min), ("max_ms", max)]:
                check(r[stat] == f"{fn(seq)/1e6:.6f}")
            check(r["MiB_s"] == (f"{key[2]/2**20*1e9/median(seq):.3f}" if key[2] else ""))
    check(not groups)
    print("Verified", meta["groups"], "groups and", meta["observations"], "measurements")


if __name__ == "__main__":
    validate(sys.argv[1])
