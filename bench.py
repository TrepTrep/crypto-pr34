"""Time isolated cryptographic operations, not disk I/O or interactive input."""

import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
from secrets import token_bytes
from statistics import median
from time import perf_counter_ns
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
import asym
import sym
import hybrid


def run(dest, repeats=9):
    if not 3 <= repeats <= 51 or repeats % 2 == 0:
        raise ValueError("Use an odd number of trials from 3 to 51")
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=False)
    raw, summary = [], []

    def measure(label, bits, length, operation, fn, count=None):
        values = []
        fn()  # warm-up
        for trial in range(1, (count or repeats) + 1):
            start = perf_counter_ns()
            result = fn()
            elapsed = perf_counter_ns() - start
            values.append(elapsed)
            raw.append([label, bits, length, operation, trial, elapsed])
        mid = median(values)
        summary.append(
            [
                label,
                bits,
                length,
                operation,
                len(values),
                f"{mid / 1e6:.6f}",
                f"{min(values) / 1e6:.6f}",
                f"{max(values) / 1e6:.6f}",
                f"{length / 2**20 * 1e9 / mid:.3f}" if length else "",
            ]
        )
        return result

    def cycle(label, bits, data, enc, dec):
        packet = measure(label, bits, len(data), "enc", lambda: enc(data))
        clear = measure(label, bits, len(data), "dec", lambda: dec(packet))
        if clear != data:
            raise RuntimeError("Round trip failed")

    blocks = {n: token_bytes(n) for n in (1024, 2**20, 10 * 2**20)}
    for bits in sym.BITS:
        root, kid = token_bytes(bits // 8), token_bytes(16)
        for mode in sym.MODES:
            for data in blocks.values():
                cycle(
                    "AES-" + mode.upper(),
                    bits,
                    data,
                    lambda x: sym.encrypt(root, kid, x, mode),
                    lambda x: sym.decrypt(root, x),
                )
    for bits in asym.BITS:
        priv = measure("RSA", bits, 0, "keygen", lambda: asym.generate(bits), 3)
        pub = priv.public_key()
        for n in (32, 128):
            cycle(
                "OAEP",
                bits,
                token_bytes(n),
                lambda x: asym.encrypt(pub, x),
                lambda x: asym.decrypt(priv, x),
            )
        signer = asym.generate(bits)
        verifier = signer.public_key()
        data = blocks[1024]
        sig = measure("PSS", bits, len(data), "sign", lambda: asym.sign(signer, data))
        measure("PSS", bits, len(data), "verify", lambda: asym.verify(verifier, data, sig))
        for n in (1024, 2**20, 10 * 2**20):
            cycle(
                "HYBRID",
                bits,
                blocks[n],
                lambda x: hybrid.encrypt(pub, x),
                lambda x: hybrid.decrypt(priv, x),
            )

    cols = ["algorithm", "key_bits", "bytes", "operation"]
    for filename, fields, rows in [
        ("raw.csv", ["trial", "ns"], raw),
        ("summary.csv", ["trials", "median_ms", "min_ms", "max_ms", "MiB_s"], summary),
    ]:
        with (dest / filename).open("x", newline="") as out:
            writer = csv.writer(out)
            writer.writerow(cols + fields)
            writer.writerows(rows)
    info = dict(
        utc=datetime.now(timezone.utc).isoformat(),
        python=platform.python_version(),
        os=platform.system(),
        machine=platform.machine(),
        cryptography=cryptography.__version__,
        openssl=backend.openssl_version_text(),
        clock="perf_counter_ns",
        repeats=repeats,
        keygen_repeats=3,
        warmup=1,
        observations=len(raw),
        groups=len(summary),
        scope="memory only; containers include KDF, nonce and integrity",
    )
    (dest / "environment.json").write_text(json.dumps(info, indent=2) + "\n")
    return info


if __name__ == "__main__":
    print(run("measurements"))
