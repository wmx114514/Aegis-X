#!/usr/bin/env python3
"""Generate a local, test-only Aegis-X 2.9 interoperability fixture bundle.

The bundle contains disposable private keys. Never use them for real accounts,
production messages, or sensitive data, and do not commit generated bundles.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


FILES = (
    "recipient_mlkem.pem",
    "recipient_mlkem.pub.pem",
    "recipient_x25519.pem",
    "recipient_x25519.pub.pem",
    "sender_mldsa.pem",
    "sender_mldsa.pub.pem",
)

def run(args: list[str]) -> None:
    subprocess.run(args, check=True)

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create a disposable C-generated Aegis-X 2.9 test vector bundle."
    )
    parser.add_argument("--bin", default="./aegis", help="Path to the compiled Aegis-X CLI")
    parser.add_argument("--out", default="aegis-x-2.9-test-vectors",
                        help="Output directory (must not already exist)")
    args = parser.parse_args()

    binary = Path(args.bin).resolve()
    out = Path(args.out).resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error(f"CLI not found or not executable: {binary}")
    if out.exists():
        parser.error(f"output already exists; choose a new path: {out}")

    out.mkdir(parents=True)
    keys = out / "keys"
    keys.mkdir()
    try:
        run([str(binary), "keygen", str(keys)])

        # Include binary bytes and UTF-8 text so consumers test non-text handling too.
        plaintext = (
            b"Aegis-X 2.9 interoperability fixture\n"
            b"UTF-8: \xe4\xb8\xad\xe6\x96\x87\n"
            b"Binary: \x00\x01\x02\x7f\x80\xff\n"
        )
        plain_path = out / "plaintext.bin"
        envelope_path = out / "c_generated_envelope.ax"
        recovered_path = out / "c_recovered_plaintext.bin"
        plain_path.write_bytes(plaintext)

        run([
            str(binary), "encrypt",
            str(keys / "recipient_mlkem.pub.pem"),
            str(keys / "recipient_x25519.pub.pem"),
            str(keys / "sender_mldsa.pem"),
            str(plain_path), str(envelope_path),
        ])
        run([
            str(binary), "decrypt",
            str(keys / "recipient_mlkem.pem"),
            str(keys / "recipient_x25519.pem"),
            str(keys / "sender_mldsa.pub.pem"),
            str(envelope_path), str(recovered_path),
        ])
        if recovered_path.read_bytes() != plaintext:
            raise RuntimeError("C round-trip mismatch; refusing to write manifest")

        wire = envelope_path.read_bytes()
        fixed_prefix_len = 4 + 4 + 2 + 2 + 4 + 8 + 32 + 32 + 1120 + 3309
        if len(wire) < fixed_prefix_len + 4 + 16:
            raise RuntimeError("generated envelope is shorter than the 2.9 minimum")
        if wire[:4] != b"AXEN":
            raise RuntimeError("unexpected envelope magic")
        ciphertext_len = int.from_bytes(wire[fixed_prefix_len:fixed_prefix_len + 4], "big")
        if len(wire) != fixed_prefix_len + 4 + ciphertext_len + 16:
            raise RuntimeError("envelope length field does not match file size")

        tracked = [plain_path, envelope_path, recovered_path]
        tracked.extend(keys / name for name in FILES)
        manifest = {
            "format": "Aegis-X 2.9 local interoperability fixture",
            "warning": "TEST ONLY. Contains disposable private keys; never use in production.",
            "generation": "Randomized; regenerate to create a different fixture.",
            "protocol": {
                "version_hex": "00020002",
                "magic_ascii": "AXEN",
                "algorithm_id_hex": "0003",
                "header_length_bytes": 1204,
                "wire_prefix_before_ciphertext_length_bytes": fixed_prefix_len,
                "mlkem_ciphertext_bytes": 1088,
                "x25519_ephemeral_public_key_bytes": 32,
                "hybrid_ciphertext_bytes": 1120,
                "mldsa65_signature_bytes": 3309,
                "ciphertext_length_encoding": "uint32 big-endian",
                "gcm_tag_bytes": 16,
                "ciphertext_length_bytes": ciphertext_len,
                "envelope_length_bytes": len(wire),
            },
            "files": {
                str(p.relative_to(out)): {
                    "size_bytes": p.stat().st_size,
                    "sha256": sha256(p),
                }
                for p in tracked
            },
            "cross_implementation_checks": [
                "Browser decrypts c_generated_envelope.ax and matches plaintext.bin.",
                "Browser verifies the ML-DSA-65 signature using keys/sender_mldsa.pub.pem.",
                "Browser encrypts to the recipient public keys; the C CLI decrypts that envelope.",
                "Reject a changed header, ciphertext, tag, signature, or recipient key.",
            ],
        }
        (out / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        (out / "TEST_ONLY.txt").write_text(
            "TEST FIXTURE ONLY. This directory contains disposable private keys.\n"
            "Never use these keys for real identities, accounts, or messages.\n"
            "Do not upload this directory to a public repository or website.\n"
            "The manifest records hashes and lengths; it is not a security audit.\n",
            encoding="utf-8",
        )
        print(f"PASS: generated and C-round-trip-verified fixture bundle: {out}")
        print("Keep the bundle local. It contains test-only private keys.")
        return 0
    except Exception:
        shutil.rmtree(out, ignore_errors=True)
        raise

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: command failed with exit status {exc.returncode}", file=sys.stderr)
        raise SystemExit(exc.returncode or 1)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
