#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./aegis}"
if [[ ! -x "$BIN" ]]; then
  echo "ERROR: executable not found or not executable: $BIN" >&2
  echo "Build Aegis-X first, then run: bash tests/smoke_test.sh ./aegis" >&2
  exit 2
fi

TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

mkdir -p "$TMP/keys"
"$BIN" keygen "$TMP/keys"

printf 'Aegis-X 2.9 smoke test\nBinary data follows:\n' > "$TMP/plain.bin"
printf '\000\001\002\177\200\377' >> "$TMP/plain.bin"

"$BIN" encrypt \
  "$TMP/keys/recipient_mlkem.pub.pem" \
  "$TMP/keys/recipient_x25519.pub.pem" \
  "$TMP/keys/sender_mldsa.pem" \
  "$TMP/plain.bin" "$TMP/message.ax"

"$BIN" decrypt \
  "$TMP/keys/recipient_mlkem.pem" \
  "$TMP/keys/recipient_x25519.pem" \
  "$TMP/keys/sender_mldsa.pub.pem" \
  "$TMP/message.ax" "$TMP/recovered.bin"

cmp "$TMP/plain.bin" "$TMP/recovered.bin"
echo "PASS: encryption/decryption round trip"

# A different recipient key pair must not accept this envelope.
"$BIN" keygen "$TMP/otherkeys"
if "$BIN" decrypt \
  "$TMP/otherkeys/recipient_mlkem.pem" \
  "$TMP/otherkeys/recipient_x25519.pem" \
  "$TMP/keys/sender_mldsa.pub.pem" \
  "$TMP/message.ax" "$TMP/wrong_recipient.bin"; then
  echo "FAIL: envelope accepted by a different recipient key pair" >&2
  exit 1
fi
echo "PASS: wrong recipient key pair rejected"

# The ciphertext itself is covered by the ML-DSA signature.
cp "$TMP/message.ax" "$TMP/tampered_ciphertext.ax"
python3 - "$TMP/tampered_ciphertext.ax" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
data = bytearray(p.read_bytes())
ciphertext_offset = 4 + 4 + 2 + 2 + 4 + 8 + 32 + 32 + 1120 + 3309 + 4
if len(data) <= ciphertext_offset:
    raise SystemExit("envelope has no ciphertext byte to modify")
data[ciphertext_offset] ^= 0x01
p.write_bytes(data)
PY

if "$BIN" decrypt \
  "$TMP/keys/recipient_mlkem.pem" \
  "$TMP/keys/recipient_x25519.pem" \
  "$TMP/keys/sender_mldsa.pub.pem" \
  "$TMP/tampered_ciphertext.ax" "$TMP/should_not_exist_ciphertext.bin"; then
  echo "FAIL: modified ciphertext was accepted" >&2
  exit 1
fi
echo "PASS: modified ciphertext rejected by signature check"

cp "$TMP/message.ax" "$TMP/tampered.ax"
python3 - "$TMP/tampered.ax" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
data = bytearray(p.read_bytes())
if not data:
    raise SystemExit("empty envelope")
data[-1] ^= 0x01
p.write_bytes(data)
PY

if "$BIN" decrypt \
  "$TMP/keys/recipient_mlkem.pem" \
  "$TMP/keys/recipient_x25519.pem" \
  "$TMP/keys/sender_mldsa.pub.pem" \
  "$TMP/tampered.ax" "$TMP/should_not_exist.bin"; then
  echo "FAIL: tampered envelope was accepted" >&2
  exit 1
fi

echo "PASS: modified envelope rejected"
echo "Smoke tests passed. This is not a security audit."
