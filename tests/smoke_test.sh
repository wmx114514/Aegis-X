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

printf 'Aegis-X 2.8 smoke test\nBinary data follows:\n' > "$TMP/plain.bin"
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
