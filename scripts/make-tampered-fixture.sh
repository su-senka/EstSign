#!/usr/bin/env bash
# Builds tests/fixtures/tampered-ecdsa-lt.asice by flipping one bit in test.txt. Everything else
# is copied as is, so the only failure is the digest. Deterministic, same input gives the same
# bytes.
set -euo pipefail

cd "$(dirname "$0")/.."

SOURCE="tests/fixtures/ecdsa-lt.asice"
TARGET="tests/fixtures/tampered-ecdsa-lt.asice"
TAMPERED_ENTRY="test.txt"

python3 - "$SOURCE" "$TARGET" "$TAMPERED_ENTRY" <<'PYEOF'
import sys
import zipfile

source, target, tampered_entry = sys.argv[1:4]

with zipfile.ZipFile(source, "r") as src:
    entries = src.infolist()
    if tampered_entry not in [e.filename for e in entries]:
        raise SystemExit(f"{tampered_entry} not found in {source}")

    with zipfile.ZipFile(target, "w") as dst:
        for info in entries:
            data = src.read(info.filename)
            if info.filename == tampered_entry:
                data = bytearray(data)
                data[0] ^= 0x01
                data = bytes(data)

            new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            new_info.compress_type = info.compress_type
            new_info.external_attr = info.external_attr
            dst.writestr(new_info, data, compress_type=info.compress_type)

print(f"Wrote {target}")
PYEOF
