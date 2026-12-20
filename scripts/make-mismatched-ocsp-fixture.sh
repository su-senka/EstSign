#!/usr/bin/env bash
# Builds tests/fixtures/mismatched-ocsp-ecdsa-lt.asice: ecdsa-lt.asice with its
# EncapsulatedOCSPValue swapped for rsa-lt.asice's. That's a valid, signed, status-good OCSP
# response about a different cert, i.e. the negative control for the CertID check.
#
# RevocationValues are unsigned properties, so nothing else breaks. The donor response is also
# older than the timestamp (2018 vs 2024), so expect an ordering error as well.
#
# Deterministic, everything else is copied byte for byte.
set -euo pipefail

cd "$(dirname "$0")/.."

SOURCE="tests/fixtures/ecdsa-lt.asice"
DONOR="tests/fixtures/rsa-lt.asice"
TARGET="tests/fixtures/mismatched-ocsp-ecdsa-lt.asice"

python3 - "$SOURCE" "$DONOR" "$TARGET" <<'PYEOF'
import re
import sys
import zipfile

source, donor, target = sys.argv[1:4]
SIGNATURE = "META-INF/signatures0.xml"
PATTERN = r"(<xades:EncapsulatedOCSPValue[^>]*>)([^<]+)(</xades:EncapsulatedOCSPValue>)"

with zipfile.ZipFile(donor) as d:
    donor_match = re.search(PATTERN, d.read(SIGNATURE).decode())
    if donor_match is None:
        raise SystemExit(f"{donor} has no xades:EncapsulatedOCSPValue")

with zipfile.ZipFile(source) as src:
    signature = src.read(SIGNATURE).decode()
    match = re.search(PATTERN, signature)
    if match is None:
        raise SystemExit(f"{source} has no xades:EncapsulatedOCSPValue")
    if match.group(2) == donor_match.group(2):
        raise SystemExit("source and donor carry the same OCSP response — nothing to swap")

    patched = signature[:match.start(2)] + donor_match.group(2) + signature[match.end(2):]

    with zipfile.ZipFile(target, "w") as dst:
        for info in src.infolist():
            data = patched.encode() if info.filename == SIGNATURE else src.read(info.filename)
            new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            new_info.compress_type = info.compress_type
            new_info.external_attr = info.external_attr
            dst.writestr(new_info, data, compress_type=info.compress_type)

print(f"Wrote {target}")
PYEOF
