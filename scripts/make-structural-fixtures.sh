#!/usr/bin/env bash
# Builds the two structural negative controls from tests/fixtures/ecdsa-lt.asice:
#
#   missing-file-ecdsa-lt.asice  test.txt removed. The reference and the manifest row now point
#                                at nothing, you can't have one without the other.
#   extra-file-ecdsa-lt.asice    unsigned.txt added with a manifest row, so the only problem is
#                                that nothing signs it. The manifest isn't signed in this profile,
#                                so an attacker would add the row too.
#
# Deterministic: entries keep the source's timestamps and compression, the added one borrows
# test.txt's timestamp.
set -euo pipefail

cd "$(dirname "$0")/.."

SOURCE="tests/fixtures/ecdsa-lt.asice"
MISSING_TARGET="tests/fixtures/missing-file-ecdsa-lt.asice"
EXTRA_TARGET="tests/fixtures/extra-file-ecdsa-lt.asice"
SIGNED_ENTRY="test.txt"
ADDED_ENTRY="unsigned.txt"

python3 - "$SOURCE" "$MISSING_TARGET" "$EXTRA_TARGET" "$SIGNED_ENTRY" "$ADDED_ENTRY" <<'PYEOF'
import sys
import zipfile

source, missing_target, extra_target, signed_entry, added_entry = sys.argv[1:6]

MANIFEST = "META-INF/manifest.xml"
ADDED_CONTENT = b"This file was never signed.\n"
ADDED_MEDIA_TYPE = "text/plain"


def copy_info(info):
    new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
    new_info.compress_type = info.compress_type
    new_info.external_attr = info.external_attr
    return new_info


with zipfile.ZipFile(source, "r") as src:
    entries = src.infolist()
    names = [e.filename for e in entries]
    for required in (signed_entry, MANIFEST):
        if required not in names:
            raise SystemExit(f"{required} not found in {source}")
    if added_entry in names:
        raise SystemExit(f"{added_entry} already exists in {source}")

    # 1. Drop the signed file, copy the rest as is.
    with zipfile.ZipFile(missing_target, "w") as dst:
        for info in entries:
            if info.filename == signed_entry:
                continue
            dst.writestr(copy_info(info), src.read(info.filename), compress_type=info.compress_type)

    # 2. Add an unsigned file plus its manifest row. String edit, not an XML rewrite, so the rest
    #    of the manifest stays byte-identical.
    manifest = src.read(MANIFEST)
    closing = b"</manifest:manifest>"
    if not manifest.rstrip().endswith(closing):
        raise SystemExit(f"{MANIFEST} does not end with {closing.decode()}")
    row = (
        f'<manifest:file-entry manifest:full-path="{added_entry}" '
        f'manifest:media-type="{ADDED_MEDIA_TYPE}"/>'
    ).encode()
    patched_manifest = manifest.rstrip().replace(closing, row + closing)

    with zipfile.ZipFile(extra_target, "w") as dst:
        for info in entries:
            data = patched_manifest if info.filename == MANIFEST else src.read(info.filename)
            dst.writestr(copy_info(info), data, compress_type=info.compress_type)
            if info.filename == signed_entry:
                # Next to the other data files, not after META-INF/.
                added_info = zipfile.ZipInfo(added_entry, date_time=info.date_time)
                added_info.compress_type = info.compress_type
                added_info.external_attr = info.external_attr
                dst.writestr(added_info, ADDED_CONTENT, compress_type=info.compress_type)

print(f"Wrote {missing_target}")
print(f"Wrote {extra_target}")
PYEOF
