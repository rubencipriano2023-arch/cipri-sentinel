#!/usr/bin/env python3
"""Build a reproducible ZIP from the exact files listed in RELEASE_MANIFEST.json."""
from __future__ import annotations

import argparse
import hashlib
import json
import zipfile
from pathlib import Path

from verify_release import verify_manifest


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    version = (root / "VERSION").read_text(encoding="utf-8").strip()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=root.parent / f"CIPRI_SENTINEL_v{version}.zip")
    args = parser.parse_args()

    ok, errors = verify_manifest(root)
    if not ok:
        for error in errors:
            print(f"ERROR: {error}")
        print("Release manifest verification failed; refusing to package.")
        return 1

    manifest = json.loads((root / "RELEASE_MANIFEST.json").read_text(encoding="utf-8"))
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        archive.comment = b"CIPRI SENTINEL release archive; verify RELEASE_MANIFEST.json"
        for entry in manifest["files"]:
            source = root / entry["path"]
            info = zipfile.ZipInfo(f"cipri-sentinel/{entry['path']}", date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, source.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        manifest_info = zipfile.ZipInfo("cipri-sentinel/RELEASE_MANIFEST.json", date_time=(1980, 1, 1, 0, 0, 0))
        manifest_info.compress_type = zipfile.ZIP_DEFLATED
        manifest_info.external_attr = 0o100644 << 16
        archive.writestr(manifest_info, (root / "RELEASE_MANIFEST.json").read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)

    with zipfile.ZipFile(output, "r") as archive:
        bad_member = archive.testzip()
        if bad_member:
            raise RuntimeError(f"ZIP CRC verification failed for {bad_member}")
        names = set(archive.namelist())
        expected = {f"cipri-sentinel/{entry['path']}" for entry in manifest["files"]}
        expected.add("cipri-sentinel/RELEASE_MANIFEST.json")
        if names != expected:
            raise RuntimeError("ZIP contents do not match the release manifest")

    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    print(f"Created and verified {output} ({output.stat().st_size:,} bytes)")
    print(f"SHA-256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
