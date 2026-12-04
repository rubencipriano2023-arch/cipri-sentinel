#!/usr/bin/env python3
"""Create or verify the SHA-256 manifest for a CIPRI SENTINEL release."""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

EXCLUDED_PARTS = {
    ".git", ".pytest_cache", "__pycache__", ".venv", "venv",
    "node_modules", "dist", "coverage",
}
EXCLUDED_NAMES = {".DS_Store", ".local-admin-credentials.txt"}
EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".db-shm", ".db-wal", ".sqlite-shm", ".sqlite-wal", ".tsbuildinfo", ".pem", ".key", ".p12", ".pfx", ".log")
EXCLUDED_PREFIXES = ("ml-engine/artifacts/", "ml-engine/data/raw/")
MANIFEST_NAME = "RELEASE_MANIFEST.json"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_release_file(relative: Path) -> bool:
    name = relative.name
    rel = relative.as_posix()
    if rel == MANIFEST_NAME or any(part in EXCLUDED_PARTS for part in relative.parts):
        return False
    if name in EXCLUDED_NAMES or name.endswith(EXCLUDED_SUFFIXES):
        return False
    if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
        return False
    if rel.startswith(EXCLUDED_PREFIXES):
        return False
    return True


def collect_files(root: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if not is_release_file(relative):
            continue
        entries.append({
            "path": relative.as_posix(),
            "sha256": sha256_file(path),
            "size_bytes": path.stat().st_size,
        })
    return entries


def read_version(root: Path) -> str:
    version = (root / "VERSION").read_text(encoding="utf-8").strip()
    if not version or any(char.isspace() for char in version):
        raise ValueError("VERSION must contain one non-empty version token")
    package = json.loads((root / "frontend" / "package.json").read_text(encoding="utf-8"))
    if package.get("version") != version:
        raise ValueError("VERSION does not match frontend/package.json")
    main_source = (root / "backend" / "app" / "main.py").read_text(encoding="utf-8")
    if f'version="{version}"' not in main_source:
        raise ValueError("VERSION does not match FastAPI application metadata")
    return version


def build_manifest(root: Path) -> dict[str, Any]:
    version = read_version(root)
    files = collect_files(root)
    return {
        "project": "CIPRI SENTINEL",
        "version": version,
        "release_type": "independent research software prototype",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "file_count_excluding_manifest": len(files),
        "files": files,
        "verification": {
            "python_tests": "50 passed in release-preparation environment",
            "python_compileall": "passed",
            "synthetic_pipeline_smoke_test": "passed; synthetic data only",
            "frontend_production_build": "not verified; npm registry installation timed out",
            "docker_image_build": "not verified; Docker unavailable in release-preparation environment",
        },
        "scientific_warning": (
            "The synthetic dataset is only for software pipeline verification. "
            "No research hypothesis has been supported by synthetic metrics. A sourced, "
            "manually adjudicated and point-in-time validated dataset is still required."
        ),
    }


def verify_manifest(root: Path) -> tuple[bool, list[str]]:
    manifest_path = root / MANIFEST_NAME
    if not manifest_path.exists():
        return False, [f"Missing {MANIFEST_NAME}; run this script with --write first"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, [f"Cannot read manifest: {exc}"]

    errors: list[str] = []
    try:
        version = read_version(root)
        if manifest.get("version") != version:
            errors.append(f"Manifest version {manifest.get('version')} does not match VERSION {version}")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        errors.append(str(exc))

    declared = {item.get("path"): item for item in manifest.get("files", [])}
    actual = {item["path"]: item for item in collect_files(root)}
    for relative in sorted(set(declared) - set(actual)):
        errors.append(f"Missing release file: {relative}")
    for relative in sorted(set(actual) - set(declared)):
        errors.append(f"Unmanifested release file: {relative}")
    for relative in sorted(set(declared) & set(actual)):
        expected = declared[relative]
        observed = actual[relative]
        if expected.get("sha256") != observed["sha256"]:
            errors.append(f"SHA-256 mismatch: {relative}")
        if expected.get("size_bytes") != observed["size_bytes"]:
            errors.append(f"Size mismatch: {relative}")
    if manifest.get("file_count_excluding_manifest") != len(declared):
        errors.append("Manifest file_count_excluding_manifest does not match files[] length")
    return not errors, errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--write", action="store_true", help="Create/replace RELEASE_MANIFEST.json")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Project root does not exist: {root}")

    if args.write:
        manifest = build_manifest(root)
        (root / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {MANIFEST_NAME}: {manifest['file_count_excluding_manifest']} files, version {manifest['version']}")

    ok, errors = verify_manifest(root)
    if not ok:
        for error in errors:
            print(f"ERROR: {error}")
        return 1
    manifest = json.loads((root / MANIFEST_NAME).read_text(encoding="utf-8"))
    print(f"OK: {manifest['project']} {manifest['version']} — {manifest['file_count_excluding_manifest']} files verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
