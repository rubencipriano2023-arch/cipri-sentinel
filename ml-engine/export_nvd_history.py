"""Export preserved NVD CVE change-history JSON into an auditable CSV.

This tool flattens raw NVD change events for review. It deliberately does not
reconstruct historical CVSS scores: vector additions, changes and removals must
be interpreted as an event sequence before deriving a score.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from pathlib import Path
from typing import Any

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
FIELDNAMES = [
    "cve_id", "event_created", "event_name", "detail_type", "action",
    "old_value", "new_value", "source_file", "source_sha256",
    "event_index", "detail_index", "details_json",
]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_payload(path: Path) -> dict[str, Any]:
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read valid UTF-8 JSON from {path}") from exc
    if not isinstance(body, dict) or not isinstance(body.get("cveChanges"), list):
        raise ValueError(f"NVD history file is missing a cveChanges array: {path}")
    return body


def flatten_nvd_history(input_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return detail-level rows and per-source file metadata."""
    if not input_dir.exists() or not input_dir.is_dir():
        raise ValueError(f"NVD history directory does not exist: {input_dir}")
    files = sorted(input_dir.glob("*.json"))
    if not files:
        raise ValueError(f"No NVD history JSON files found in {input_dir}")

    rows: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    for path in files:
        payload = _read_payload(path)
        digest = sha256_file(path)
        events = payload["cveChanges"]
        sources.append({
            "source_file": str(path),
            "sha256": digest,
            "events": len(events),
            "api_version": payload.get("version", "unknown"),
        })
        for event_index, event in enumerate(events):
            if not isinstance(event, dict) or not isinstance(event.get("change"), dict):
                raise ValueError(f"Malformed NVD change event in {path} at index {event_index}")
            change = event["change"]
            cve_id = str(change.get("cveId", "")).upper()
            if not CVE_PATTERN.fullmatch(cve_id):
                raise ValueError(f"Invalid or missing CVE identifier in {path} at event {event_index}")
            created = change.get("created")
            event_name = change.get("eventName")
            if not created or not event_name:
                raise ValueError(f"NVD event lacks created/eventName in {path} at index {event_index}")
            details = change.get("details", [])
            if not isinstance(details, list):
                raise ValueError(f"NVD event details must be an array in {path} at index {event_index}")
            if not details:
                details = [{}]
            for detail_index, detail in enumerate(details):
                if not isinstance(detail, dict):
                    raise ValueError(f"Malformed NVD detail in {path} at event {event_index}")
                rows.append({
                    "cve_id": cve_id,
                    "event_created": str(created),
                    "event_name": str(event_name),
                    "detail_type": detail.get("type", ""),
                    "action": detail.get("action", ""),
                    "old_value": detail.get("oldValue", ""),
                    "new_value": detail.get("newValue", ""),
                    "source_file": str(path),
                    "source_sha256": digest,
                    "event_index": event_index,
                    "detail_index": detail_index,
                    "details_json": json.dumps(detail, sort_keys=True, ensure_ascii=False),
                })

    rows.sort(key=lambda row: (row["cve_id"], row["event_created"], row["source_file"], row["event_index"], row["detail_index"]))
    return rows, sources


def export_nvd_history(input_dir: Path, output_csv: Path) -> dict[str, Any]:
    rows, sources = flatten_nvd_history(input_dir)
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    temporary = output_csv.with_suffix(output_csv.suffix + ".part")
    with temporary.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDNAMES, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    temporary.replace(output_csv)
    summary = {
        "input_directory": str(input_dir),
        "output_csv": str(output_csv),
        "input_files": len(sources),
        "source_events": sum(source["events"] for source in sources),
        "exported_detail_rows": len(rows),
        "sources": sources,
        "research_note": "This is an auditable event export, not a reconstruction of historical CVSS numeric scores.",
    }
    summary_path = output_csv.with_suffix(output_csv.suffix + ".manifest.json")
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export NVD CVE change-history events to an auditable CSV")
    parser.add_argument("input_dir", type=Path, help="Directory containing raw NVD change-history JSON pages")
    parser.add_argument("--output", type=Path, default=Path("artifacts/nvd_change_history.csv"))
    args = parser.parse_args(argv)
    try:
        summary = export_nvd_history(args.input_dir, args.output)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
