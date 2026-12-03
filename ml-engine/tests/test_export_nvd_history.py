import csv
import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from export_nvd_history import export_nvd_history, flatten_nvd_history


def _write_nvd_page(path: Path, events):
    path.write_text(json.dumps({"version": "2.0", "cveChanges": events}), encoding="utf-8")


def test_flatten_nvd_history_preserves_details_and_hash(tmp_path):
    page = tmp_path / "page.json"
    _write_nvd_page(page, [
        {"change": {
            "cveId": "CVE-2025-12345",
            "created": "2025-01-02T00:00:00.000",
            "eventName": "Initial Analysis",
            "details": [
                {"type": "CVSS V3.1", "action": "Added", "newValue": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                {"type": "CWE", "action": "Added", "newValue": "CWE-79"},
            ],
        }}
    ])

    rows, sources = flatten_nvd_history(tmp_path)

    assert len(rows) == 2
    assert rows[0]["cve_id"] == "CVE-2025-12345"
    assert rows[0]["detail_type"] == "CVSS V3.1"
    assert rows[0]["action"] == "Added"
    assert rows[0]["new_value"].startswith("CVSS:3.1/")
    assert rows[0]["source_sha256"] == hashlib.sha256(page.read_bytes()).hexdigest()
    assert sources[0]["events"] == 1


def test_export_writes_csv_and_manifest(tmp_path):
    source_dir = tmp_path / "raw"
    source_dir.mkdir()
    _write_nvd_page(source_dir / "page.json", [{"change": {
        "cveId": "CVE-2025-12345", "created": "2025-01-02T00:00:00.000",
        "eventName": "Initial Analysis", "details": [],
    }}])
    output = tmp_path / "export" / "history.csv"

    summary = export_nvd_history(source_dir, output)

    assert output.exists()
    assert output.with_suffix(".csv.manifest.json").exists()
    with output.open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1
    assert rows[0]["cve_id"] == "CVE-2025-12345"
    assert summary["exported_detail_rows"] == 1


def test_rejects_malformed_nvd_event(tmp_path):
    _write_nvd_page(tmp_path / "bad.json", [{"change": {"cveId": "not-a-cve", "created": "x", "eventName": "y"}}])
    with pytest.raises(ValueError, match="Invalid or missing CVE"):
        flatten_nvd_history(tmp_path)


def test_rejects_directory_without_json_files(tmp_path):
    with pytest.raises(ValueError, match="No NVD history JSON files"):
        flatten_nvd_history(tmp_path)


def test_rejects_invalid_json(tmp_path):
    (tmp_path / "bad.json").write_text("not json", encoding="utf-8")
    with pytest.raises(ValueError, match="Cannot read valid UTF-8 JSON"):
        flatten_nvd_history(tmp_path)
