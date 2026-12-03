import gzip
import json
import sys
from datetime import date
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from collect_public_snapshots import epss_model_version, parse_date, validate_epss_gzip, validate_kev_json


def epss_payload(rows=None, comment="# model_version: v5\n"):
    rows = rows or [("CVE-2025-12345", "0.25", "0.75"), ("CVE-2026-23456", "0.91", "0.99")]
    text = comment + "cve,epss,percentile\n" + "".join(
        f"{cve},{score},{percentile}\n" for cve, score, percentile in rows
    )
    return gzip.compress(text.encode())


def test_epss_model_generation_boundaries():
    assert epss_model_version(date(2026, 6, 15)) == "v5"
    assert epss_model_version(date(2025, 3, 16)) == "v3"
    assert epss_model_version(date(2025, 3, 17)) == "v4"


def test_valid_epss_snapshot_counts_rows_and_reads_model_version():
    count, version = validate_epss_gzip(epss_payload(), date(2026, 12, 2))
    assert count == 2
    assert version == "v5"


def test_epss_rejects_out_of_range_values():
    with pytest.raises(ValueError, match=r"outside \[0,1\]"):
        validate_epss_gzip(epss_payload([("CVE-2025-12345", "1.1", "0.2")]), date(2026, 12, 2))


def test_epss_rejects_duplicate_cve():
    with pytest.raises(ValueError, match="Duplicate CVE"):
        validate_epss_gzip(
            epss_payload([("CVE-2025-12345", "0.1", "0.2"), ("CVE-2025-12345", "0.2", "0.3")]),
            date(2026, 12, 2),
        )


def test_kev_feed_validation():
    payload = json.dumps({
        "catalogVersion": "2026.12.02",
        "dateReleased": "2026-12-02T18:00:00Z",
        "vulnerabilities": [{"cveID": "CVE-2025-12345", "dateAdded": "2025-06-01"}],
    }).encode()
    count, version, released = validate_kev_json(payload)
    assert (count, version, released) == (1, "2026.12.02", "2026-12-02T18:00:00Z")


def test_kev_rejects_invalid_entry():
    payload = json.dumps({
        "catalogVersion": "2026.12.02",
        "dateReleased": "2026-12-02T18:00:00Z",
        "vulnerabilities": [{"cveID": "not-a-cve", "dateAdded": "2025-06-01"}],
    }).encode()
    with pytest.raises(ValueError, match="invalid CVE"):
        validate_kev_json(payload)


def test_parse_date_requires_iso_format():
    assert parse_date("2026-12-03") == date(2026, 12, 3)
    with pytest.raises(Exception):
        parse_date("03/12/2026")


class FakeResponse:
    status_code = 200

    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_bytes(self):
        yield self.payload

    def raise_for_status(self):
        return None


class FakeClient:
    def __init__(self, epss_payload, kev_payload):
        self.epss_payload = epss_payload
        self.kev_payload = kev_payload

    def stream(self, method, url):
        if "epss_scores-" in url:
            return FakeResponse(self.epss_payload)
        if "known_exploited_vulnerabilities.json" in url:
            return FakeResponse(self.kev_payload)
        raise AssertionError(url)


def test_run_collection_writes_raw_files_and_manifest(tmp_path):
    from argparse import Namespace
    from datetime import datetime, timezone
    from pathlib import Path

    from collect_public_snapshots import run_collection

    today = datetime.now(timezone.utc).date()
    kev = json.dumps({
        "catalogVersion": "2026.12.02",
        "dateReleased": "2026-12-02T18:00:00Z",
        "vulnerabilities": [{"cveID": "CVE-2025-12345", "dateAdded": "2025-06-01"}],
    }).encode()
    fake = FakeClient(epss_payload(), kev)
    args = Namespace(
        date=today, start_date=None, end_date=None, step_days=1,
        out_dir=tmp_path, skip_kev=False, overwrite=False, nvd_cve_file=None,
        nvd_api_key=None, nvd_min_request_interval=None,
    )

    results, missing, manifest_path = run_collection(args, client=fake)
    assert len(results) == 2
    assert missing == []
    assert Path(results[0].path).exists()
    assert Path(results[1].path).exists()
    manifest = json.loads(manifest_path.read_text())
    assert len(manifest["sources"]) == 2
    assert all(len(entry["sha256"]) == 64 for entry in manifest["sources"])


def test_read_cve_ids_normalizes_deduplicates_and_ignores_comments(tmp_path):
    from collect_public_snapshots import read_cve_ids

    source = tmp_path / "cves.txt"
    source.write_text("# research cohort\nCVE-2025-12345, cve-2025-12345\nCVE-2026-23456\n")
    assert read_cve_ids(source) == ["CVE-2025-12345", "CVE-2026-23456"]


def test_collect_nvd_history_paginates_and_preserves_each_page(tmp_path):
    from datetime import datetime, timezone

    from collect_public_snapshots import collect_nvd_history

    class NvdResponse:
        def __init__(self, body):
            self.body = body
            self.content = json.dumps(body).encode()

        def raise_for_status(self):
            return None

        def json(self):
            return self.body

    class NvdClient:
        def __init__(self):
            self.requests = []

        def get(self, url, params, headers):
            self.requests.append((params, headers))
            offset = params["startIndex"]
            if offset == 0:
                change = {"cveId": "CVE-2025-12345", "eventName": "Initial Analysis", "created": "2025-01-02T00:00:00.000", "details": [{"type": "CVSS V3.1", "action": "Added", "newValue": "NIST AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
                return NvdResponse({"version": "2.0", "totalResults": 2, "cveChanges": [{"change": change}]})
            change = {"cveId": "CVE-2025-12345", "eventName": "Modified Analysis", "created": "2025-02-02T00:00:00.000", "details": [{"type": "CVSS V3.1", "action": "Changed", "oldValue": "old", "newValue": "new"}]}
            return NvdResponse({"version": "2.0", "totalResults": 2, "cveChanges": [{"change": change}]})

    client = NvdClient()
    today = datetime.now(timezone.utc).date()
    results = collect_nvd_history(client, ["CVE-2025-12345"], today, tmp_path, api_key="test-key", min_request_interval=0.6)
    assert len(results) == 2
    assert len(client.requests) == 2
    assert client.requests[0][0]["cveIds"] == "CVE-2025-12345"
    assert client.requests[0][1] == {"apiKey": "test-key"}
    assert all(Path(result.path).exists() for result in results)
