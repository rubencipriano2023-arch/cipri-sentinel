"""Download auditable public vulnerability-intelligence snapshots.

The collector intentionally preserves upstream bytes. It does not merge current
records into historical observations and it never invents missing scores.

Examples:
    python collect_public_snapshots.py --date 2026-12-02
    python collect_public_snapshots.py --start-date 2026-11-01 --end-date 2026-11-30 --step-days 1
    python collect_public_snapshots.py --date 2026-12-02 --skip-kev

EPSS historical files are fetched from FIRST's official historical repository.
The current CISA KEV JSON feed is fetched separately and stored as a dated
snapshot. For a fully historical KEV feature, prefer an archived KEV snapshot
from the prediction date; do not assume today's catalogue is a complete record
of all past catalogue states.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

EPSS_ARCHIVE_URL = (
    "https://raw.githubusercontent.com/empiricalsec/epss_scores/main/"
    "{year}/epss_scores-{score_date}.csv.gz"
)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
MAX_EPSS_BYTES = 30 * 1024 * 1024
MAX_KEV_BYTES = 15 * 1024 * 1024
MAX_NVD_BYTES = 20 * 1024 * 1024
NVD_HISTORY_URL = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"


@dataclass(frozen=True)
class SnapshotResult:
    source: str
    snapshot_date: str
    path: str
    sha256: str
    bytes: int
    records: int
    source_version: str | None
    source_url: str


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def parse_date(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid ISO date: {value}") from exc


def epss_model_version(score_date: date) -> str:
    """FIRST EPSS publication generations, from FIRST's public change history."""
    boundaries = [
        (date(2026, 6, 15), "v5"),
        (date(2025, 3, 17), "v4"),
        (date(2023, 3, 7), "v3"),
        (date(2022, 2, 4), "v2"),
        (date(2021, 4, 14), "v1"),
    ]
    for start, version in boundaries:
        if score_date >= start:
            return version
    return "pre-v1-or-unsupported"


def _atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".part")
    temporary.write_bytes(payload)
    temporary.replace(path)


def _download(client: httpx.Client, url: str, max_bytes: int) -> bytes:
    """Download with bounded retries and response size checks."""
    last_error: Exception | None = None
    for attempt in range(3):
        try:
            with client.stream("GET", url) as response:
                if response.status_code == 404:
                    raise FileNotFoundError(f"Source snapshot not found: {url}")
                if response.status_code == 429 or response.status_code >= 500:
                    response.raise_for_status()
                response.raise_for_status()
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > max_bytes:
                        raise ValueError(f"Downloaded source exceeds {max_bytes} bytes: {url}")
                    chunks.append(chunk)
                if not chunks:
                    raise ValueError(f"Empty response from source: {url}")
                return b"".join(chunks)
        except FileNotFoundError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(1.0 * (2**attempt))
    assert last_error is not None
    raise RuntimeError(f"Failed to download {url}: {type(last_error).__name__}") from last_error


def validate_epss_gzip(payload: bytes, expected_date: date) -> tuple[int, str]:
    """Validate the entire compressed CSV and return row count and version."""
    try:
        decompressed = gzip.decompress(payload).decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError("EPSS payload is not a valid UTF-8 gzip CSV") from exc

    lines = decompressed.splitlines()
    comments = [line.lstrip("# ").strip() for line in lines if line.startswith("#")]
    data_lines = [line for line in lines if line.strip() and not line.startswith("#")]
    reader = csv.DictReader(data_lines)
    expected_columns = {"cve", "epss", "percentile"}
    if not reader.fieldnames or not expected_columns.issubset(set(reader.fieldnames))"):

        raise ValueError("EPSS CSV must contain cve, epss and percentile columns")

    count = 0
    seen: set[str] = set()
    for row in reader:
        cve = (row.get("cve") or "").strip().upper()
        if not CVE_PATTERN.fullmatch(cve):
            raise ValueError(f"Invalid CVE identifier in EPSS source at row {count + 2}")
        if cve in seen:
            raise ValueError(f"Duplicate CVE in EPSS source: {cve}")
        seen.add(cve)
        try:
            epss = float(row["epss"])
            percentile = float(row["percentile"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Invalid EPSS numeric value for {cve}") from exc
        if not 0 <= epss <= 1 or not 0 <= percentile <= 1:
            raise ValueError(f"EPSS score/percentile outside [0,1] for {cve}")
        count += 1

    if count == 0:
        raise ValueError("EPSS source contains no data rows")

    version = epss_model_version(expected_date)
    for comment in comments:
        match = re.search(r"\b(v\d+)\b", comment, flags=re.IGNORECASE)
        if match:
            version = match.group(1).lower()
            break
    return count, version


def validate_kev_json(payload: bytes) -> tuple[int, str, str]:
    try:
        body = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("CISA KEV payload is not valid JSON") from exc
    if not isinstance(body, dict) or not isinstance(body.get("vulnerabilities"), list):
        raise ValueError("CISA KEV payload is missing the vulnerabilities array")
    version = body.get("catalogVersion")
    released = body.get("dateReleased")
    if not version or not released:
        raise ValueError("CISA KEV payload is missing catalogVersion/dateReleased")
    seen: set[str] = set()
    for entry in body["vulnerabilities"]:
        cve = str(entry.get("cveID", "")).upper()
        if not CVE_PATTERN.fullmatch(cve):
            raise ValueError("CISA KEV contains an invalid CVE identifier")
        if cve in seen:
            raise ValueError(f"Duplicate CVE in CISA KEV: {cve}")
        seen.add(cve)
        if not entry.get("dateAdded"):
            raise ValueError(f"CISA KEV entry lacks dateAdded: {cve}")
    return len(seen), str(version), str(released)


def collect_epss_snapshot(client: httpx.Client, score_date: date, output_dir: Path, overwrite: bool = False) -> SnapshotResult:
    url = EPSS_ARCHIVE_URL.format(year=score_date.year, score_date=score_date.isoformat())
    target = output_dir / "epss" / str(score_date.year) / f"epss_scores-{score_date.isoformat()}.csv.gz"
    if target.exists() and not overwrite:
        payload = target.read_bytes()
    else:
        payload = _download(client, url, MAX_EPSS_BYTES)
        _atomic_write(target, payload)
    rows, version = validate_epss_gzip(payload, score_date)
    return SnapshotResult("FIRST EPSS", score_date.isoformat(), str(target), sha256_bytes(payload), len(payload), rows, version, url)


def collect_kev_snapshot(client: httpx.Client, retrieved_date: date, output_dir: Path, overwrite: bool = False) -> SnapshotResult:
    target = output_dir / "kev" / f"known_exploited_vulnerabilities-{retrieved_date.isoformat()}.json"
    if target.exists() and not overwrite:
        payload = target.read_bytes()
        url = KEV_URL
    else:
        payload = _download(client, KEV_URL, MAX_KEV_BYTES)
        _atomic_write(target, payload)
        url = KEV_URL
    rows, version, released = validate_kev_json(payload)
    return SnapshotResult("CISA KEV", retrieved_date.isoformat(), str(target), sha256_bytes(payload), len(payload), rows, f"{version}; released={released}", url)



def read_cve_ids(path: Path) -> list[str]:
    """Read newline-, comma- or semicolon-separated CVE identifiers."""
    raw = path.read_text(encoding="utf-8-sig")
    content = "\n".join(line.split("#", 1)[0] for line in raw.splitlines())
    values = [token.strip().upper() for token in re.split(r"[\s,;]+", content) if token.strip()]
    invalid = [value for value in values if not CVE_PATTERN.fullmatch(value)]
    if invalid:
        raise ValueError(f"Invalid CVE identifier(s) in {path}: {', '.join(invalid[:5])}")
    return list(dict.fromkeys(values))


def collect_nvd_history(
    client: httpx.Client,
    cve_ids: list[str],
    retrieved_date: date,
    output_dir: Path,
    api_key: str | None = None,
    min_request_interval: float = 6.0,
) -> list[SnapshotResult]:
    """Preserve NVD CVE change-history responses, paging and hashing every page."""
    if not cve_ids:
        return []
    if min_request_interval < 0.6:
        raise ValueError("NVD request interval must be at least 0.6 seconds")

    results: list[SnapshotResult] = []
    headers = {"apiKey": api_key} if api_key else None
    batches = [cve_ids[index:index + 100] for index in range(0, len(cve_ids), 100)]
    for batch_number, batch in enumerate(batches, start=1):
        start_index = 0
        page_number = 0
        total_results: int | None = None
        while total_results is None or start_index < total_results:
            params = {
                "cveIds": ",".join(batch),
                "resultsPerPage": 5000,
                "startIndex": start_index,
            }
            response = client.get(NVD_HISTORY_URL, params=params, headers=headers)
            response.raise_for_status()
            payload = response.content
            if len(payload) > MAX_NVD_BYTES:
                raise ValueError("NVD change-history response exceeds the configured size limit")
            try:
                body = response.json()
            except (ValueError, json.JSONDecodeError) as exc:
                raise ValueError("NVD change-history response is not valid JSON") from exc
            events = body.get("cveChanges")
            if not isinstance(events, list):
                raise ValueError("NVD change-history response is missing cveChanges")
            total_results = int(body.get("totalResults", 0))
            for event in events:
                change = event.get("change", {}) if isinstance(event, dict) else {}
                event_cve = str(change.get("cveId", "")).upper()
                if event_cve not in batch:
                    raise ValueError(f"NVD returned unexpected CVE in change history: {event_cve}")
                if not change.get("created") or not change.get("eventName"):
                    raise ValueError("NVD change-history event is missing created/eventName")
                if not isinstance(change.get("details", []), list):
                    raise ValueError("NVD change-history details must be an array")

            page_number += 1
            target = output_dir / "nvd-history" / f"cve-history-batch-{batch_number:04d}-page-{page_number:04d}.json"
            _atomic_write(target, payload)
            version = body.get("version", "unknown")
            results.append(
                SnapshotResult(
                    "NIST NVD CVE Change History",
                    retrieved_date.isoformat(),
                    str(target),
                    sha256_bytes(payload),
                    len(payload),
                    len(events),
                    f"NVD_CVEHistory/{version}; batch={batch_number}; page={page_number}; total={total_results}",
                    f"{NVD_HISTORY_URL}?cveIds={','.join(batch)}&startIndex={start_index}",
                )
            )
            start_index += len(events)
            if start_index < total_results:
                if not events:
                    raise RuntimeError("NVD pagination made no progress before totalResults was reached")
                time.sleep(min_request_interval)
        if batch_number < len(batches):
            time.sleep(min_request_interval)
    return results

def write_manifest(output_dir: Path, run_date: date, results: list[SnapshotResult], missing_dates: list[str]) -> Path:
    manifest = {
        "project": "CIPRI SENTINEL",
        "manifest_schema_version": "1.0",
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "run_date_utc": run_date.isoformat(),
        "sources": [result.__dict__ for result in results],
        "missing_epss_dates": missing_dates,
        "research_notes": [
            "Raw source bytes are preserved without feature transformation.",
            "A retrieval timestamp is not the same as the source publication date.",
            "Current CISA KEV is not a substitute for an archived catalogue snapshot at a historical prediction date.",
            "NVD change history may have reduced fidelity for older CVEs and must be reviewed before reconstructing historical CVSS values.",
            "The EPSS score predicts observed exploitation in the 30 days following score publication; it is not itself an exploitation label.",
        ],
    }
    path = output_dir / "manifests" / f"collection-{run_date.isoformat()}.json"
    _atomic_write(path, json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"))
    return path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Collect auditable FIRST EPSS and CISA KEV snapshots")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--date", type=parse_date, help="Collect one EPSS snapshot date")
    group.add_argument("--start-date", type=parse_date, help="First EPSS date in a date range")
    parser.add_argument("--end-date", type=parse_date, help="Last EPSS date (requires --start-date)")
    parser.add_argument("--step-days", type=int, default=1, help="Stride between EPSS snapshots (default: 1)")
    parser.add_argument("--out-dir", type=Path, default=Path(__file__).resolve().parent / "data" / "raw")
    parser.add_argument("--skip-kev", action="store_true", help="Do not download the current CISA KEV catalogue")
    parser.add_argument("--nvd-cve-file", type=Path, help="Optional text file of CVE IDs (newline/comma separated) for NVD history collection")
    parser.add_argument("--nvd-api-key", default=os.getenv("NVD_API_KEY"), help="Optional NVD API key; alternatively set NVD_API_KEY")
    parser.add_argument("--nvd-min-request-interval", type=float, help="Minimum seconds between NVD requests (default 6.0 without a key, 0.7 with a key)")
    parser.add_argument("--overwrite", action="store_true", help="Replace an existing snapshot after downloading")
    return parser


def run_collection(args: argparse.Namespace, client: httpx.Client | None = None) -> tuple[list[SnapshotResult], list[str], Path]:
    today = datetime.now(timezone.utc).date()
    if args.date and args.end_date:
        raise ValueError("Use either --date or --start-date/--end-date, not both")
    if args.date:
        start = end = args.date
    elif args.start_date:
        start = args.start_date
        end = args.end_date or start
    else:
        start = end = today
    if args.end_date and not args.start_date:
        raise ValueError("--end-date requires --start-date")
    if end < start:
        raise ValueError("--end-date must be on or after --start-date")
    if start < date(2021, 4, 14):
        raise ValueError("EPSS historical scores start on 2021-04-14")
    if end > today:
        raise ValueError("Cannot collect an EPSS snapshot from a future date")
    if args.step_days < 1:
        raise ValueError("--step-days must be at least 1")

    owns_client = client is None
    client = client or httpx.Client(
        timeout=httpx.Timeout(45.0, connect=10.0),
        follow_redirects=True,
        headers={"User-Agent": "CIPRI-SENTINEL-Research/1.1.0 (public data provenance collector)"},
    )
    results: list[SnapshotResult] = []
    missing: list[str] = []
    try:
        current = start
        while current <= end:
            try:
                results.append(collect_epss_snapshot(client, current, args.out_dir, args.overwrite))
            except FileNotFoundError:
                missing.append(current.isoformat())
            current += timedelta(days=args.step_days)
        if not results:
            raise RuntimeError("No EPSS snapshots were collected successfully")
        if not args.skip_kev:
            results.append(collect_kev_snapshot(client, today, args.out_dir, args.overwrite))
        nvd_cve_file = getattr(args, "nvd_cve_file", None)
        if nvd_cve_file:
            nvd_api_key = getattr(args, "nvd_api_key", None)
            interval = getattr(args, "nvd_min_request_interval", None)
            if interval is None:
                interval = 0.7 if nvd_api_key else 6.0
            cve_ids = read_cve_ids(nvd_cve_file)
            results.extend(collect_nvd_history(client, cve_ids, today, args.out_dir, nvd_api_key, interval))
    finally:
        if owns_client:
            client.close()
    manifest = write_manifest(args.out_dir, today, results, missing)
    return results, missing, manifest


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        results, missing, manifest = run_collection(args)
    except (ValueError, RuntimeError, httpx.HTTPError, FileNotFoundError) as exc:
        parser.error(str(exc))
    print(json.dumps({"snapshots": [result.__dict__ for result in results], "missing_epss_dates": missing, "manifest": str(manifest)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
