"""Read-only public vulnerability intelligence lookups with provenance metadata.

EPSS lookups are single-CVE queries. The CISA KEV catalogue is cached in-process
for one hour because it is a complete static feed. Historical research datasets
must use dated source snapshots; this on-demand connector records retrieval time
but does not reconstruct historical feature values by itself.
"""
from __future__ import annotations

import time
from datetime import date
import httpx
from app.core.config import settings

TIMEOUT = httpx.Timeout(12.0, connect=5.0)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_kev_cache: dict = {"retrieved_monotonic": 0.0, "catalog_version": None, "date_released": None, "entries": {}}
_KEV_CACHE_TTL_SECONDS = 3600


def _epss_model_version(score_date: str | None) -> str | None:
    """Map the FIRST historical publication date to the documented model generation."""
    if not score_date:
        return None
    try:
        observed = date.fromisoformat(score_date)
    except ValueError:
        return None
    boundaries = [
        (date(2026, 6, 15), "v5"),
        (date(2025, 3, 17), "v4"),
        (date(2023, 3, 7), "v3"),
        (date(2022, 2, 4), "v2"),
        (date(2021, 4, 14), "v1"),
    ]
    for start, version in boundaries:
        if observed >= start:
            return version
    return "pre-v1-or-unknown"


async def _get_kev_catalog(client: httpx.AsyncClient) -> dict:
    now = time.monotonic()
    if _kev_cache["entries"] and now - _kev_cache["retrieved_monotonic"] < _KEV_CACHE_TTL_SECONDS:
        return _kev_cache

    response = await client.get(KEV_URL)
    response.raise_for_status()
    body = response.json()
    entries = {
        entry.get("cveID"): entry
        for entry in body.get("vulnerabilities", [])
        if entry.get("cveID")
    }
    _kev_cache.update(
        {
            "retrieved_monotonic": now,
            "catalog_version": body.get("catalogVersion"),
            "date_released": body.get("dateReleased"),
            "entries": entries,
        }
    )
    return _kev_cache


async def fetch_intelligence(cve_id: str) -> dict:
    """Fetch current public metadata and return source-specific timestamps."""
    result = {
        "cve_id": cve_id,
        "cvss_score": None,
        "cvss_version": None,
        "epss_score": None,
        "epss_percentile": None,
        "epss_date": None,
        "epss_model_version": None,
        "in_kev": None,
        "kev_date_added": None,
        "kev_catalog_version": None,
        "kev_catalog_date_released": None,
        "nvd_published_at": None,
        "nvd_last_modified_at": None,
        "sources": [],
        "warnings": [],
    }
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True) as client:
        try:
            response = await client.get("https://api.first.org/data/v1/epss", params={"cve": cve_id})
            response.raise_for_status()
            rows = response.json().get("data", [])
            if rows:
                row = rows[0]
                result["epss_score"] = float(row["epss"])
                result["epss_percentile"] = float(row["percentile"]) if row.get("percentile") is not None else None
                result["epss_date"] = row.get("date")
                result["epss_model_version"] = _epss_model_version(result["epss_date"])
                result["sources"].append("FIRST EPSS")
        except (httpx.HTTPError, ValueError, KeyError, TypeError, IndexError) as exc:
            result["warnings"].append(f"EPSS lookup unavailable: {type(exc).__name__}")

        try:
            headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else None
            response = await client.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveIds": cve_id},
                headers=headers,
            )
            response.raise_for_status()
            vulnerabilities = response.json().get("vulnerabilities", [])
            if vulnerabilities:
                cve = vulnerabilities[0].get("cve", {})
                result["nvd_published_at"] = cve.get("published")
                result["nvd_last_modified_at"] = cve.get("lastModified")
                metrics = cve.get("metrics", {})
                for key, version in (
                    ("cvssMetricV40", "4.0"),
                    ("cvssMetricV31", "3.1"),
                    ("cvssMetricV30", "3.0"),
                    ("cvssMetricV2", "2.0"),
                ):
                    entries = metrics.get(key, [])
                    if entries:
                        result["cvss_score"] = float(entries[0]["cvssData"]["baseScore"])
                        result["cvss_version"] = version
                        result["sources"].append("NIST NVD")
                        break
        except (httpx.HTTPError, ValueError, KeyError, TypeError, IndexError) as exc:
            result["warnings"].append(f"NVD lookup unavailable: {type(exc).__name__}")

        try:
            catalogue = await _get_kev_catalog(client)
            kev_entry = catalogue["entries"].get(cve_id)
            result["in_kev"] = kev_entry is not None
            result["kev_date_added"] = kev_entry.get("dateAdded") if kev_entry else None
            result["kev_catalog_version"] = catalogue.get("catalog_version")
            result["kev_catalog_date_released"] = catalogue.get("date_released")
            result["sources"].append("CISA KEV")
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            result["warnings"].append(f"CISA KEV lookup unavailable: {type(exc).__name__}")

    return result
