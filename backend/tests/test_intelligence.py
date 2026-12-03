from app.services.intelligence import _epss_model_version


def test_epss_version_boundaries():
    assert _epss_model_version("2026-06-15") == "v5"
    assert _epss_model_version("2025-03-17") == "v4"
    assert _epss_model_version("2023-03-07") == "v3"
    assert _epss_model_version("2022-02-04") == "v2"
    assert _epss_model_version("2021-04-14") == "v1"
    assert _epss_model_version("2020-12-31") == "pre-v1-or-unknown"
    assert _epss_model_version("not-a-date") is None


def test_runtime_configuration_rejects_example_secrets(monkeypatch):
    from app.core.config import settings
    from app.main import validate_runtime_configuration
    import pytest

    monkeypatch.setattr(settings, "jwt_secret", "CHANGE-ME-before-deployment-use-a-long-random-secret")
    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        validate_runtime_configuration()

    monkeypatch.setattr(settings, "jwt_secret", "a" * 64)
    monkeypatch.setattr(settings, "admin_password", "replace-with-a-unique-strong-password")
    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD"):
        validate_runtime_configuration()


def test_fetch_intelligence_uses_current_nvd_parameter_and_distinguishes_kev_false(monkeypatch):
    import asyncio
    import httpx
    import app.services.intelligence as intelligence

    requested: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(request.url)
        if "api.first.org" in request.url.host:
            return httpx.Response(200, json={"data": [{"cve": "CVE-2025-12345", "epss": "0.7", "percentile": "0.9", "date": "2026-12-02"}]})
        if "services.nvd.nist.gov" in request.url.host:
            return httpx.Response(200, json={"vulnerabilities": [{"cve": {"published": "2025-01-01T00:00:00.000", "lastModified": "2025-02-01T00:00:00.000", "metrics": {"cvssMetricV40": [{"cvssData": {"baseScore": 8.8}}]}}}]})
        if "www.cisa.gov" in request.url.host:
            return httpx.Response(200, json={"catalogVersion": "2026.12.02", "dateReleased": "2026-12-02T18:00:00Z", "vulnerabilities": []})
        raise AssertionError(f"Unexpected host: {request.url.host}")

    transport = httpx.MockTransport(handler)
    original_client = intelligence.httpx.AsyncClient

    def fake_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_client(*args, **kwargs)

    monkeypatch.setattr(intelligence.httpx, "AsyncClient", fake_client)
    monkeypatch.setattr(intelligence, "_kev_cache", {"retrieved_monotonic": 0.0, "catalog_version": None, "date_released": None, "entries": {}})

    result = asyncio.run(intelligence.fetch_intelligence("CVE-2025-12345"))
    assert result["cvss_score"] == 8.8
    assert result["cvss_version"] == "4.0"
    assert result["in_kev"] is False  # False only because the feed was successfully read.
    assert result["epss_model_version"] == "v5"
    nvd_request = next(url for url in requested if "services.nvd.nist.gov" in url.host)
    assert nvd_request.params.get("cveIds") == "CVE-2025-12345"
    assert "cveId" not in nvd_request.params


def test_fetch_intelligence_keeps_kev_unknown_when_feed_is_unavailable(monkeypatch):
    import asyncio
    import httpx
    import app.services.intelligence as intelligence

    class UnavailableClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, *args, **kwargs):
            raise httpx.ConnectError("test network unavailable")

    monkeypatch.setattr(intelligence.httpx, "AsyncClient", lambda *args, **kwargs: UnavailableClient())
    monkeypatch.setattr(intelligence, "_kev_cache", {"retrieved_monotonic": 0.0, "catalog_version": None, "date_released": None, "entries": {}})

    result = asyncio.run(intelligence.fetch_intelligence("CVE-2025-12345"))
    assert result["in_kev"] is None
    assert "CISA KEV" not in result["sources"]
    assert result["warnings"]
