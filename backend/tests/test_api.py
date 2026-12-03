import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base, get_db
from app.core.security import hash_password
from app.main import app
from app.models.entities import User


@pytest.fixture()
def client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    db = TestingSession()
    db.add(User(username="researcher", password_hash=hash_password("Test-Password-2026!")))
    db.commit()
    db.close()

    def override_get_db():
        session = TestingSession()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    test_client = TestClient(app)
    try:
        yield test_client
    finally:
        test_client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def access_headers(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/token",
        data={"username": "researcher", "password": "Test-Password-2026!"},
    )
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_protected_endpoint_rejects_anonymous_user(client: TestClient):
    assert client.get("/api/v1/vulnerabilities").status_code == 401


def test_create_vulnerability_and_dashboard(client: TestClient):
    headers = access_headers(client)
    created = client.post(
        "/api/v1/vulnerabilities",
        headers=headers,
        json={
            "cve_id": "CVE-2025-12345",
            "title": "Test vulnerability",
            "asset_name": "research-web-01",
            "asset_criticality": 5,
            "cvss_score": 9.8,
            "epss_score": 0.75,
            "in_kev": True,
        },
    )
    assert created.status_code == 201
    assert created.json()["risk_level"] == "critical"
    summary = client.get("/api/v1/dashboard/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["total"] == 1
    assert summary.json()["kev"] == 1


def test_duplicate_cve_asset_is_rejected(client: TestClient):
    headers = access_headers(client)
    payload = {"cve_id": "CVE-2025-12345", "asset_name": "same-asset"}
    assert client.post("/api/v1/vulnerabilities", headers=headers, json=payload).status_code == 201
    duplicate = client.post("/api/v1/vulnerabilities", headers=headers, json=payload)
    assert duplicate.status_code == 409


def test_status_update_validates_allowed_values(client: TestClient):
    headers = access_headers(client)
    created = client.post(
        "/api/v1/vulnerabilities",
        headers=headers,
        json={"cve_id": "CVE-2025-54321", "asset_name": "asset-a"},
    )
    item_id = created.json()["id"]
    valid = client.patch(f"/api/v1/vulnerabilities/{item_id}", headers=headers, json={"status": "in_progress"})
    invalid = client.patch(f"/api/v1/vulnerabilities/{item_id}", headers=headers, json={"status": "closed"})
    assert valid.status_code == 200
    assert valid.json()["status"] == "in_progress"
    assert invalid.status_code == 422


def test_enrichment_response_is_saved_as_a_snapshot(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    import app.api.routes as route_module

    async def fake_intelligence(cve_id: str):
        return {
            "cve_id": cve_id,
            "cvss_score": 8.1,
            "epss_score": 0.61,
            "in_kev": True,
            "sources": ["NIST NVD", "FIRST EPSS", "CISA KEV"],
            "warnings": [],
        }

    monkeypatch.setattr(route_module, "fetch_intelligence", fake_intelligence)
    headers = access_headers(client)
    created = client.post(
        "/api/v1/vulnerabilities",
        headers=headers,
        json={"cve_id": "CVE-2025-67890", "asset_name": "history-test"},
    )
    item_id = created.json()["id"]
    enriched = client.post(f"/api/v1/vulnerabilities/{item_id}/enrich", headers=headers)
    assert enriched.status_code == 200
    history = client.get(f"/api/v1/vulnerabilities/{item_id}/enrichment-history", headers=headers)
    assert history.status_code == 200
    assert len(history.json()["items"]) == 1


def test_csv_import_creates_valid_rows_and_skips_invalid_rows(client: TestClient):
    headers = access_headers(client)
    csv_content = (
        "cve_id,asset_name,asset_criticality,cvss_score,epss_score,in_kev\n"
        "CVE-2025-11111,web-01,5,9.1,0.82,true\n"
        "not-a-cve,web-02,3,7.0,0.2,false\n"
    )
    response = client.post(
        "/api/v1/vulnerabilities/import-csv",
        headers=headers,
        files={"file": ("findings.csv", csv_content, "text/csv")},
    )
    assert response.status_code == 200
    assert response.json() == {"created": 1, "skipped": 1}


def test_list_vulnerabilities_rejects_invalid_pagination_and_filters(client: TestClient):
    headers = access_headers(client)
    assert client.get("/api/v1/vulnerabilities?limit=0", headers=headers).status_code == 422
    assert client.get("/api/v1/vulnerabilities?skip=-1", headers=headers).status_code == 422
    assert client.get("/api/v1/vulnerabilities?risk_level=urgent", headers=headers).status_code == 422


def test_health_reports_current_release(client: TestClient):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["version"] == "1.1.0"
    assert response.json()["database"] == "ready"
