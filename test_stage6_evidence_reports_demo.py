import os
import tempfile
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.session import Base, get_db
from app.database.seed import ensure_seed_users
from app.services.demo_seeder import seed_demo_environment
from app.main import app


@pytest.fixture()
def client():
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    db = TestingSession()
    ensure_seed_users(db)
    seed_demo_environment(db, force_reset=False)
    db.close()

    def override_get_db():
        session = TestingSession()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    engine.dispose()
    if os.path.exists(db_path):
        os.remove(db_path)


def test_evidence_vault_reports_and_demo_reset(client):
    res = client.post(
        "/api/auth/login",
        json={
            "portal": "admin",
            "employee_id": "NV-ADM-001",
            "identifier": "admin@netvigil.local",
            "password": "NetVigil@Admin2026",
        },
    )
    hdr = {"Authorization": f"Bearer {res.json()['access_token']}"}

    # Run detection + investigate first incident to create evidence
    client.post("/api/threats/run-detection", headers=hdr)
    incidents = client.get("/api/incidents", headers=hdr).json()
    client.post(f"/api/incidents/{incidents[0]['id']}/investigate", headers=hdr)

    # Evidence list & SHA-256 integrity verification
    ev_list = client.get("/api/evidence", headers=hdr).json()
    assert len(ev_list) >= 1
    ev_id = ev_list[0]["id"]

    verify = client.post(f"/api/evidence/{ev_id}/verify", headers=hdr)
    assert verify.status_code == 200
    assert verify.json()["integrity_verified"] is True
    assert "not encryption" in verify.json()["explanation"].lower()

    # Evidence download & access history
    dl = client.get(f"/api/evidence/{ev_id}/download", headers=hdr)
    assert dl.status_code == 200
    assert dl.headers["content-type"].startswith("application/json")

    hist = client.get("/api/evidence/access-history", headers=hdr).json()
    actions = {h["action"] for h in hist}
    assert "EVIDENCE_VERIFIED" in actions
    assert "EVIDENCE_DOWNLOADED" in actions

    # Dashboard & Analytics
    dash = client.get("/api/reports/dashboard", headers=hdr)
    assert dash.status_code == 200
    assert dash.json()["metrics"]["total_registered_devices"] >= 7

    analytics = client.get("/api/reports/analytics", headers=hdr)
    assert analytics.status_code == 200
    assert analytics.json()["kpis"]["evidence_records"] >= 1

    # CSV and PDF exports
    csv_res = client.get("/api/reports/export/csv", headers=hdr)
    assert csv_res.status_code == 200
    assert "NETVIGIL Security Report" in csv_res.text

    pdf_res = client.get("/api/reports/export/pdf", headers=hdr)
    assert pdf_res.status_code == 200
    assert pdf_res.content[:4] == b"%PDF"

    # Demo reset restores clean baseline
    reset = client.post("/api/system/demo/reset", headers=hdr)
    assert reset.status_code == 200
    assert reset.json()["seeded"] is True
