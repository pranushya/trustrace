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


def test_autonomous_investigation_and_smart_response(client):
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

    # Run detection to create correlated incidents
    client.post("/api/threats/run-detection", headers=hdr)
    incidents = client.get("/api/incidents", headers=hdr).json()
    assert len(incidents) >= 1

    target_inc = incidents[0]
    inv = client.post(f"/api/incidents/{target_inc['id']}/investigate", headers=hdr)
    assert inv.status_code == 200
    body = inv.json()
    assert body["investigation"]["timeline_events"] >= 2
    assert len(body["investigation"]["evidence_sha256"]) == 64

    recs = client.get(f"/api/response/recommendations?incident_id={target_inc['id']}", headers=hdr).json()
    assert len(recs) >= 2

    # Approve and complete a recommendation; verify network control honesty
    ctrl_rec = next((r for r in recs if r["requires_network_control"]), recs[0])
    dec = client.post(
        f"/api/response/recommendations/{ctrl_rec['id']}/decide",
        json={"decision": "completed", "notes": "Isolated manually on switch port"},
        headers=hdr,
    )
    assert dec.status_code == 200
    assert dec.json()["executed_on_control"] is False
