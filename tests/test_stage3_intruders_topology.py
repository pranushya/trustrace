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


def test_intruder_detection_and_topology(client):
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

    # Discovery scan
    scan = client.post("/api/intruders/scan", headers=hdr)
    assert scan.status_code == 200

    # List detected devices & ensure unknown devices exist without auto-accusing as hacker
    devs = client.get("/api/intruders/devices", headers=hdr)
    assert devs.status_code == 200
    unknowns = [d for d in devs.json() if d["classification"] == "unknown"]
    assert len(unknowns) >= 2

    # Blocking must fail cleanly when no authorized network control is connected
    block_res = client.post(f"/api/intruders/devices/{unknowns[0]['id']}/block", headers=hdr)
    assert block_res.status_code == 400
    assert "no authorized" in block_res.json()["detail"].lower()

    # Approve the visitor mobile phone (unknowns[1] or one of them)
    visitor = next(d for d in unknowns if d["ip_address"] == "192.168.10.204")
    apr = client.post(
        f"/api/intruders/devices/{visitor['id']}/approve",
        json={"name": "Approved Guest Device", "device_type": "mobile"},
        headers=hdr,
    )
    assert apr.status_code == 200

    # Topology endpoint returns database-driven nodes and suspicious edges
    topo = client.get("/api/topology", headers=hdr)
    assert topo.status_code == 200
    body = topo.json()
    assert len(body["nodes"]) >= 7
    assert any(e["suspicious"] for e in body["edges"])
