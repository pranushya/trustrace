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


def _login(client, portal, employee_id, identifier, password):
    r = client.post(
        "/api/auth/login",
        json={
            "portal": portal,
            "employee_id": employee_id,
            "identifier": identifier,
            "password": password,
        },
    )
    assert r.status_code == 200
    return r.json()["access_token"]


def test_business_devices_and_log_import(client):
    admin_token = _login(client, "admin", "NV-ADM-001", "admin@netvigil.local", "NetVigil@Admin2026")
    emp_token = _login(client, "employee", "NV-EMP-104", "m.patel@netvigil.local", "NetVigil@Emp2026")

    admin_hdr = {"Authorization": f"Bearer {admin_token}"}
    emp_hdr = {"Authorization": f"Bearer {emp_token}"}

    ov = client.get("/api/business/overview", headers=admin_hdr)
    assert ov.status_code == 200
    data = ov.json()
    assert len(data["businesses"]) >= 1
    assert len(data["trusted_devices"]) >= 7

    # Employee sees only their assigned devices (1 or 2)
    emp_devs = client.get("/api/business/devices", headers=emp_hdr)
    assert emp_devs.status_code == 200
    assert len(emp_devs.json()) < len(data["trusted_devices"])

    # Admin registers a new business, network, and device
    biz = client.post(
        "/api/business",
        json={"business_code": "BIZ-TEST-99", "name": "Test Dental Office", "industry": "Dental"},
        headers=admin_hdr,
    )
    assert biz.status_code == 201

    net_id = data["networks"][0]["id"]
    dev = client.post(
        "/api/business/devices",
        json={
            "business_id": data["businesses"][0]["id"],
            "network_id": net_id,
            "device_uid": "DEV-NEW-099",
            "name": "Audit Laptop",
            "device_type": "laptop",
            "ip_address": "192.168.10.99",
            "mac_address": "AA:BB:CC:11:22:33",
            "is_trusted": True,
        },
        headers=admin_hdr,
    )
    assert dev.status_code == 201

    # Zeek log import
    imp = client.post(
        "/api/monitoring/import-logs",
        json={
            "network_id": net_id,
            "source_format": "zeek_conn_tsv",
            "raw_content": "192.168.10.99\t51234\t8.8.8.8\t53\tUDP\tdns_query\t120\tSF",
        },
        headers=admin_hdr,
    )
    assert imp.status_code == 200
    assert imp.json()["imported_count"] == 1

    logs = client.get("/api/monitoring/logs?log_source=imported_zeek", headers=admin_hdr)
    assert logs.status_code == 200
    assert len(logs.json()) == 1
    assert logs.json()[0]["is_demo"] is False
