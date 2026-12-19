import os
import tempfile
import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.session import Base, get_db
from app.database.seed import ensure_seed_users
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


def test_health_and_login_roles(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["service"] == "NETVIGIL"

    # Admin login on employee portal must be rejected
    bad_portal = client.post(
        "/api/auth/login",
        json={
            "portal": "employee",
            "employee_id": "NV-ADM-001",
            "identifier": "admin@netvigil.local",
            "password": "NetVigil@Admin2026",
        },
    )
    assert bad_portal.status_code == 403

    # Valid admin login
    admin_res = client.post(
        "/api/auth/login",
        json={
            "portal": "admin",
            "employee_id": "NV-ADM-001",
            "identifier": "admin@netvigil.local",
            "password": "NetVigil@Admin2026",
        },
    )
    assert admin_res.status_code == 200
    admin_token = admin_res.json()["access_token"]
    assert admin_res.json()["user"]["role"] == "admin"

    # Valid employee login
    emp_res = client.post(
        "/api/auth/login",
        json={
            "portal": "employee",
            "employee_id": "NV-EMP-104",
            "identifier": "m.patel@netvigil.local",
            "password": "NetVigil@Emp2026",
        },
    )
    assert emp_res.status_code == 200
    emp_token = emp_res.json()["access_token"]

    # RBAC check: employee cannot list employees or view audit logs
    assert client.get("/api/auth/employees", headers={"Authorization": f"Bearer {emp_token}"}).status_code == 403
    assert client.get("/api/system/audit-logs", headers={"Authorization": f"Bearer {emp_token}"}).status_code == 403
    assert client.get("/api/auth/employees", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 200


def test_failed_login_lockout_and_otp_and_reset(client):
    # Trigger 5 failed attempts on NV-EMP-108
    for i in range(5):
        r = client.post(
            "/api/auth/login",
            json={
                "portal": "employee",
                "employee_id": "NV-EMP-108",
                "identifier": "s.okafor@netvigil.local",
                "password": "WrongPassword123",
            },
        )
        assert r.status_code == (423 if i == 4 else 401)

    # Even with correct password, account is locked
    locked_res = client.post(
        "/api/auth/login",
        json={
            "portal": "employee",
            "employee_id": "NV-EMP-108",
            "identifier": "s.okafor@netvigil.local",
            "password": "NetVigil@Emp2026",
        },
    )
    assert locked_res.status_code == 423

    # Forgot & Reset password unlocks and updates password
    fp = client.post(
        "/api/auth/forgot-password",
        json={"portal": "employee", "employee_id": "NV-EMP-108", "email": "s.okafor@netvigil.local"},
    )
    assert fp.status_code == 200
    token = fp.json()["demo_reset_token"]

    rp = client.post(
        "/api/auth/reset-password",
        json={
            "employee_id": "NV-EMP-108",
            "email": "s.okafor@netvigil.local",
            "reset_token": token,
            "new_password": "NewSecurePassword!9",
        },
    )
    assert rp.status_code == 200

    # Sign in with new password
    ok = client.post(
        "/api/auth/login",
        json={
            "portal": "employee",
            "employee_id": "NV-EMP-108",
            "identifier": "s.okafor@netvigil.local",
            "password": "NewSecurePassword!9",
        },
    )
    assert ok.status_code == 200
    emp_token = ok.json()["access_token"]

    # Enable OTP and verify two-step login
    setup = client.get("/api/auth/otp/setup", headers={"Authorization": f"Bearer {emp_token}"}).json()
    code = pyotp.TOTP(setup["secret"]).now()
    en = client.post(
        "/api/auth/otp/verify-enable",
        json={"otp_code": code},
        headers={"Authorization": f"Bearer {emp_token}"},
    )
    assert en.status_code == 200

    step1 = client.post(
        "/api/auth/login",
        json={
            "portal": "employee",
            "employee_id": "NV-EMP-108",
            "identifier": "s.okafor@netvigil.local",
            "password": "NewSecurePassword!9",
        },
    )
    assert step1.status_code == 200
    assert step1.json()["requires_otp"] is True

    step2 = client.post(
        "/api/auth/login",
        json={
            "portal": "employee",
            "employee_id": "NV-EMP-108",
            "identifier": "s.okafor@netvigil.local",
            "password": "NewSecurePassword!9",
            "otp_code": pyotp.TOTP(setup["secret"]).now(),
        },
    )
    assert step2.status_code == 200
    assert step2.json()["access_token"] is not None
