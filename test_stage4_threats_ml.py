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


def test_ml_training_prediction_and_rule_correlation(client):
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

    # Train & evaluate ML model
    train = client.post("/api/threats/ml/train", json={"contamination": 0.13}, headers=hdr)
    assert train.status_code == 200
    t_data = train.json()
    assert t_data["f1_score"] > 0.5
    assert "does not independently prove" in t_data["evaluation_notes"].lower()

    # Predict on suspicious flow vs normal flow
    pred_anom = client.post(
        "/api/threats/ml/predict",
        json={
            "duration_ms": 14000,
            "bytes_transferred": 5000000,
            "packet_count": 4000,
            "destination_port": 4444,
            "direction": "outbound",
            "status": "flagged",
        },
        headers=hdr,
    )
    assert pred_anom.status_code == 200
    assert pred_anom.json()["is_anomaly"] is True

    # Run hybrid rules + ML + correlation engine
    run = client.post("/api/threats/run-detection", headers=hdr)
    assert run.status_code == 200
    r_data = run.json()
    assert r_data["new_alerts_created"] >= 4
    assert r_data["correlated_incidents_created"] >= 1

    alerts = client.get("/api/threats/alerts", headers=hdr).json()
    categories = {a["category"] for a in alerts}
    assert "port_scanning" in categories
    assert "repeated_failed_logins" in categories
    assert "unusual_outbound" in categories
    assert "ml_anomaly" in categories
