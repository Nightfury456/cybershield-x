from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.seed import DEMO_PASSWORD, seed_database
from app.database.session import Base, get_db
from app.main import app


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db_file = Path(tmp_path_factory.mktemp("db")) / "test_m5.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestingSessionLocal() as db:
        seed_database(db)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def _login(client: TestClient, email: str) -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": DEMO_PASSWORD})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_correlation_rules_and_simulated_attack_chain(client: TestClient):
    bank_a = _login(client, "analyst@banka.sim")
    bank_b = _login(client, "analyst@bankb.sim")
    hdr_a = {"Authorization": f"Bearer {bank_a['access_token']}"}
    hdr_b = {"Authorization": f"Bearer {bank_b['access_token']}"}

    rules_resp = client.get("/api/correlation/rules", headers=hdr_a)
    assert rules_resp.status_code == 200
    assert len(rules_resp.json()["rules"]) >= 5

    # Simulate a 4-stage attack chain for Bank A
    sim = client.post(
        "/api/correlation/simulate-chain",
        json={"account_id": "A-7721", "ip_address": "203.0.113.77"},
        headers=hdr_a,
    )
    assert sim.status_code == 200, sim.text
    sim_body = sim.json()
    assert sim_body["simulated_events"] == 4
    assert sim_body["incidents_created"] >= 1

    # Re-running correlation immediately should not duplicate the same incident
    rerun = client.post(
        "/api/correlation/run",
        json={"window_minutes": 60, "min_score_threshold": 50},
        headers=hdr_a,
    )
    assert rerun.status_code == 200
    assert rerun.json()["incidents_created"] == 0

    # Inspect the newly correlated incident timeline
    new_inc_id = sim_body["incidents"][-1]
    detail = client.get(f"/api/incidents/{new_inc_id}", headers=hdr_a)
    assert detail.status_code == 200
    inc_data = detail.json()
    assert inc_data["correlation_score"] >= 50.0
    assert len(inc_data["timeline"]) >= 4
    assert "phishing" in inc_data["layers"]
    assert "transaction" in inc_data["layers"]

    # Bank B must be blocked from viewing Bank A's correlated incident
    forbidden = client.get(f"/api/incidents/{new_inc_id}", headers=hdr_b)
    assert forbidden.status_code == 403

    # Update status workflow
    patch = client.patch(
        f"/api/incidents/{new_inc_id}/status",
        json={"status": "investigating"},
        headers=hdr_a,
    )
    assert patch.status_code == 200
    assert patch.json()["status"] == "investigating"
