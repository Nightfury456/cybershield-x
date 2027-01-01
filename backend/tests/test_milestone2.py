from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.seed import DEMO_PASSWORD, seed_database
from app.database.session import Base, get_db
from app.main import app
from app.services.synthetic_generator import generate_synthetic_telemetry


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db_file = Path(tmp_path_factory.mktemp("db")) / "test_m2.db"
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


def test_synthetic_generator_is_deterministic():
    run1 = generate_synthetic_telemetry(seed=42)
    run2 = generate_synthetic_telemetry(seed=42)
    assert len(run1["transactions"]) == 54
    assert len(run1["security_events"]) == 54
    assert run1["transactions"][0]["amount"] == run2["transactions"][0]["amount"]
    assert run1["security_events"][0]["ip_address"] == run2["security_events"][0]["ip_address"]


def test_events_list_detail_and_tenant_isolation(client: TestClient):
    bank_a = _login(client, "analyst@banka.sim")
    bank_b = _login(client, "analyst@bankb.sim")
    headers_a = {"Authorization": f"Bearer {bank_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {bank_b['access_token']}"}

    events_a = client.get("/api/events?limit=100", headers=headers_a).json()
    events_b = client.get("/api/events?limit=100", headers=headers_b).json()

    assert len(events_a) == 21
    assert len(events_b) == 18
    assert all(ev["bank_id"] == bank_a["user"]["bank_id"] for ev in events_a)
    assert all(ev["bank_id"] == bank_b["user"]["bank_id"] for ev in events_b)

    # Filter test
    phish_a = client.get("/api/events?event_type=phishing", headers=headers_a).json()
    assert len(phish_a) >= 1
    assert all(ev["event_type"] == "phishing" for ev in phish_a)

    # Cross-bank single-event read must return 403
    bank_b_event_id = events_b[0]["id"]
    forbidden = client.get(f"/api/events/{bank_b_event_id}", headers=headers_a)
    assert forbidden.status_code == 403

    # Same-bank detail succeeds
    ok_detail = client.get(f"/api/events/{bank_b_event_id}", headers=headers_b)
    assert ok_detail.status_code == 200
    assert ok_detail.json()["raw_features"]["is_simulated"] is True


def test_transactions_tenant_isolation(client: TestClient):
    bank_a = _login(client, "analyst@banka.sim")
    bank_b = _login(client, "analyst@bankb.sim")

    tx_a = client.get("/api/transactions", headers={"Authorization": f"Bearer {bank_a['access_token']}"}).json()
    tx_b = client.get("/api/transactions", headers={"Authorization": f"Bearer {bank_b['access_token']}"}).json()

    assert len(tx_a) == 18
    assert len(tx_b) == 18
    assert all(t["account_id"].startswith("A-") for t in tx_a)
    assert all(t["account_id"].startswith("B-") for t in tx_b)


def test_dashboard_filters_and_live_simulation(client: TestClient):
    analyst_a = _login(client, "analyst@banka.sim")
    auditor_a = _login(client, "auditor@banka.sim")
    bank_a_id = analyst_a["user"]["bank_id"]

    filtered = client.get(
        f"/api/banks/{bank_a_id}/dashboard?category=phishing&severity=critical",
        headers={"Authorization": f"Bearer {analyst_a['access_token']}"},
    )
    assert filtered.status_code == 200
    assert filtered.json()["total_security_events"] >= 1

    # Auditor cannot trigger simulated events
    auditor_sim = client.post(
        "/api/events/simulate",
        json={"event_type": "network", "suspicious": True},
        headers={"Authorization": f"Bearer {auditor_a['access_token']}"},
    )
    assert auditor_sim.status_code == 403

    # Analyst can trigger simulated event for their own bank
    before_count = len(
        client.get("/api/events?limit=100", headers={"Authorization": f"Bearer {analyst_a['access_token']}"}).json()
    )
    sim_resp = client.post(
        "/api/events/simulate",
        json={"event_type": "phishing", "account_id": "A-9999", "suspicious": True},
        headers={"Authorization": f"Bearer {analyst_a['access_token']}"},
    )
    assert sim_resp.status_code == 201
    after_count = len(
        client.get("/api/events?limit=100", headers={"Authorization": f"Bearer {analyst_a['access_token']}"}).json()
    )
    assert after_count == before_count + 1
