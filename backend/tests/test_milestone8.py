from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.blockchain.registry_client import registry_manager
from app.database.seed import DEMO_PASSWORD, seed_database
from app.database.session import Base, get_db
from app.intelligence.stix import build_stix_indicator, canonical_stix_hash
from app.main import app


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    registry_manager.reset_for_tests()
    db_file = Path(tmp_path_factory.mktemp("db")) / "test_m8.db"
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
    registry_manager.reset_for_tests()


def _login(client: TestClient, email: str) -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": DEMO_PASSWORD})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_stix_builder_and_canonical_hash():
    stix = build_stix_indicator(
        indicator_type="ip",
        value="203.0.113.45",
        threat_category="network",
        confidence=90,
        source_bank_code="BANK_A",
    )
    assert stix["type"] == "indicator"
    assert stix["spec_version"] == "2.1"
    assert stix["pattern"] == "[ipv4-addr:value = '203.0.113.45']"
    assert len(canonical_stix_hash(stix)) == 64


def test_collaborative_sharing_approval_and_cross_bank_matching(client: TestClient):
    analyst_a = _login(client, "analyst@banka.sim")
    admin_a = _login(client, "admin@banka.sim")
    analyst_b = _login(client, "analyst@bankb.sim")
    analyst_c = _login(client, "analyst@bankc.sim")

    hdr_analyst_a = {"Authorization": f"Bearer {analyst_a['access_token']}"}
    hdr_admin_a = {"Authorization": f"Bearer {admin_a['access_token']}"}
    hdr_b = {"Authorization": f"Bearer {analyst_b['access_token']}"}
    hdr_c = {"Authorization": f"Bearer {analyst_c['access_token']}"}

    # 1. Bank A analyst proposes shared malicious IP 203.0.113.45 (present in Bank B's seeded events, absent in Bank C)
    prop = client.post(
        "/api/intelligence/propose",
        json={
            "indicator_type": "ip",
            "value": "203.0.113.45",
            "threat_category": "api_abuse",
            "confidence": 92,
        },
        headers=hdr_analyst_a,
    )
    assert prop.status_code == 201, prop.text
    ind_id = prop.json()["id"]
    assert prop.json()["status"] == "proposed"

    # 2. Analyst cannot self-approve or share (RBAC enforced)
    assert client.post(f"/api/intelligence/{ind_id}/approve", headers=hdr_analyst_a).status_code == 403
    assert client.post("/api/intelligence/share", json={"indicator_id": ind_id}, headers=hdr_analyst_a).status_code == 403

    # 3. Bank A Admin approves and shares -> anchors hash on blockchain
    approved = client.post(f"/api/intelligence/{ind_id}/approve", headers=hdr_admin_a)
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"

    shared = client.post("/api/intelligence/share", json={"indicator_id": ind_id}, headers=hdr_admin_a)
    assert shared.status_code == 200, shared.text
    assert shared.json()["shared_with_count"] == 2
    assert len(shared.json()["canonical_hash"]) == 64

    # 4. Bank B receives verified intelligence and finds matching local events in Bank B
    recv_b = client.get("/api/intelligence/received", headers=hdr_b).json()
    assert len(recv_b) >= 1
    assert recv_b[0]["integrity_verified"] is True
    assert recv_b[0]["verification_label"] == "INTEGRITY VERIFIED"

    match_b = client.post("/api/intelligence/match", json={}, headers=hdr_b)
    assert match_b.status_code == 200
    b_res = [r for r in match_b.json()["results"] if r["value"] == "203.0.113.45"][0]
    assert b_res["local_match_count"] >= 1
    assert b_res["status"] == "LOCALLY_MATCHED"

    # 5. Bank C receives same intelligence, verifies integrity, and finds 0 local matches
    match_c = client.post("/api/intelligence/match", json={}, headers=hdr_c)
    assert match_c.status_code == 200
    c_res = [r for r in match_c.json()["results"] if r["value"] == "203.0.113.45"][0]
    assert c_res["integrity_verified"] is True
    assert c_res["local_match_count"] == 0
    assert c_res["status"] == "NO_LOCAL_MATCH"
