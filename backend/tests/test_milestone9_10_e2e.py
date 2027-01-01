from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.blockchain.registry_client import registry_manager
from app.database.seed import DEMO_PASSWORD, seed_database
from app.database.session import Base, get_db
from app.main import app


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    registry_manager.reset_for_tests()
    db_file = Path(tmp_path_factory.mktemp("db")) / "test_m9_10_e2e.db"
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


def test_full_end_to_end_3_bank_demonstration_and_evaluation(client: TestClient):
    analyst_a = _login(client, "analyst@banka.sim")
    admin_a = _login(client, "admin@banka.sim")
    auditor_a = _login(client, "auditor@banka.sim")
    analyst_b = _login(client, "analyst@bankb.sim")
    analyst_c = _login(client, "analyst@bankc.sim")

    hdr_a = {"Authorization": f"Bearer {analyst_a['access_token']}"}
    hdr_admin_a = {"Authorization": f"Bearer {admin_a['access_token']}"}
    hdr_auditor_a = {"Authorization": f"Bearer {auditor_a['access_token']}"}
    hdr_b = {"Authorization": f"Bearer {analyst_b['access_token']}"}
    hdr_c = {"Authorization": f"Bearer {analyst_c['access_token']}"}

    # 1. Bank A simulates a 4-stage ML-scored coordinated attack & correlates it
    chain = client.post(
        "/api/correlation/simulate-chain",
        json={"account_id": "A-9090", "ip_address": "203.0.113.45"},
        headers=hdr_a,
    )
    assert chain.status_code == 200, chain.text
    incident_id = chain.json()["incidents"][-1]

    # 2. Generate evidence-grounded RAG investigation report
    report = client.post("/api/ai/investigate", json={"incident_id": incident_id}, headers=hdr_a).json()
    assert len(report["report_hash"]) == 64

    # 3. Anchor report hash on blockchain & verify intact vs tampered
    reg = client.post(
        "/api/blockchain/register",
        json={"record_type": "evidence_report", "reference_id": report["id"]},
        headers=hdr_a,
    ).json()
    rec_id = reg["record"]["id"]
    assert client.post("/api/blockchain/verify", json={"record_id": rec_id}, headers=hdr_auditor_a).json()["verdict"] == "VERIFIED"
    assert (
        client.post(
            "/api/blockchain/verify",
            json={"record_id": rec_id, "override_content": report["content"] + "X"},
            headers=hdr_auditor_a,
        ).json()["verdict"]
        == "INTEGRITY MISMATCH"
    )

    # 4. Extract sanitized IOCs, Bank A Admin approves & shares IP 203.0.113.45
    extracted = client.post(
        "/api/intelligence/extract-from-incident",
        json={"incident_id": incident_id},
        headers=hdr_a,
    ).json()
    ip_ind = [i for i in extracted if i["value"] == "203.0.113.45"][0]
    if ip_ind["status"] == "proposed":
        client.post(f"/api/intelligence/{ip_ind['id']}/approve", headers=hdr_admin_a)
    share = client.post("/api/intelligence/share", json={"indicator_id": ip_ind["id"]}, headers=hdr_admin_a)
    assert share.status_code == 200

    # 5. Bank B finds local overlap; Bank C finds 0 matches
    b_match = client.post("/api/intelligence/match", json={}, headers=hdr_b).json()
    c_match = client.post("/api/intelligence/match", json={}, headers=hdr_c).json()
    assert any(r["value"] == "203.0.113.45" and r["local_match_count"] >= 1 for r in b_match["results"])
    assert all(r["local_match_count"] == 0 for r in c_match["results"] if r["value"] == "203.0.113.45")

    # 6. Verify System Status & 5-Experiment Research Evaluation API
    sys_status = client.get("/api/system/status", headers=hdr_a)
    assert sys_status.status_code == 200
    assert sys_status.json()["knowledge_base"]["total_documents"] >= 5

    eval_resp = client.post("/api/system/evaluation/run", headers=hdr_a)
    assert eval_resp.status_code == 200
    assert len(eval_resp.json()["experiments"]) == 5

    # 7. Verify Live Dataset Stream Tick endpoint
    tick = client.post("/api/events/stream-tick", headers=hdr_a)
    assert tick.status_code == 201
    assert tick.json()["model_name"] is not None
