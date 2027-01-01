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
    db_file = Path(tmp_path_factory.mktemp("db")) / "test_m7.db"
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


def test_blockchain_anchor_verify_and_tamper_detection(client: TestClient):
    analyst_a = _login(client, "analyst@banka.sim")
    auditor_a = _login(client, "auditor@banka.sim")
    analyst_b = _login(client, "analyst@bankb.sim")

    hdr_a = {"Authorization": f"Bearer {analyst_a['access_token']}"}
    hdr_auditor = {"Authorization": f"Bearer {auditor_a['access_token']}"}
    hdr_b = {"Authorization": f"Bearer {analyst_b['access_token']}"}

    status_resp = client.get("/api/blockchain/status", headers=hdr_a)
    assert status_resp.status_code == 200
    assert status_resp.json()["connected"] is True
    assert status_resp.json()["contract_address"].startswith("0x")

    # Generate an investigation report for Bank A's seeded incident
    incs = client.get("/api/incidents", headers=hdr_a).json()
    rep = client.post("/api/ai/investigate", json={"incident_id": incs[0]["id"]}, headers=hdr_a).json()

    # Auditor cannot anchor new records (read/verify only)
    auditor_anchor = client.post(
        "/api/blockchain/register",
        json={"record_type": "evidence_report", "reference_id": rep["id"]},
        headers=hdr_auditor,
    )
    assert auditor_anchor.status_code == 403

    # Analyst anchors report hash on-chain
    anchor = client.post(
        "/api/blockchain/register",
        json={"record_type": "evidence_report", "reference_id": rep["id"]},
        headers=hdr_a,
    )
    assert anchor.status_code == 200, anchor.text
    anchor_body = anchor.json()
    rec_id = anchor_body["record"]["id"]
    assert anchor_body["chain"]["version"] == 1
    assert len(anchor_body["record"]["record_hash"]) == 64

    # Auditor verifies intact off-chain report -> VERIFIED
    verified = client.post(
        "/api/blockchain/verify",
        json={"record_id": rec_id},
        headers=hdr_auditor,
    )
    assert verified.status_code == 200
    assert verified.json()["verdict"] == "VERIFIED"
    assert verified.json()["matches"] is True

    # Simulate modifying 1 word in report -> INTEGRITY MISMATCH
    tampered = client.post(
        "/api/blockchain/verify",
        json={"record_id": rec_id, "override_content": rep["content"] + "\nTAMPERED_LINE"},
        headers=hdr_auditor,
    )
    assert tampered.status_code == 200
    assert tampered.json()["verdict"] == "INTEGRITY MISMATCH"
    assert tampered.json()["matches"] is False

    # Uploaded file verification -> VERIFIED vs MISMATCH
    upload_ok = client.post(
        "/api/blockchain/verify-file",
        data={"record_id": rec_id},
        files={"file": ("report.md", rep["content"].encode("utf-8"), "text/markdown")},
        headers=hdr_auditor,
    )
    assert upload_ok.status_code == 200
    assert upload_ok.json()["verdict"] == "VERIFIED"

    # Cross-bank isolation: Bank B cannot verify or fetch Bank A's blockchain record
    assert client.get(f"/api/blockchain/records/{rec_id}", headers=hdr_b).status_code == 403
    assert client.post("/api/blockchain/verify", json={"record_id": rec_id}, headers=hdr_b).status_code == 403
