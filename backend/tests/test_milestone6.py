from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.seed import DEMO_PASSWORD, seed_database
from app.database.session import Base, get_db
from app.main import app
from app.rag.knowledge_index import build_knowledge_index, clear_rag_cache, search_knowledge_base


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db_file = Path(tmp_path_factory.mktemp("db")) / "test_m6.db"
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


def test_faiss_knowledge_index_and_retrieval():
    stats = build_knowledge_index()
    assert stats["documents"] >= 5
    assert stats["chunks"] >= 10
    clear_rag_cache()

    hits = search_knowledge_base("phishing credential theft MITRE T1566", top_k=3)
    assert len(hits) == 3
    assert any("mitre" in h["source_file"] for h in hits)
    assert all(0.0 <= h["similarity_score"] <= 1.0 for h in hits)


def test_shap_explanations_on_ml_endpoints(client: TestClient):
    bank_a = _login(client, "analyst@banka.sim")
    hdr_a = {"Authorization": f"Bearer {bank_a['access_token']}"}

    phish = client.post(
        "/api/detection/phishing",
        json={"url": "http://sbi-kyc-verify-88.xyz/login?verify=1", "persist": False},
        headers=hdr_a,
    )
    assert phish.status_code == 200
    assert len(phish.json()["top_contributions"]) > 0

    tx = client.post(
        "/api/detection/transaction",
        json={
            "amount": 510000,
            "oldbalance_org": 520000,
            "newbalance_orig": 10000,
            "tx_velocity_1h": 8,
            "beneficiary_is_new": True,
            "hour_of_day": 2,
            "persist": False,
        },
        headers=hdr_a,
    )
    assert tx.status_code == 200
    assert len(tx.json()["top_contributions"]) > 0


def test_rag_investigation_report_chat_and_isolation(client: TestClient):
    bank_a = _login(client, "analyst@banka.sim")
    bank_b = _login(client, "analyst@bankb.sim")
    hdr_a = {"Authorization": f"Bearer {bank_a['access_token']}"}
    hdr_b = {"Authorization": f"Bearer {bank_b['access_token']}"}

    kb = client.get("/api/ai/knowledge-base", headers=hdr_a)
    assert kb.status_code == 200
    assert kb.json()["total_documents"] >= 5

    incidents_a = client.get("/api/incidents", headers=hdr_a).json()
    inc_id = incidents_a[0]["id"]

    report_resp = client.post("/api/ai/investigate", json={"incident_id": inc_id}, headers=hdr_a)
    assert report_resp.status_code == 200, report_resp.text
    rep = report_resp.json()
    assert len(rep["report_hash"]) == 64
    assert len(rep["retrieved_chunks"]) >= 1
    assert "executive_summary" in rep["structured_sections"]
    assert "limitations_and_uncertainty" in rep["structured_sections"]

    chat_resp = client.post(
        "/api/ai/chat",
        json={"incident_id": inc_id, "question": "Why was this incident classified as high risk?"},
        headers=hdr_a,
    )
    assert chat_resp.status_code == 200
    chat_body = chat_resp.json()
    assert len(chat_body["observed_event_ids"]) >= 1
    assert len(chat_body["retrieved_chunks"]) >= 1

    # Bank B must not be able to fetch Bank A's report
    forbidden = client.get(f"/api/ai/reports/{rep['id']}", headers=hdr_b)
    assert forbidden.status_code == 403
