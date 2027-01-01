from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.seed import DEMO_PASSWORD, seed_database
from app.database.session import Base, get_db
from app.main import app
from app.ml.phishing_features import extract_url_features
from app.ml.phishing_inference import clear_model_cache, predict_phishing_url
from app.ml.train_phishing import train_and_evaluate


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db_file = Path(tmp_path_factory.mktemp("db")) / "test_m3.db"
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


def test_url_feature_extraction():
    feats = extract_url_features("http://192.168.1.10/sbi-kyc-verify/login?otp=123&user=test")
    assert feats["uses_https"] == 0
    assert feats["has_ip_address"] == 1
    assert feats["suspicious_keyword_count"] >= 3
    assert feats["query_param_count"] == 2


def test_phishing_training_pipeline(tmp_path):
    model_path = tmp_path / "phishing.joblib"
    metrics_path = tmp_path / "metrics.json"
    metrics = train_and_evaluate(model_output=model_path, metrics_output=metrics_path)

    assert model_path.exists()
    assert metrics_path.exists()
    assert metrics["is_synthetic_dataset"] is True
    assert set(metrics["models"].keys()) == {"logistic_regression", "random_forest", "xgboost"}
    for m in metrics["models"].values():
        assert 0.0 <= m["f1_score"] <= 1.0
        assert len(m["confusion_matrix"]) == 2

    clear_model_cache()
    phish_pred = predict_phishing_url("http://hdfc-kyc-verify-99.xyz/login?session=9911", model_path=model_path)
    benign_pred = predict_phishing_url("https://www.hdfcbank.com/personal-banking", model_path=model_path)
    assert phish_pred["prediction"] == "suspicious"
    assert benign_pred["prediction"] == "benign"
    clear_model_cache()


def test_phishing_api_and_tenant_isolation(client: TestClient):
    bank_a = _login(client, "analyst@banka.sim")
    bank_b = _login(client, "analyst@bankb.sim")
    headers_a = {"Authorization": f"Bearer {bank_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {bank_b['access_token']}"}

    scan = client.post(
        "/api/detection/phishing",
        json={
            "url": "http://sbi-otp-unlock-44.xyz/login?verify=1",
            "account_id": "A-1088",
            "ip_address": "203.0.113.55",
            "persist": True,
        },
        headers=headers_a,
    )
    assert scan.status_code == 200, scan.text
    body = scan.json()
    assert body["prediction"] == "suspicious"
    assert body["risk_score"] >= 50.0
    assert body["detection_id"] is not None
    assert len(body["top_contributions"]) > 0

    results_a = client.get("/api/detection/results", headers=headers_a).json()
    results_b = client.get("/api/detection/results", headers=headers_b).json()
    assert any(r["id"] == body["detection_id"] for r in results_a)
    assert not any(r["id"] == body["detection_id"] for r in results_b)

    metrics_resp = client.get("/api/detection/models/phishing/metrics", headers=headers_a)
    assert metrics_resp.status_code == 200
    assert "selected_model" in metrics_resp.json()
