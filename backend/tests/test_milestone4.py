from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.seed import DEMO_PASSWORD, seed_database
from app.database.session import Base, get_db
from app.main import app
from app.ml.network_inference import clear_net_model_cache, predict_network_anomaly
from app.ml.train_network import train_and_evaluate_network
from app.ml.train_transaction import train_and_evaluate_transaction
from app.ml.transaction_inference import clear_tx_model_cache, predict_transaction_anomaly


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db_file = Path(tmp_path_factory.mktemp("db")) / "test_m4.db"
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


def test_transaction_training_and_inference(tmp_path):
    model_path = tmp_path / "tx.joblib"
    metrics_path = tmp_path / "tx_metrics.json"
    metrics = train_and_evaluate_transaction(model_output=model_path, metrics_output=metrics_path)

    assert model_path.exists()
    assert metrics["is_synthetic_dataset"] is True
    assert set(metrics["models"].keys()) == {"isolation_forest", "random_forest", "xgboost"}

    clear_tx_model_cache()
    suspicious = predict_transaction_anomaly(
        {
            "tx_type": "RTGS",
            "amount": 520000.0,
            "oldbalance_org": 525000.0,
            "newbalance_orig": 5000.0,
            "oldbalance_dest": 0.0,
            "newbalance_dest": 0.0,
            "account_avg_amount": 22000.0,
            "tx_velocity_1h": 9,
            "beneficiary_is_new": True,
            "hour_of_day": 2,
        },
        model_path=model_path,
    )
    normal = predict_transaction_anomaly(
        {
            "tx_type": "UPI",
            "amount": 4200.0,
            "oldbalance_org": 90000.0,
            "newbalance_orig": 85800.0,
            "oldbalance_dest": 15000.0,
            "newbalance_dest": 19200.0,
            "account_avg_amount": 18000.0,
            "tx_velocity_1h": 1,
            "beneficiary_is_new": False,
            "hour_of_day": 14,
        },
        model_path=model_path,
    )
    assert suspicious["prediction"] == "suspicious"
    assert normal["prediction"] == "benign"
    clear_tx_model_cache()


def test_network_training_and_inference(tmp_path):
    model_path = tmp_path / "net.joblib"
    metrics_path = tmp_path / "net_metrics.json"
    metrics = train_and_evaluate_network(model_output=model_path, metrics_output=metrics_path)

    assert model_path.exists()
    assert metrics["is_synthetic_dataset"] is True
    assert set(metrics["models"].keys()) == {"isolation_forest", "random_forest", "xgboost"}

    clear_net_model_cache()
    attack = predict_network_anomaly(
        {
            "endpoint": "/api/v1/auth/login",
            "requests_per_min": 110.0,
            "failed_auth_count": 26,
            "http_4xx_ratio": 0.85,
            "bytes_per_sec": 35000.0,
            "avg_packet_size": 340.0,
            "flow_duration_ms": 450.0,
            "syn_flag_count": 6,
            "unique_endpoints_accessed": 2,
            "unusual_geo": True,
            "off_hours": True,
        },
        model_path=model_path,
    )
    normal = predict_network_anomaly(
        {
            "endpoint": "/api/v1/accounts/summary",
            "requests_per_min": 8.0,
            "failed_auth_count": 0,
            "http_4xx_ratio": 0.0,
            "bytes_per_sec": 4500.0,
            "avg_packet_size": 600.0,
            "flow_duration_ms": 180.0,
            "syn_flag_count": 1,
            "unique_endpoints_accessed": 2,
            "unusual_geo": False,
            "off_hours": False,
        },
        model_path=model_path,
    )
    assert attack["prediction"] == "suspicious"
    assert attack["attack_category"] != "normal"
    assert normal["prediction"] == "benign"
    assert normal["attack_category"] == "normal"
    clear_net_model_cache()


def test_transaction_and_network_apis_with_isolation(client: TestClient):
    bank_a = _login(client, "analyst@banka.sim")
    bank_b = _login(client, "analyst@bankb.sim")
    hdr_a = {"Authorization": f"Bearer {bank_a['access_token']}"}
    hdr_b = {"Authorization": f"Bearer {bank_b['access_token']}"}

    tx_resp = client.post(
        "/api/detection/transaction",
        json={
            "account_id": "A-1042",
            "counterparty_account": "EXT-MULE-77",
            "tx_type": "RTGS",
            "amount": 490000.0,
            "oldbalance_org": 495000.0,
            "newbalance_orig": 5000.0,
            "account_avg_amount": 20000.0,
            "tx_velocity_1h": 8,
            "beneficiary_is_new": True,
            "hour_of_day": 1,
            "persist": True,
        },
        headers=hdr_a,
    )
    assert tx_resp.status_code == 200, tx_resp.text
    tx_body = tx_resp.json()
    assert tx_body["prediction"] == "suspicious"
    assert tx_body["detection_id"] is not None

    net_resp = client.post(
        "/api/detection/network",
        json={
            "account_id": "A-1042",
            "ip_address": "203.0.113.45",
            "endpoint": "/api/v1/beneficiary/add",
            "requests_per_min": 88.0,
            "failed_auth_count": 15,
            "http_4xx_ratio": 0.6,
            "unusual_geo": True,
            "off_hours": True,
            "persist": True,
        },
        headers=hdr_a,
    )
    assert net_resp.status_code == 200, net_resp.text
    net_body = net_resp.json()
    assert net_body["prediction"] == "suspicious"
    assert net_body["detection_id"] is not None

    results_a = client.get("/api/detection/results?limit=100", headers=hdr_a).json()
    results_b = client.get("/api/detection/results?limit=100", headers=hdr_b).json()
    ids_a = {r["id"] for r in results_a}
    ids_b = {r["id"] for r in results_b}
    assert tx_body["detection_id"] in ids_a
    assert net_body["detection_id"] in ids_a
    assert tx_body["detection_id"] not in ids_b
    assert net_body["detection_id"] not in ids_b

    assert client.get("/api/detection/models/transaction/metrics", headers=hdr_a).status_code == 200
    assert client.get("/api/detection/models/network/metrics", headers=hdr_a).status_code == 200
