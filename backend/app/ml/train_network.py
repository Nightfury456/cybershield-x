"""Training & evaluation pipeline for CyberShield X network & API anomaly detection."""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

from app.ml.common import compute_binary_metrics
from app.ml.network_features import NET_FEATURE_NAMES, extract_network_features, net_features_to_vector

ROOT_DIR = Path(__file__).resolve().parents[3]
DEFAULT_NET_MODEL_PATH = ROOT_DIR / "models" / "network_model.joblib"
DEFAULT_NET_METRICS_PATH = ROOT_DIR / "models" / "network_metrics.json"
SYNTHETIC_NET_CSV_PATH = ROOT_DIR / "datasets" / "synthetic" / "network_api_synthetic.csv"


def generate_synthetic_network_corpus(total_samples: int = 1500, seed: int = 42) -> pd.DataFrame:
    """Create a clearly labelled synthetic CIC-IDS2017 + banking API log dataset."""
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []
    attack_count = int(total_samples * 0.32)
    normal_count = total_samples - attack_count

    for _ in range(normal_count):
        rows.append(
            {
                "endpoint": rng.choice(["/api/v1/accounts/summary", "/api/v1/transactions", "/api/v1/profile"]),
                "requests_per_min": round(rng.uniform(2.0, 26.0), 2),
                "failed_auth_count": rng.choices([0, 1, 2], weights=[82, 14, 4])[0],
                "http_4xx_ratio": round(rng.uniform(0.0, 0.08), 3),
                "bytes_per_sec": round(rng.uniform(1200.0, 18000.0), 1),
                "avg_packet_size": round(rng.uniform(320.0, 920.0), 1),
                "flow_duration_ms": round(rng.uniform(60.0, 420.0), 1),
                "syn_flag_count": rng.randint(1, 3),
                "unique_endpoints_accessed": rng.randint(1, 4),
                "unusual_geo": 1 if rng.random() < 0.05 else 0,
                "off_hours": 1 if rng.random() < 0.12 else 0,
                "attack_category": "normal",
                "label": 0,
            }
        )

    attack_types = ["brute_force", "api_abuse", "ddos_burst", "recon_scan"]
    for idx in range(attack_count):
        cat = attack_types[idx % len(attack_types)]
        if cat == "brute_force":
            row = {
                "endpoint": rng.choice(["/api/v1/auth/login", "/api/v1/otp/verify"]),
                "requests_per_min": round(rng.uniform(45.0, 130.0), 2),
                "failed_auth_count": rng.randint(8, 35),
                "http_4xx_ratio": round(rng.uniform(0.55, 0.95), 3),
                "bytes_per_sec": round(rng.uniform(8000.0, 42000.0), 1),
                "avg_packet_size": round(rng.uniform(220.0, 560.0), 1),
                "flow_duration_ms": round(rng.uniform(120.0, 800.0), 1),
                "syn_flag_count": rng.randint(2, 10),
                "unique_endpoints_accessed": rng.randint(1, 3),
                "unusual_geo": 1 if rng.random() < 0.78 else 0,
                "off_hours": 1 if rng.random() < 0.6 else 0,
            }
        elif cat == "api_abuse":
            row = {
                "endpoint": rng.choice(["/api/v1/beneficiary/add", "/api/v1/transfer/rtgs"]),
                "requests_per_min": round(rng.uniform(35.0, 95.0), 2),
                "failed_auth_count": rng.randint(2, 12),
                "http_4xx_ratio": round(rng.uniform(0.2, 0.65), 3),
                "bytes_per_sec": round(rng.uniform(22000.0, 85000.0), 1),
                "avg_packet_size": round(rng.uniform(480.0, 1200.0), 1),
                "flow_duration_ms": round(rng.uniform(180.0, 1400.0), 1),
                "syn_flag_count": rng.randint(1, 6),
                "unique_endpoints_accessed": rng.randint(3, 8),
                "unusual_geo": 1 if rng.random() < 0.72 else 0,
                "off_hours": 1 if rng.random() < 0.55 else 0,
            }
        elif cat == "ddos_burst":
            row = {
                "endpoint": "/api/v1/auth/login",
                "requests_per_min": round(rng.uniform(180.0, 600.0), 2),
                "failed_auth_count": rng.randint(0, 8),
                "http_4xx_ratio": round(rng.uniform(0.15, 0.75), 3),
                "bytes_per_sec": round(rng.uniform(110000.0, 480000.0), 1),
                "avg_packet_size": round(rng.uniform(64.0, 320.0), 1),
                "flow_duration_ms": round(rng.uniform(15.0, 160.0), 1),
                "syn_flag_count": rng.randint(18, 90),
                "unique_endpoints_accessed": rng.randint(1, 2),
                "unusual_geo": 1 if rng.random() < 0.6 else 0,
                "off_hours": 1 if rng.random() < 0.4 else 0,
            }
        else:  # recon_scan
            row = {
                "endpoint": rng.choice(["/api/v1/admin/config", "/api/v1/accounts/summary"]),
                "requests_per_min": round(rng.uniform(40.0, 110.0), 2),
                "failed_auth_count": rng.randint(1, 6),
                "http_4xx_ratio": round(rng.uniform(0.45, 0.92), 3),
                "bytes_per_sec": round(rng.uniform(5000.0, 28000.0), 1),
                "avg_packet_size": round(rng.uniform(90.0, 260.0), 1),
                "flow_duration_ms": round(rng.uniform(25.0, 200.0), 1),
                "syn_flag_count": rng.randint(6, 25),
                "unique_endpoints_accessed": rng.randint(8, 22),
                "unusual_geo": 1 if rng.random() < 0.65 else 0,
                "off_hours": 1 if rng.random() < 0.5 else 0,
            }
        row["attack_category"] = cat
        row["label"] = 1
        rows.append(row)

    rng.shuffle(rows)
    return pd.DataFrame(rows)


def train_and_evaluate_network(
    csv_path: Path | None = None,
    model_output: Path = DEFAULT_NET_MODEL_PATH,
    metrics_output: Path = DEFAULT_NET_METRICS_PATH,
) -> dict[str, Any]:
    """Train Isolation Forest, Random Forest, and XGBoost on network/API telemetry."""
    if csv_path is not None and csv_path.exists():
        df = pd.read_csv(csv_path).dropna()
        if "attack_category" not in df.columns:
            df["attack_category"] = np.where(df["label"].astype(int) == 1, "network_intrusion", "normal")
        dataset_source = csv_path.name
        is_synthetic = False
    else:
        df = generate_synthetic_network_corpus()
        SYNTHETIC_NET_CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(SYNTHETIC_NET_CSV_PATH, index=False)
        dataset_source = "synthetic_cicids_api_demo_corpus"
        is_synthetic = True

    records = df.to_dict(orient="records")
    X = np.array([net_features_to_vector(extract_network_features(r)) for r in records], dtype=np.float32)
    y = df["label"].astype(int).to_numpy()
    cats = df["attack_category"].astype(str).to_numpy()

    X_train, X_test, y_train, y_test, cat_train, _ = train_test_split(
        X, y, cats, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    contamination = max(0.05, min(0.4, float(y_train.mean())))

    iso_forest = IsolationForest(n_estimators=150, contamination=contamination, random_state=42)
    iso_forest.fit(X_train_scaled)
    iso_preds = np.where(iso_forest.predict(X_test_scaled) == -1, 1, 0)

    rf = RandomForestClassifier(n_estimators=160, max_depth=12, random_state=42, n_jobs=-1)
    rf.fit(X_train, y_train)
    rf_preds = rf.predict(X_test)

    xgb = XGBClassifier(
        n_estimators=160,
        max_depth=5,
        learning_rate=0.08,
        eval_metric="logloss",
        random_state=42,
    )
    xgb.fit(X_train, y_train)
    xgb_preds = xgb.predict(X_test)

    # Category classifier for attack typing
    cat_encoder = LabelEncoder()
    cat_train_encoded = cat_encoder.fit_transform(cat_train)
    cat_model = RandomForestClassifier(n_estimators=120, max_depth=10, random_state=42, n_jobs=-1)
    cat_model.fit(X_train, cat_train_encoded)

    evaluated = {
        "isolation_forest": compute_binary_metrics(y_test, iso_preds),
        "random_forest": compute_binary_metrics(y_test, rf_preds),
        "xgboost": compute_binary_metrics(y_test, xgb_preds),
    }

    selected_name = "xgboost" if evaluated["xgboost"]["f1_score"] >= evaluated["random_forest"]["f1_score"] else "random_forest"
    selected_model = xgb if selected_name == "xgboost" else rf

    feature_means = X_train.mean(axis=0).tolist()
    feature_stds = np.where(X_train.std(axis=0) > 1e-6, X_train.std(axis=0), 1.0).tolist()

    artifact = {
        "model_name": f"network_{selected_name}",
        "algorithm": selected_name,
        "model": selected_model,
        "category_model": cat_model,
        "category_classes": cat_encoder.classes_.tolist(),
        "isolation_forest": iso_forest,
        "scaler": scaler,
        "feature_names": NET_FEATURE_NAMES,
        "feature_means": feature_means,
        "feature_stds": feature_stds,
        "dataset_source": dataset_source,
        "is_synthetic_dataset": is_synthetic,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    model_output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, model_output)

    metrics_payload = {
        "task": "network_api_anomaly_detection",
        "dataset_source": dataset_source,
        "is_synthetic_dataset": is_synthetic,
        "total_samples": int(len(df)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "selected_model": selected_name,
        "models": evaluated,
        "trained_at": artifact["trained_at"],
    }
    metrics_output.parent.mkdir(parents=True, exist_ok=True)
    metrics_output.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")
    return metrics_payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train CyberShield X network/API anomaly models.")
    parser.add_argument("--csv", type=Path, default=None, help="Optional path to CIC-IDS2017/API CSV")
    args = parser.parse_args()
    print(json.dumps(train_and_evaluate_network(csv_path=args.csv), indent=2))
