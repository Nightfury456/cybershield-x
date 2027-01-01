"""Training & evaluation pipeline for CyberShield X transaction anomaly detection."""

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
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from app.ml.common import compute_binary_metrics
from app.ml.transaction_features import TX_FEATURE_NAMES, extract_transaction_features, tx_features_to_vector

ROOT_DIR = Path(__file__).resolve().parents[3]
DEFAULT_TX_MODEL_PATH = ROOT_DIR / "models" / "transaction_model.joblib"
DEFAULT_TX_METRICS_PATH = ROOT_DIR / "models" / "transaction_metrics.json"
SYNTHETIC_TX_CSV_PATH = ROOT_DIR / "datasets" / "synthetic" / "transactions_synthetic.csv"


def generate_synthetic_paysim_corpus(total_samples: int = 1500, seed: int = 42) -> pd.DataFrame:
    """Create a clearly labelled synthetic PaySim-style transaction dataset with realistic overlap."""
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []
    suspicious_count = int(total_samples * 0.25)
    normal_count = total_samples - suspicious_count

    for _ in range(normal_count):
        tx_type = rng.choice(["UPI", "NEFT", "IMPS", "PAYMENT", "TRANSFER"])
        avg_amt = rng.uniform(12000.0, 45000.0)
        amount = round(max(250.0, rng.gauss(avg_amt, avg_amt * 0.45)), 2)
        old_org = round(amount + rng.uniform(25000.0, 350000.0), 2)
        new_org = round(max(0.0, old_org - amount), 2)
        old_dest = round(rng.uniform(5000.0, 180000.0), 2)
        new_dest = round(old_dest + amount, 2)
        rows.append(
            {
                "tx_type": tx_type,
                "amount": amount,
                "oldbalance_org": old_org,
                "newbalance_orig": new_org,
                "oldbalance_dest": old_dest,
                "newbalance_dest": new_dest,
                "account_avg_amount": round(avg_amt, 2),
                "tx_velocity_1h": rng.choices([1, 2, 3, 4], weights=[55, 28, 12, 5])[0],
                "beneficiary_is_new": 1 if rng.random() < 0.14 else 0,
                "hour_of_day": rng.randint(8, 21),
                "label": 0,
            }
        )

    for idx in range(suspicious_count):
        tx_type = rng.choice(["TRANSFER", "RTGS", "CASH_OUT", "IMPS"])
        avg_amt = rng.uniform(15000.0, 40000.0)
        # Include both extreme drains and subtle borderline anomalies
        if idx % 5 == 0:
            amount = round(rng.uniform(75000.0, 160000.0), 2)
            old_org = round(amount * rng.uniform(1.1, 1.8), 2)
        else:
            amount = round(rng.uniform(210000.0, 750000.0), 2)
            old_org = round(amount * rng.uniform(1.0, 1.12), 2)
        new_org = round(max(0.0, old_org - amount), 2)
        old_dest = round(rng.uniform(0.0, 5000.0), 2)
        # Mimic PaySim zero-delta destination mule pattern on some cases
        new_dest = old_dest if (idx % 2 == 0) else round(old_dest + amount, 2)
        rows.append(
            {
                "tx_type": tx_type,
                "amount": amount,
                "oldbalance_org": old_org,
                "newbalance_orig": new_org,
                "oldbalance_dest": old_dest,
                "newbalance_dest": new_dest,
                "account_avg_amount": round(avg_amt, 2),
                "tx_velocity_1h": rng.randint(4, 14),
                "beneficiary_is_new": 1 if rng.random() < 0.88 else 0,
                "hour_of_day": rng.choice([0, 1, 2, 3, 4, 23, 14]),
                "label": 1,
            }
        )

    rng.shuffle(rows)
    return pd.DataFrame(rows)


def train_and_evaluate_transaction(
    csv_path: Path | None = None,
    model_output: Path = DEFAULT_TX_MODEL_PATH,
    metrics_output: Path = DEFAULT_TX_METRICS_PATH,
) -> dict[str, Any]:
    """Train Isolation Forest, Random Forest, and XGBoost on transaction anomaly features."""
    if csv_path is not None and csv_path.exists():
        df = pd.read_csv(csv_path)
        if "type" in df.columns and "tx_type" not in df.columns:
            df["tx_type"] = df["type"]
        if "isFraud" in df.columns and "label" not in df.columns:
            df["label"] = df["isFraud"]
        if "step" in df.columns and "hour_of_day" not in df.columns:
            df["hour_of_day"] = df["step"].astype(int) % 24
        if "oldbalanceDest" in df.columns and "beneficiary_is_new" not in df.columns:
            df["beneficiary_is_new"] = (df["oldbalanceDest"].astype(float) == 0.0).astype(int)
        if "account_avg_amount" not in df.columns:
            df["account_avg_amount"] = float(df["amount"].median()) if len(df) else 25000.0
        df = df.dropna(subset=["amount", "label"])
        dataset_source = csv_path.name
        is_synthetic = False
    else:
        df = generate_synthetic_paysim_corpus()
        SYNTHETIC_TX_CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(SYNTHETIC_TX_CSV_PATH, index=False)
        dataset_source = "synthetic_paysim_demo_corpus"
        is_synthetic = True

    records = df.to_dict(orient="records")
    X = np.array([tx_features_to_vector(extract_transaction_features(r)) for r in records], dtype=np.float32)
    y = df["label"].astype(int).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Isolation Forest trained primarily on normal baseline in training split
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

    evaluated = {
        "isolation_forest": compute_binary_metrics(y_test, iso_preds),
        "random_forest": compute_binary_metrics(y_test, rf_preds),
        "xgboost": compute_binary_metrics(y_test, xgb_preds),
    }

    # Select best supervised classifier while retaining Isolation Forest for unsupervised anomaly scoring
    selected_name = "xgboost" if evaluated["xgboost"]["f1_score"] >= evaluated["random_forest"]["f1_score"] else "random_forest"
    selected_model = xgb if selected_name == "xgboost" else rf

    feature_means = X_train.mean(axis=0).tolist()
    feature_stds = np.where(X_train.std(axis=0) > 1e-6, X_train.std(axis=0), 1.0).tolist()

    artifact = {
        "model_name": f"transaction_{selected_name}",
        "algorithm": selected_name,
        "model": selected_model,
        "isolation_forest": iso_forest,
        "scaler": scaler,
        "feature_names": TX_FEATURE_NAMES,
        "feature_means": feature_means,
        "feature_stds": feature_stds,
        "dataset_source": dataset_source,
        "is_synthetic_dataset": is_synthetic,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    model_output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, model_output)

    metrics_payload = {
        "task": "transaction_anomaly_detection",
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
    parser = argparse.ArgumentParser(description="Train CyberShield X transaction anomaly models.")
    parser.add_argument("--csv", type=Path, default=None, help="Optional path to PaySim CSV")
    args = parser.parse_args()
    print(json.dumps(train_and_evaluate_transaction(csv_path=args.csv), indent=2))
