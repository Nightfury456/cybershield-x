"""Lazy-loaded inference service for CyberShield X transaction anomaly detection."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.ml.common import compute_feature_contributions
from app.ml.train_transaction import (
    DEFAULT_TX_METRICS_PATH,
    DEFAULT_TX_MODEL_PATH,
    train_and_evaluate_transaction,
)
from app.ml.transaction_features import TX_FEATURE_NAMES, extract_transaction_features, tx_features_to_vector
from app.services.synthetic_generator import risk_level_from_score


@lru_cache(maxsize=1)
def _load_tx_artifact(model_path_str: str) -> dict[str, Any]:
    path = Path(model_path_str)
    if not path.exists():
        train_and_evaluate_transaction(model_output=path, metrics_output=DEFAULT_TX_METRICS_PATH)
    return joblib.load(path)


def clear_tx_model_cache() -> None:
    _load_tx_artifact.cache_clear()


def get_transaction_metrics() -> dict[str, Any]:
    if not DEFAULT_TX_METRICS_PATH.exists():
        return train_and_evaluate_transaction()
    return json.loads(DEFAULT_TX_METRICS_PATH.read_text(encoding="utf-8"))


def predict_transaction_anomaly(
    payload: dict[str, Any],
    model_path: Path = DEFAULT_TX_MODEL_PATH,
) -> dict[str, Any]:
    """Score a transaction for behavioural anomalies without claiming confirmed fraud."""
    artifact = _load_tx_artifact(str(model_path))
    features = extract_transaction_features(payload)
    vec = np.array([tx_features_to_vector(features)], dtype=np.float32)

    model = artifact["model"]
    suspicious_prob = float(model.predict_proba(vec)[0][1])

    # Unsupervised Isolation Forest anomaly score normalized to [0, 1]
    scaled = artifact["scaler"].transform(vec)
    iso_raw = float(artifact["isolation_forest"].decision_function(scaled)[0])
    anomaly_score = round(min(1.0, max(0.0, 0.5 - iso_raw)), 4)

    risk_score = round(min(100.0, max(0.0, (0.75 * suspicious_prob + 0.25 * anomaly_score) * 100.0)), 2)
    is_suspicious = suspicious_prob >= 0.5 or risk_score >= 55.0
    confidence = round(suspicious_prob if is_suspicious else (1.0 - suspicious_prob), 4)

    contributions = compute_feature_contributions(
        model,
        TX_FEATURE_NAMES,
        vec[0],
        artifact["feature_means"],
        artifact["feature_stds"],
    )

    return {
        "prediction": "suspicious" if is_suspicious else "benign",
        "anomaly_score": anomaly_score,
        "confidence": confidence,
        "risk_score": risk_score,
        "risk_level": risk_level_from_score(risk_score),
        "model_name": artifact["model_name"],
        "is_synthetic_model": bool(artifact.get("is_synthetic_dataset", True)),
        "note": "Anomaly score indicates statistical deviation requiring human analyst verification, not confirmed fraud.",
        "extracted_features": features,
        "top_contributions": contributions,
    }
