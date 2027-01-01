"""Lazy-loaded inference service for CyberShield X network & API anomaly detection."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.ml.common import compute_feature_contributions
from app.ml.network_features import NET_FEATURE_NAMES, extract_network_features, net_features_to_vector
from app.ml.train_network import (
    DEFAULT_NET_METRICS_PATH,
    DEFAULT_NET_MODEL_PATH,
    train_and_evaluate_network,
)
from app.services.synthetic_generator import risk_level_from_score


@lru_cache(maxsize=1)
def _load_net_artifact(model_path_str: str) -> dict[str, Any]:
    path = Path(model_path_str)
    if not path.exists():
        train_and_evaluate_network(model_output=path, metrics_output=DEFAULT_NET_METRICS_PATH)
    return joblib.load(path)


def clear_net_model_cache() -> None:
    _load_net_artifact.cache_clear()


def get_network_metrics() -> dict[str, Any]:
    if not DEFAULT_NET_METRICS_PATH.exists():
        return train_and_evaluate_network()
    return json.loads(DEFAULT_NET_METRICS_PATH.read_text(encoding="utf-8"))


def predict_network_anomaly(
    payload: dict[str, Any],
    model_path: Path = DEFAULT_NET_MODEL_PATH,
) -> dict[str, Any]:
    """Classify network / banking API telemetry as benign or suspicious with attack category."""
    artifact = _load_net_artifact(str(model_path))
    features = extract_network_features(payload)
    vec = np.array([net_features_to_vector(features)], dtype=np.float32)

    model = artifact["model"]
    suspicious_prob = float(model.predict_proba(vec)[0][1])

    scaled = artifact["scaler"].transform(vec)
    iso_raw = float(artifact["isolation_forest"].decision_function(scaled)[0])
    anomaly_score = round(min(1.0, max(0.0, 0.5 - iso_raw)), 4)

    risk_score = round(min(100.0, max(0.0, (0.8 * suspicious_prob + 0.2 * anomaly_score) * 100.0)), 2)
    is_suspicious = suspicious_prob >= 0.5 or risk_score >= 55.0
    confidence = round(suspicious_prob if is_suspicious else (1.0 - suspicious_prob), 4)

    cat_idx = int(artifact["category_model"].predict(vec)[0])
    predicted_cat = str(artifact["category_classes"][cat_idx])
    if not is_suspicious:
        predicted_cat = "normal"
    elif predicted_cat == "normal":
        predicted_cat = "api_abuse"

    contributions = compute_feature_contributions(
        model,
        NET_FEATURE_NAMES,
        vec[0],
        artifact["feature_means"],
        artifact["feature_stds"],
    )

    return {
        "prediction": "suspicious" if is_suspicious else "benign",
        "attack_category": predicted_cat,
        "anomaly_score": anomaly_score,
        "confidence": confidence,
        "risk_score": risk_score,
        "risk_level": risk_level_from_score(risk_score),
        "model_name": artifact["model_name"],
        "is_synthetic_model": bool(artifact.get("is_synthetic_dataset", True)),
        "extracted_features": features,
        "top_contributions": contributions,
    }
