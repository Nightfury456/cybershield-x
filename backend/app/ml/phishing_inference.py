"""Lazy-loaded inference service for CyberShield X phishing URL detection."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.ml.common import compute_feature_contributions
from app.ml.phishing_features import FEATURE_NAMES, extract_url_features, features_to_vector
from app.ml.train_phishing import DEFAULT_METRICS_PATH, DEFAULT_MODEL_PATH, train_and_evaluate
from app.services.synthetic_generator import risk_level_from_score


@lru_cache(maxsize=1)
def _load_artifact(model_path_str: str) -> dict[str, Any]:
    path = Path(model_path_str)
    if not path.exists():
        train_and_evaluate(model_output=path, metrics_output=DEFAULT_METRICS_PATH)
    return joblib.load(path)


def clear_model_cache() -> None:
    _load_artifact.cache_clear()


def get_phishing_metrics() -> dict[str, Any]:
    if not DEFAULT_METRICS_PATH.exists():
        return train_and_evaluate()
    return json.loads(DEFAULT_METRICS_PATH.read_text(encoding="utf-8"))


def predict_phishing_url(url: str, model_path: Path = DEFAULT_MODEL_PATH) -> dict[str, Any]:
    """Run trained phishing model inference on a single URL without retraining."""
    artifact = _load_artifact(str(model_path))
    model = artifact["model"]
    features = extract_url_features(url)
    vec = np.array([features_to_vector(features)], dtype=np.float32)

    probs = model.predict_proba(vec)[0]
    phish_prob = float(probs[1])
    is_phish = phish_prob >= 0.5
    risk_score = round(phish_prob * 100.0, 2)
    confidence = round(phish_prob if is_phish else (1.0 - phish_prob), 4)

    contributions = compute_feature_contributions(
        model,
        FEATURE_NAMES,
        vec[0],
        artifact["feature_means"],
        artifact["feature_stds"],
    )

    return {
        "url": url,
        "prediction": "suspicious" if is_phish else "benign",
        "classification_label": "phishing" if is_phish else "benign",
        "confidence": confidence,
        "risk_score": risk_score,
        "risk_level": risk_level_from_score(risk_score),
        "model_name": artifact["model_name"],
        "is_synthetic_model": bool(artifact.get("is_synthetic_dataset", True)),
        "extracted_features": features,
        "top_contributions": contributions,
    }
