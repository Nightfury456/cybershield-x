"""Shared ML evaluation, attribution, and artifact helpers for CyberShield X."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score


def compute_binary_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
    """Compute standard binary classification metrics and confusion matrix."""
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
    }


def compute_feature_contributions(
    model: Any,
    feature_names: list[str],
    vector: np.ndarray,
    means: list[float],
    stds: list[float],
    top_k: int = 6,
) -> dict[str, float]:
    """Rank feature contributions using model weights/importances and standardized deviations."""
    mean_arr = np.array(means, dtype=np.float32)
    std_arr = np.array(stds, dtype=np.float32)
    z_scores = (vector - mean_arr) / std_arr

    if hasattr(model, "feature_importances_"):
        weights = np.array(model.feature_importances_, dtype=np.float32)
        raw = weights * z_scores
    elif hasattr(model, "named_steps") and hasattr(model.named_steps.get("clf"), "coef_"):
        coefs = np.array(model.named_steps["clf"].coef_[0], dtype=np.float32)
        raw = coefs * z_scores
    else:
        raw = z_scores

    ranked = sorted(zip(feature_names, raw), key=lambda item: abs(item[1]), reverse=True)[:top_k]
    return {name: round(float(val), 4) for name, val in ranked}
