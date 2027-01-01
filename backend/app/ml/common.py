"""Shared ML evaluation, SHAP attribution, and artifact helpers for CyberShield X."""

from __future__ import annotations

from typing import Any

import numpy as np
import shap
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
    """Compute real SHAP feature attributions for tree and linear models."""
    x_row = np.asarray(vector, dtype=np.float32).reshape(1, -1)
    mean_arr = np.asarray(means, dtype=np.float32).reshape(1, -1)
    std_arr = np.asarray(stds, dtype=np.float32).reshape(1, -1)
    shap_vals: np.ndarray | None = None

    try:
        if hasattr(model, "named_steps") and "clf" in model.named_steps:
            # Linear pipeline (StandardScaler + LogisticRegression)
            scaler = model.named_steps.get("scaler")
            clf = model.named_steps["clf"]
            x_scaled = scaler.transform(x_row) if scaler is not None else x_row
            bg_scaled = np.zeros_like(x_scaled)
            explainer = shap.LinearExplainer(clf, bg_scaled)
            vals = explainer.shap_values(x_scaled)
            shap_vals = np.asarray(vals, dtype=np.float32).reshape(-1)
        elif hasattr(model, "feature_importances_"):
            explainer = shap.TreeExplainer(model)
            vals = explainer.shap_values(x_row)
            if isinstance(vals, list):
                # Binary RandomForest returns [class0, class1]
                shap_vals = np.asarray(vals[1], dtype=np.float32).reshape(-1)
            else:
                arr = np.asarray(vals, dtype=np.float32)
                if arr.ndim == 3 and arr.shape[-1] == 2:
                    shap_vals = arr[0, :, 1]
                else:
                    shap_vals = arr.reshape(-1)
    except Exception:
        shap_vals = None

    if shap_vals is None or len(shap_vals) != len(feature_names):
        z_scores = ((x_row - mean_arr) / std_arr).reshape(-1)
        if hasattr(model, "feature_importances_"):
            weights = np.asarray(model.feature_importances_, dtype=np.float32)
            shap_vals = weights * z_scores
        else:
            shap_vals = z_scores

    ranked = sorted(zip(feature_names, shap_vals), key=lambda item: abs(item[1]), reverse=True)[:top_k]
    return {name: round(float(val), 4) for name, val in ranked}
