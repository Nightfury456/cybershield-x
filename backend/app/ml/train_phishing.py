"""Training and evaluation pipeline for CyberShield X phishing URL detection.

Supports real public dataset CSVs (PhishTank / URLhaus / Kaggle) via --csv, or
generates a clearly labelled synthetic URL corpus when no CSV is provided.
"""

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
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from app.ml.phishing_features import FEATURE_NAMES, extract_url_features, features_to_vector

ROOT_DIR = Path(__file__).resolve().parents[3]
DEFAULT_MODEL_PATH = ROOT_DIR / "models" / "phishing_model.joblib"
DEFAULT_METRICS_PATH = ROOT_DIR / "models" / "phishing_metrics.json"
SYNTHETIC_CSV_PATH = ROOT_DIR / "datasets" / "synthetic" / "phishing_urls_synthetic.csv"


def generate_synthetic_url_corpus(samples_per_class: int = 600, seed: int = 42) -> pd.DataFrame:
    """Create a clearly labelled synthetic banking URL dataset for academic prototyping."""
    rng = random.Random(seed)
    benign_domains = [
        "onlinesbi.sbi",
        "hdfcbank.com",
        "icicibank.com",
        "axisbank.com",
        "kotak.com",
        "bankofbaroda.in",
        "rbi.org.in",
        "npci.org.in",
        "razorpay.com",
        "docs.python.org",
        "github.com",
        "wikipedia.org",
    ]
    benign_paths = [
        "",
        "/personal-banking",
        "/accounts/summary",
        "/support/faq",
        "/cards/offers",
        "/corporate/portal",
        "/netbanking/login",
        "/help/security-tips",
        "/about/investors",
    ]
    phish_brands = ["sbi", "hdfc", "icici", "axis", "kotak", "upi", "rbi", "apexbank", "metrobank"]
    phish_actions = ["kyc-verify", "secure-login", "otp-update", "unlock-account", "reward-claim", "urgent-suspend"]
    risky_tlds = ["xyz", "top", "click", "tk", "ml", "work", "info", "com"]

    rows: list[dict[str, Any]] = []

    for _ in range(samples_per_class):
        dom = rng.choice(benign_domains)
        path = rng.choice(benign_paths)
        sub = rng.choice(["", "www.", "netbanking.", "corporate."])
        scheme = "https" if rng.random() > 0.06 else "http"
        query = f"?lang={rng.choice(['en', 'hi'])}" if rng.random() < 0.2 else ""
        rows.append({"url": f"{scheme}://{sub}{dom}{path}{query}", "label": 0})

    for idx in range(samples_per_class):
        brand = rng.choice(phish_brands)
        action = rng.choice(phish_actions)
        tld = rng.choice(risky_tlds)
        scheme = "http" if rng.random() > 0.28 else "https"
        pattern = idx % 5
        if pattern == 0:
            url = f"{scheme}://{brand}-{action}-{rng.randint(10, 99)}.{tld}/login?session={rng.randint(10000, 99999)}&verify=1"
        elif pattern == 1:
            ip = f"{rng.randint(11, 220)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            url = f"{scheme}://{ip}/{brand}/account/verify/otp.php?token={rng.randint(1000, 9999)}"
        elif pattern == 2:
            url = f"{scheme}://secure.{brand}.login-verify.{tld}/webscr/confirm?id={rng.randint(100, 999)}&user=bank"
        elif pattern == 3:
            url = f"{scheme}://portal.{brand}-support.com@{rng.randint(10, 99)}.{tld}/update-kyc"
        else:
            url = f"{scheme}://xn--{brand}-auth-{rng.randint(1, 50)}.{tld}/signin/wallet/unlock?ref={rng.randint(100, 999)}"
        rows.append({"url": url, "label": 1})

    rng.shuffle(rows)
    return pd.DataFrame(rows)


def _normalize_label(val: Any) -> int:
    if isinstance(val, (int, float, np.integer, np.floating)):
        return 1 if int(val) == 1 else 0
    text = str(val).strip().lower()
    return 1 if text in {"1", "phishing", "bad", "malicious", "spam", "true"} else 0


def train_and_evaluate(
    csv_path: Path | None = None,
    model_output: Path = DEFAULT_MODEL_PATH,
    metrics_output: Path = DEFAULT_METRICS_PATH,
) -> dict[str, Any]:
    """Train Logistic Regression, Random Forest, and XGBoost and persist the best model."""
    if csv_path is not None and csv_path.exists():
        df = pd.read_csv(csv_path)
        url_col = next((c for c in df.columns if c.lower() in {"url", "domain", "link"}), df.columns[0])
        lbl_col = next((c for c in df.columns if c.lower() in {"label", "status", "type", "class", "is_phishing"}), df.columns[1])
        df = df[[url_col, lbl_col]].dropna()
        df.columns = ["url", "label"]
        df["label"] = df["label"].map(_normalize_label)
        dataset_source = str(csv_path.name)
        is_synthetic = False
    else:
        df = generate_synthetic_url_corpus()
        SYNTHETIC_CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(SYNTHETIC_CSV_PATH, index=False)
        dataset_source = "synthetic_demo_url_corpus"
        is_synthetic = True

    feature_dicts = [extract_url_features(str(u)) for u in df["url"]]
    X = np.array([features_to_vector(f) for f in feature_dicts], dtype=np.float32)
    y = df["label"].to_numpy(dtype=np.int32)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    candidates = {
        "logistic_regression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=1000, random_state=42)),
        ]),
        "random_forest": RandomForestClassifier(
            n_estimators=150, max_depth=12, random_state=42, n_jobs=-1
        ),
        "xgboost": XGBClassifier(
            n_estimators=150,
            max_depth=5,
            learning_rate=0.1,
            eval_metric="logloss",
            random_state=42,
        ),
    }

    evaluated: dict[str, dict[str, Any]] = {}
    best_name = ""
    best_f1 = -1.0
    best_model = None

    for name, model in candidates.items():
        model.fit(X_train, y_train)
        preds = model.predict(X_test)
        cm = confusion_matrix(y_test, preds, labels=[0, 1]).tolist()
        f1 = float(f1_score(y_test, preds, zero_division=0))
        evaluated[name] = {
            "accuracy": round(float(accuracy_score(y_test, preds)), 4),
            "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
            "f1_score": round(f1, 4),
            "confusion_matrix": cm,
        }
        if f1 > best_f1:
            best_f1 = f1
            best_name = name
            best_model = model

    feature_means = X_train.mean(axis=0).tolist()
    feature_stds = np.where(X_train.std(axis=0) > 1e-6, X_train.std(axis=0), 1.0).tolist()

    artifact = {
        "model_name": f"phishing_{best_name}",
        "algorithm": best_name,
        "model": best_model,
        "feature_names": FEATURE_NAMES,
        "feature_means": feature_means,
        "feature_stds": feature_stds,
        "dataset_source": dataset_source,
        "is_synthetic_dataset": is_synthetic,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    model_output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, model_output)

    metrics_payload = {
        "task": "phishing_url_detection",
        "dataset_source": dataset_source,
        "is_synthetic_dataset": is_synthetic,
        "total_samples": int(len(df)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "selected_model": best_name,
        "models": evaluated,
        "trained_at": artifact["trained_at"],
    }
    metrics_output.parent.mkdir(parents=True, exist_ok=True)
    metrics_output.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")
    return metrics_payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train CyberShield X phishing detection models.")
    parser.add_argument("--csv", type=Path, default=None, help="Optional path to real PhishTank/URLhaus CSV")
    args = parser.parse_args()
    results = train_and_evaluate(csv_path=args.csv)
    print(json.dumps(results, indent=2))
