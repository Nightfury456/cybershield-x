"""Feature extraction for PaySim-compatible and digital banking transaction anomaly detection."""

from __future__ import annotations

import math
from typing import Any

TX_TYPE_MAP = {
    "PAYMENT": 0,
    "UPI": 1,
    "NEFT": 2,
    "IMPS": 3,
    "DEBIT": 4,
    "TRANSFER": 5,
    "RTGS": 6,
    "CASH_OUT": 7,
}

TX_FEATURE_NAMES = [
    "amount",
    "log_amount",
    "tx_type_code",
    "oldbalance_org",
    "newbalance_orig",
    "balance_drain_ratio",
    "oldbalance_dest",
    "newbalance_dest",
    "dest_balance_delta",
    "tx_velocity_1h",
    "beneficiary_is_new",
    "unusual_hour",
    "amount_vs_account_avg",
]


def extract_transaction_features(payload: dict[str, Any]) -> dict[str, float]:
    """Extract numerical anomaly features from a banking transaction payload."""
    amount = max(0.0, float(payload.get("amount", 0.0)))
    tx_type = str(payload.get("tx_type", "TRANSFER")).strip().upper()
    old_org = max(0.0, float(payload.get("oldbalance_org", payload.get("oldbalanceOrg", amount * 1.2))))
    new_org = max(0.0, float(payload.get("newbalance_orig", payload.get("newbalanceOrig", max(0.0, old_org - amount)))))
    old_dest = max(0.0, float(payload.get("oldbalance_dest", payload.get("oldbalanceDest", 0.0))))
    new_dest = max(0.0, float(payload.get("newbalance_dest", payload.get("newbalanceDest", old_dest + amount))))

    avg_amount = max(1000.0, float(payload.get("account_avg_amount", 25000.0)))
    velocity = max(1.0, float(payload.get("tx_velocity_1h", 1)))
    beneficiary_new = 1.0 if bool(payload.get("beneficiary_is_new", False)) else 0.0
    hour = int(payload.get("hour_of_day", 14)) % 24
    unusual_hour = 1.0 if (hour <= 5 or hour >= 23) else 0.0

    drain_ratio = min(1.0, (old_org - new_org) / max(1.0, old_org)) if old_org > 0 else 0.0
    dest_delta = new_dest - old_dest

    return {
        "amount": round(amount, 2),
        "log_amount": round(math.log1p(amount), 4),
        "tx_type_code": float(TX_TYPE_MAP.get(tx_type, 5)),
        "oldbalance_org": round(old_org, 2),
        "newbalance_orig": round(new_org, 2),
        "balance_drain_ratio": round(drain_ratio, 4),
        "oldbalance_dest": round(old_dest, 2),
        "newbalance_dest": round(new_dest, 2),
        "dest_balance_delta": round(dest_delta, 2),
        "tx_velocity_1h": velocity,
        "beneficiary_is_new": beneficiary_new,
        "unusual_hour": unusual_hour,
        "amount_vs_account_avg": round(amount / avg_amount, 4),
    }


def tx_features_to_vector(features: dict[str, float]) -> list[float]:
    return [float(features[name]) for name in TX_FEATURE_NAMES]
