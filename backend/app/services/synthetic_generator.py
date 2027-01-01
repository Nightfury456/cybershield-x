"""Deterministic synthetic banking dataset generator for CyberShield X.

Produces reproducible, clearly labelled simulated transactions and multi-layer
security events for Bank A, Bank B, and Bank C without using any real banking data.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Any

BANK_IDS = {
    "BANK_A": "11111111-1111-4111-8111-111111111111",
    "BANK_B": "22222222-2222-4222-8222-222222222222",
    "BANK_C": "33333333-3333-4333-8333-333333333333",
}

BANK_PROFILES: dict[str, dict[str, Any]] = {
    "BANK_A": {
        "prefix": "A",
        "locations": ["Mumbai, IN", "Pune, IN", "Delhi, IN"],
        "tx_types": ["UPI", "IMPS", "RTGS", "NEFT"],
        "normal_ips": ["10.10.1.15", "10.10.1.28", "10.10.2.41"],
        "suspicious_ips": ["203.0.113.45", "198.51.100.77"],
        "phishing_domains": [
            "http://banka-kyc-verify.example.invalid/login",
            "http://apex-secure-otp.example.invalid/auth",
        ],
    },
    "BANK_B": {
        "prefix": "B",
        "locations": ["Bengaluru, IN", "Hyderabad, IN", "Chennai, IN"],
        "tx_types": ["UPI", "IMPS", "NEFT"],
        "normal_ips": ["10.20.1.11", "10.20.1.33", "10.20.3.19"],
        "suspicious_ips": ["203.0.113.45"],
        "phishing_domains": [
            "http://metro-upi-reward.example.invalid/claim",
        ],
    },
    "BANK_C": {
        "prefix": "C",
        "locations": ["Kolkata, IN", "Ahmedabad, IN", "Mumbai, IN"],
        "tx_types": ["RTGS", "NEFT", "IMPS"],
        "normal_ips": ["10.30.1.12", "10.30.2.45", "10.30.4.88"],
        "suspicious_ips": ["192.0.2.201"],
        "phishing_domains": [],
    },
}


def risk_level_from_score(score: float) -> str:
    if score >= 85.0:
        return "critical"
    if score >= 70.0:
        return "high"
    if score >= 40.0:
        return "medium"
    return "low"


def generate_synthetic_telemetry(
    seed: int = 42,
    base_time: datetime | None = None,
    events_per_bank: int = 18,
    tx_per_bank: int = 18,
) -> dict[str, list[dict[str, Any]]]:
    """Generate deterministic simulated transactions and security events across 3 banks."""
    rng = random.Random(seed)
    anchor_time = base_time or datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    transactions: list[dict[str, Any]] = []
    security_events: list[dict[str, Any]] = []

    for bank_code, profile in BANK_PROFILES.items():
        bank_id = BANK_IDS[bank_code]
        prefix = profile["prefix"]
        accounts = [f"{prefix}-{1000 + idx}" for idx in range(1, 9)]

        for t_idx in range(tx_per_bank):
            acct = rng.choice(accounts)
            is_anomalous = t_idx % 6 == 0
            tx_type = rng.choice(profile["tx_types"])
            amount = round(
                rng.uniform(220000.0, 680000.0) if is_anomalous else rng.uniform(1200.0, 48000.0),
                2,
            )
            occurred_at = anchor_time - timedelta(minutes=rng.randint(15, 720))
            transactions.append(
                {
                    "bank_id": bank_id,
                    "bank_code": bank_code,
                    "account_id": acct,
                    "counterparty_account": (
                        f"EXT-NEW-{rng.randint(800, 999)}"
                        if is_anomalous
                        else f"MERC-{rng.randint(100, 499)}"
                    ),
                    "amount": amount,
                    "tx_type": tx_type,
                    "location": rng.choice(profile["locations"]),
                    "device_id": f"DEV-{prefix}-{'UNK' if is_anomalous else rng.randint(10, 40)}",
                    "is_simulated": True,
                    "occurred_at": occurred_at,
                }
            )

        for e_idx in range(events_per_bank):
            acct = rng.choice(accounts)
            occurred_at = anchor_time - timedelta(minutes=rng.randint(10, 600))
            roll = e_idx % 4

            if roll == 0 and profile["phishing_domains"]:
                suspicious = e_idx < 8
                url = (
                    rng.choice(profile["phishing_domains"])
                    if suspicious
                    else f"https://portal.{bank_code.lower()}.example.invalid/dashboard"
                )
                score = round(rng.uniform(78.0, 95.0) if suspicious else rng.uniform(5.0, 18.0), 1)
                security_events.append(
                    {
                        "bank_id": bank_id,
                        "event_type": "phishing",
                        "source": "email_gateway_sim",
                        "account_id": acct,
                        "ip_address": rng.choice(
                            profile["suspicious_ips"] if suspicious else profile["normal_ips"]
                        ),
                        "device_id": f"DEV-{prefix}-{rng.randint(10, 50)}",
                        "domain_or_url": url,
                        "tx_ref": None,
                        "raw_features": {
                            "url_length": len(url),
                            "uses_https": url.startswith("https://"),
                            "suspicious_keywords": 3 if suspicious else 0,
                            "dataset_tag": "m2_synthetic_v1",
                            "is_simulated": True,
                        },
                        "baseline_label": "suspicious" if suspicious else "benign",
                        "baseline_risk_score": score,
                        "is_simulated": True,
                        "occurred_at": occurred_at,
                    }
                )
            elif roll == 1:
                suspicious = (e_idx % 8 == 1) and bool(profile["suspicious_ips"])
                failed_count = rng.randint(8, 22) if suspicious else rng.randint(0, 2)
                score = round(rng.uniform(72.0, 89.0) if suspicious else rng.uniform(6.0, 22.0), 1)
                security_events.append(
                    {
                        "bank_id": bank_id,
                        "event_type": "network",
                        "source": "api_gateway_sim",
                        "account_id": acct,
                        "ip_address": rng.choice(
                            profile["suspicious_ips"] if suspicious else profile["normal_ips"]
                        ),
                        "device_id": f"DEV-{prefix}-{rng.randint(10, 50)}",
                        "domain_or_url": None,
                        "tx_ref": None,
                        "raw_features": {
                            "endpoint": "/api/v1/beneficiary/add" if suspicious else "/api/v1/accounts/summary",
                            "requests_per_min": rng.randint(70, 140) if suspicious else rng.randint(4, 18),
                            "failed_auth_count": failed_count,
                            "dataset_tag": "m2_synthetic_v1",
                            "is_simulated": True,
                        },
                        "baseline_label": "suspicious" if suspicious else "benign",
                        "baseline_risk_score": score,
                        "is_simulated": True,
                        "occurred_at": occurred_at,
                    }
                )
            elif roll == 2:
                suspicious = e_idx % 8 == 2
                score = round(rng.uniform(70.0, 88.0) if suspicious else rng.uniform(4.0, 16.0), 1)
                security_events.append(
                    {
                        "bank_id": bank_id,
                        "event_type": "auth",
                        "source": "iam_auth_sim",
                        "account_id": acct,
                        "ip_address": rng.choice(
                            profile["suspicious_ips"] if suspicious else profile["normal_ips"]
                        ),
                        "device_id": f"DEV-{prefix}-{'NEW' if suspicious else rng.randint(10, 50)}",
                        "domain_or_url": None,
                        "tx_ref": None,
                        "raw_features": {
                            "mfa_challenges_failed": rng.randint(3, 6) if suspicious else 0,
                            "unusual_geo": suspicious,
                            "dataset_tag": "m2_synthetic_v1",
                            "is_simulated": True,
                        },
                        "baseline_label": "suspicious" if suspicious else "benign",
                        "baseline_risk_score": score,
                        "is_simulated": True,
                        "occurred_at": occurred_at,
                    }
                )
            else:
                suspicious = e_idx % 8 == 3
                amount = round(rng.uniform(250000.0, 550000.0) if suspicious else rng.uniform(2500.0, 40000.0), 2)
                score = round(rng.uniform(75.0, 93.0) if suspicious else rng.uniform(8.0, 24.0), 1)
                security_events.append(
                    {
                        "bank_id": bank_id,
                        "event_type": "transaction",
                        "source": "core_banking_sim",
                        "account_id": acct,
                        "ip_address": rng.choice(
                            profile["suspicious_ips"] if suspicious else profile["normal_ips"]
                        ),
                        "device_id": f"DEV-{prefix}-{rng.randint(10, 50)}",
                        "domain_or_url": None,
                        "tx_ref": f"TX-SIM-{bank_code[-1]}{100 + e_idx}",
                        "raw_features": {
                            "amount": amount,
                            "beneficiary_is_new": suspicious,
                            "dataset_tag": "m2_synthetic_v1",
                            "is_simulated": True,
                        },
                        "baseline_label": "suspicious" if suspicious else "benign",
                        "baseline_risk_score": score,
                        "is_simulated": True,
                        "occurred_at": occurred_at,
                    }
                )

    return {"transactions": transactions, "security_events": security_events}
