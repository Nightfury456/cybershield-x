"""Feature extraction for CIC-IDS2017-inspired network and banking API anomaly detection."""

from __future__ import annotations

from typing import Any

SENSITIVE_ENDPOINTS = (
    "/beneficiary",
    "/transfer",
    "/rtgs",
    "/imps",
    "/otp",
    "/admin",
    "/auth/token",
    "/login",
)

NET_FEATURE_NAMES = [
    "requests_per_min",
    "failed_auth_count",
    "http_4xx_ratio",
    "bytes_per_sec",
    "avg_packet_size",
    "flow_duration_ms",
    "syn_flag_count",
    "unique_endpoints_accessed",
    "sensitive_endpoint_hit",
    "unusual_geo",
    "off_hours",
]


def extract_network_features(payload: dict[str, Any]) -> dict[str, float]:
    """Extract numeric features from network flow / banking API telemetry."""
    endpoint = str(payload.get("endpoint", "/api/v1/accounts/summary")).lower()
    sensitive_hit = 1.0 if any(tok in endpoint for tok in SENSITIVE_ENDPOINTS) else 0.0

    return {
        "requests_per_min": max(0.0, float(payload.get("requests_per_min", 10.0))),
        "failed_auth_count": max(0.0, float(payload.get("failed_auth_count", 0.0))),
        "http_4xx_ratio": min(1.0, max(0.0, float(payload.get("http_4xx_ratio", 0.02)))),
        "bytes_per_sec": max(0.0, float(payload.get("bytes_per_sec", 4200.0))),
        "avg_packet_size": max(0.0, float(payload.get("avg_packet_size", 512.0))),
        "flow_duration_ms": max(1.0, float(payload.get("flow_duration_ms", 180.0))),
        "syn_flag_count": max(0.0, float(payload.get("syn_flag_count", 1.0))),
        "unique_endpoints_accessed": max(1.0, float(payload.get("unique_endpoints_accessed", 2.0))),
        "sensitive_endpoint_hit": sensitive_hit,
        "unusual_geo": 1.0 if bool(payload.get("unusual_geo", False)) else 0.0,
        "off_hours": 1.0 if bool(payload.get("off_hours", False)) else 0.0,
    }


def net_features_to_vector(features: dict[str, float]) -> list[float]:
    return [float(features[name]) for name in NET_FEATURE_NAMES]
