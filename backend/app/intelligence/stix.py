"""STIX 2.1 compatible indicator builder, validator, and canonical SHA-256 helper."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

ALLOWED_INDICATOR_TYPES = {"url", "domain", "ip", "hash", "pattern"}


def build_stix_pattern(indicator_type: str, value: str) -> str:
    """Format a STIX 2.1 cyber-observable pattern string."""
    escaped = value.strip().replace("'", "\\'")
    if indicator_type == "url":
        return f"[url:value = '{escaped}']"
    if indicator_type == "domain":
        return f"[domain-name:value = '{escaped}']"
    if indicator_type == "ip":
        return f"[ipv4-addr:value = '{escaped}']"
    if indicator_type == "hash":
        return f"[file:hashes.'SHA-256' = '{escaped}']"
    return value.strip()


def build_stix_indicator(
    *,
    indicator_id: str | None = None,
    indicator_type: str,
    value: str,
    threat_category: str,
    confidence: int,
    source_bank_code: str,
    created_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> dict[str, Any]:
    """Construct and validate a STIX 2.1 indicator payload without private customer data."""
    ind_type = indicator_type.strip().lower()
    if ind_type not in ALLOWED_INDICATOR_TYPES:
        raise ValueError(f"Unsupported indicator_type '{indicator_type}'")
    clean_val = value.strip()
    if not clean_val:
        raise ValueError("Indicator value cannot be empty")
    if not (1 <= confidence <= 100):
        raise ValueError("Confidence must be between 1 and 100")

    now = created_at or datetime.now(timezone.utc)
    valid_until = expires_at or (now + timedelta(days=30))
    if valid_until <= now:
        raise ValueError("Expiration timestamp must be after creation timestamp")

    stix_id = indicator_id or f"indicator--{uuid.uuid4()}"
    if not stix_id.startswith("indicator--"):
        stix_id = f"indicator--{stix_id}"

    payload: dict[str, Any] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": stix_id,
        "created": now.isoformat().replace("+00:00", "Z"),
        "modified": now.isoformat().replace("+00:00", "Z"),
        "name": f"{threat_category.title()} {ind_type.upper()} Indicator",
        "pattern_type": "stix",
        "pattern": build_stix_pattern(ind_type, clean_val),
        "valid_from": now.isoformat().replace("+00:00", "Z"),
        "valid_until": valid_until.isoformat().replace("+00:00", "Z"),
        "labels": [threat_category.strip().lower()],
        "confidence": int(confidence),
        "x_cybershield_source_bank": source_bank_code,
        "x_cybershield_indicator_type": ind_type,
        "x_cybershield_indicator_value": clean_val,
    }
    validate_stix_indicator(payload)
    return payload


def validate_stix_indicator(payload: dict[str, Any]) -> None:
    """Verify minimum STIX 2.1 structural compliance."""
    required = ("type", "spec_version", "id", "pattern_type", "pattern", "valid_from", "confidence")
    for field in required:
        if field not in payload or payload[field] in (None, ""):
            raise ValueError(f"Missing required STIX 2.1 field: {field}")
    if payload["type"] != "indicator" or payload["spec_version"] != "2.1":
        raise ValueError("Invalid STIX type or spec_version (must be indicator / 2.1)")
    if not str(payload["id"]).startswith("indicator--"):
        raise ValueError("STIX indicator id must start with 'indicator--'")
    if not (str(payload["pattern"]).startswith("[") and str(payload["pattern"]).endswith("]")) and payload.get("x_cybershield_indicator_type") != "pattern":
        raise ValueError("Invalid STIX pattern syntax")


def canonical_stix_hash(payload: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 over canonical JSON representation of a STIX indicator."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
