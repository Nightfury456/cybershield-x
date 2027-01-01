"""Lexical and structural feature extraction for banking phishing URL detection."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qs, urlparse

SUSPICIOUS_KEYWORDS = (
    "login",
    "verify",
    "kyc",
    "secure",
    "update",
    "account",
    "otp",
    "reward",
    "claim",
    "bank",
    "signin",
    "confirm",
    "wallet",
    "upi",
    "urgent",
    "suspend",
    "unlock",
    "webscr",
)

RISKY_TLDS = {
    "xyz",
    "top",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "click",
    "work",
    "buzz",
    "zip",
    "support",
    "info",
}

FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_subdomains",
    "num_digits",
    "special_char_count",
    "uses_https",
    "has_ip_address",
    "query_param_count",
    "suspicious_keyword_count",
    "has_at_symbol",
    "has_risky_tld",
    "domain_entropy",
    "digit_ratio",
]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((count / length) * math.log2(count / length) for count in counts.values()),
        4,
    )


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    clean_host = host.split(":")[0].strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return False


def extract_url_features(raw_url: str) -> dict[str, float | int]:
    """Extract deterministic numerical features from a URL string."""
    url = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = f"http://{url}"

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    lowered = url.lower()

    host_parts = [p for p in host.split(".") if p]
    tld = host_parts[-1] if host_parts else ""
    num_subdomains = max(0, len(host_parts) - 2) if not _is_ip_host(host) else 0
    num_digits = sum(ch.isdigit() for ch in url)
    special_chars = sum(url.count(ch) for ch in ("@", "?", "=", "&", "%", "_", "!", "$", "~"))
    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lowered)

    return {
        "url_length": len(url),
        "domain_length": len(host),
        "path_length": len(path),
        "num_dots": host.count("."),
        "num_hyphens": host.count("-") + path.count("-"),
        "num_subdomains": num_subdomains,
        "num_digits": num_digits,
        "special_char_count": special_chars,
        "uses_https": 1 if parsed.scheme.lower() == "https" else 0,
        "has_ip_address": 1 if _is_ip_host(host) else 0,
        "query_param_count": len(parse_qs(query)),
        "suspicious_keyword_count": keyword_hits,
        "has_at_symbol": 1 if "@" in url else 0,
        "has_risky_tld": 1 if (tld in RISKY_TLDS or host.startswith("xn--")) else 0,
        "domain_entropy": _shannon_entropy(host),
        "digit_ratio": round(num_digits / max(1, len(url)), 4),
    }


def features_to_vector(features: dict[str, float | int]) -> list[float]:
    """Convert extracted feature dict into an ordered numeric vector."""
    return [float(features[name]) for name in FEATURE_NAMES]
