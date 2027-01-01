"""Configurable rule weights and thresholds for cross-layer threat correlation."""

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class CorrelationRuleConfig:
    window_minutes: int = 60
    min_score_threshold: float = 50.0
    weight_same_account: float = 35.0
    weight_same_ip: float = 30.0
    weight_same_device: float = 20.0
    weight_same_domain: float = 25.0
    weight_temporal_proximity: float = 15.0
    weight_multi_layer_sequence: float = 15.0

    def to_public_list(self) -> list[dict[str, str | float]]:
        return [
            {
                "rule": "Same Account Identifier",
                "key": "same_account",
                "weight": self.weight_same_account,
                "description": "Events share the same customer or employee account_id.",
            },
            {
                "rule": "Same IP Address",
                "key": "same_ip",
                "weight": self.weight_same_ip,
                "description": "Events originate from or reference the same source IP address.",
            },
            {
                "rule": "Same Suspicious Domain / URL",
                "key": "same_domain",
                "weight": self.weight_same_domain,
                "description": "Events share the same flagged phishing URL or domain.",
            },
            {
                "rule": "Same Device Identifier",
                "key": "same_device",
                "weight": self.weight_same_device,
                "description": "Events share the same client device fingerprint.",
            },
            {
                "rule": "Temporal Proximity",
                "key": "temporal_proximity",
                "weight": self.weight_temporal_proximity,
                "description": f"Events occur within the configured {self.window_minutes}-minute correlation window.",
            },
            {
                "rule": "Multi-Layer Attack Progression",
                "key": "multi_layer_sequence",
                "weight": self.weight_multi_layer_sequence,
                "description": "Suspicious events span 2 or more security layers (e.g. phishing -> auth/network -> transaction).",
            },
        ]

    def to_dict(self) -> dict[str, float | int]:
        return asdict(self)


DEFAULT_CORRELATION_CONFIG = CorrelationRuleConfig()
