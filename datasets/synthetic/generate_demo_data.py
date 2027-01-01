"""CLI wrapper for generating deterministic 3-bank synthetic dataset summaries."""

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR / "backend"))

from app.services.synthetic_generator import BANK_IDS, generate_synthetic_telemetry  # noqa: E402


def export_summary_json(output_path: Path) -> Path:
    data = generate_synthetic_telemetry()
    summary = {
        "generator_version": "m2_synthetic_v1",
        "is_simulated": True,
        "transaction_count": len(data["transactions"]),
        "security_event_count": len(data["security_events"]),
        "banks": list(BANK_IDS.keys()),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return output_path


if __name__ == "__main__":
    target = Path(__file__).resolve().parent / "synthetic_summary.json"
    written = export_summary_json(target)
    print(f"Generated deterministic synthetic summary at {written}")
