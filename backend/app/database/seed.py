"""Deterministic seed script for CyberShield X (Milestones 1 & 2)."""

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.database.session import SessionLocal
from app.models.entities import (
    AuditLog,
    Bank,
    DetectionResult,
    Incident,
    IncidentEvent,
    SecurityEvent,
    Transaction,
    User,
)
from app.services.synthetic_generator import generate_synthetic_telemetry, risk_level_from_score

DEMO_PASSWORD = "DemoPassword123!"


def seed_database(db: Session) -> None:
    """Seed the three simulated banks, RBAC demo users, and Milestone 1/2 synthetic data."""
    now = datetime.now(timezone.utc)

    if db.query(Bank).count() == 0:
        bank_a = Bank(
            id="11111111-1111-4111-8111-111111111111",
            code="BANK_A",
            name="Bank A (Apex Digital Bank - Simulated)",
            wallet_address="0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
            status="active",
            description="Simulated retail & corporate digital banking tenant A.",
        )
        bank_b = Bank(
            id="22222222-2222-4222-8222-222222222222",
            code="BANK_B",
            name="Bank B (Bharat Metro Bank - Simulated)",
            wallet_address="0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
            status="active",
            description="Simulated commercial & UPI banking tenant B.",
        )
        bank_c = Bank(
            id="33333333-3333-4333-8333-333333333333",
            code="BANK_C",
            name="Bank C (Crescent Trust Bank - Simulated)",
            wallet_address="0x90F79bf6EB2c4f870365E785982E1f101E93b906",
            status="active",
            description="Simulated treasury & API banking tenant C.",
        )
        db.add_all([bank_a, bank_b, bank_c])
        db.flush()

        pw_hash = hash_password(DEMO_PASSWORD)
        users = [
            User(
                id="aaaa1111-1111-4111-8111-111111111111",
                bank_id=bank_a.id,
                email="analyst@banka.sim",
                full_name="Aarav Mehta (Bank A Analyst)",
                password_hash=pw_hash,
                role="security_analyst",
            ),
            User(
                id="aaaa2222-1111-4111-8111-111111111111",
                bank_id=bank_a.id,
                email="admin@banka.sim",
                full_name="Neha Kapoor (Bank A Admin)",
                password_hash=pw_hash,
                role="bank_admin",
            ),
            User(
                id="aaaa3333-1111-4111-8111-111111111111",
                bank_id=bank_a.id,
                email="auditor@banka.sim",
                full_name="Rohan Verma (Bank A Auditor)",
                password_hash=pw_hash,
                role="auditor",
            ),
            User(
                id="bbbb1111-2222-4222-8222-222222222222",
                bank_id=bank_b.id,
                email="analyst@bankb.sim",
                full_name="Priya Nair (Bank B Analyst)",
                password_hash=pw_hash,
                role="security_analyst",
            ),
            User(
                id="bbbb2222-2222-4222-8222-222222222222",
                bank_id=bank_b.id,
                email="admin@bankb.sim",
                full_name="Vikram Rao (Bank B Admin)",
                password_hash=pw_hash,
                role="bank_admin",
            ),
            User(
                id="cccc1111-3333-4333-8333-333333333333",
                bank_id=bank_c.id,
                email="analyst@bankc.sim",
                full_name="Ananya Iyer (Bank C Analyst)",
                password_hash=pw_hash,
                role="security_analyst",
            ),
            User(
                id="00001111-0000-4000-8000-000000000000",
                bank_id=None,
                email="platform@cybershield.sim",
                full_name="Platform Coordinator (Simulated)",
                password_hash=pw_hash,
                role="platform_admin",
            ),
        ]
        db.add_all(users)
        db.flush()

        ev_a1 = SecurityEvent(
            id="e1111111-1111-4111-8111-111111111111",
            bank_id=bank_a.id,
            event_type="phishing",
            source="email_gateway_sim",
            account_id="A-1042",
            ip_address="203.0.113.45",
            domain_or_url="http://banka-kyc-verify.example.invalid/login",
            raw_features={"url_length": 48, "uses_https": False, "is_simulated": True},
            is_simulated=True,
            occurred_at=now - timedelta(minutes=35),
        )
        ev_a2 = SecurityEvent(
            id="e1111111-1111-4111-8111-222222222222",
            bank_id=bank_a.id,
            event_type="network",
            source="api_gateway_sim",
            account_id="A-1042",
            ip_address="203.0.113.45",
            raw_features={"failed_auth_count": 14, "endpoint": "/api/beneficiary/add", "is_simulated": True},
            is_simulated=True,
            occurred_at=now - timedelta(minutes=24),
        )
        ev_a3 = SecurityEvent(
            id="e1111111-1111-4111-8111-333333333333",
            bank_id=bank_a.id,
            event_type="transaction",
            source="core_banking_sim",
            account_id="A-1042",
            ip_address="203.0.113.45",
            tx_ref="TX-SIM-A1042",
            raw_features={"amount": 480000.0, "beneficiary_is_new": True, "is_simulated": True},
            is_simulated=True,
            occurred_at=now - timedelta(minutes=18),
        )
        db.add_all([ev_a1, ev_a2, ev_a3])
        db.flush()

        db.add_all([
            DetectionResult(
                bank_id=bank_a.id,
                event_id=ev_a1.id,
                model_name="synthetic_demo_baseline",
                prediction="suspicious",
                confidence=0.94,
                risk_score=94.0,
                risk_level="critical",
                feature_attributions={"uses_https": -0.35, "suspicious_keywords": 0.41},
            ),
            DetectionResult(
                bank_id=bank_a.id,
                event_id=ev_a2.id,
                model_name="synthetic_demo_baseline",
                prediction="suspicious",
                confidence=0.86,
                risk_score=86.0,
                risk_level="high",
                feature_attributions={"failed_auth_count": 0.48},
            ),
            DetectionResult(
                bank_id=bank_a.id,
                event_id=ev_a3.id,
                model_name="synthetic_demo_baseline",
                prediction="suspicious",
                confidence=0.91,
                risk_score=91.0,
                risk_level="critical",
                feature_attributions={"amount": 0.52, "beneficiary_is_new": 0.29},
            ),
        ])

        inc_a = Incident(
            id="99991111-1111-4111-8111-111111111111",
            bank_id=bank_a.id,
            title="Simulated Potential Account Compromise (A-1042)",
            description="Baseline seeded incident linking simulated phishing URL, API auth burst, and RTGS transfer.",
            severity="critical",
            status="open",
            correlation_score=88.5,
            correlation_reasons=[
                "Shared account_id A-1042 across 3 layers",
                "Shared IP 203.0.113.45 within 20-minute window",
            ],
        )
        db.add(inc_a)
        db.flush()
        db.add_all([
            IncidentEvent(
                incident_id=inc_a.id,
                event_id=ev_a1.id,
                link_reason="Initial simulated phishing indicator for A-1042",
                link_weight=35.0,
                sequence_order=1,
            ),
            IncidentEvent(
                incident_id=inc_a.id,
                event_id=ev_a2.id,
                link_reason="API authentication anomaly from same IP 203.0.113.45",
                link_weight=30.0,
                sequence_order=2,
            ),
            IncidentEvent(
                incident_id=inc_a.id,
                event_id=ev_a3.id,
                link_reason="High-value RTGS transfer to new beneficiary",
                link_weight=23.5,
                sequence_order=3,
            ),
        ])
        db.add(
            AuditLog(
                bank_id=bank_a.id,
                user_id=users[1].id,
                action="system.seed_initialized",
                resource_type="bank",
                resource_id=bank_a.id,
                details={"note": "Milestone 1 deterministic simulated seed applied"},
            )
        )
        db.flush()

    # Milestone 2 deterministic synthetic batch (idempotent)
    if db.query(Transaction).count() < 10:
        synthetic = generate_synthetic_telemetry(seed=42, base_time=now)
        for tx_data in synthetic["transactions"]:
            db.add(
                Transaction(
                    bank_id=tx_data["bank_id"],
                    account_id=tx_data["account_id"],
                    counterparty_account=tx_data["counterparty_account"],
                    amount=tx_data["amount"],
                    tx_type=tx_data["tx_type"],
                    location=tx_data["location"],
                    device_id=tx_data["device_id"],
                    is_simulated=True,
                    occurred_at=tx_data["occurred_at"],
                )
            )

        for ev_data in synthetic["security_events"]:
            ev = SecurityEvent(
                bank_id=ev_data["bank_id"],
                event_type=ev_data["event_type"],
                source=ev_data["source"],
                account_id=ev_data["account_id"],
                ip_address=ev_data["ip_address"],
                device_id=ev_data["device_id"],
                domain_or_url=ev_data["domain_or_url"],
                tx_ref=ev_data["tx_ref"],
                raw_features=ev_data["raw_features"],
                is_simulated=True,
                occurred_at=ev_data["occurred_at"],
            )
            db.add(ev)
            db.flush()

            score = float(ev_data["baseline_risk_score"])
            db.add(
                DetectionResult(
                    bank_id=ev_data["bank_id"],
                    event_id=ev.id,
                    model_name="synthetic_demo_baseline",
                    prediction=ev_data["baseline_label"],
                    confidence=round(min(0.99, max(0.55, score / 100.0 if ev_data["baseline_label"] == "suspicious" else 1.0 - score / 100.0)), 2),
                    risk_score=score,
                    risk_level=risk_level_from_score(score),
                    feature_attributions={"synthetic_baseline": True},
                )
            )

        db.add(
            AuditLog(
                bank_id=None,
                user_id=None,
                action="system.synthetic_batch_seeded",
                resource_type="dataset",
                resource_id="m2_synthetic_v1",
                details={
                    "transactions_added": len(synthetic["transactions"]),
                    "events_added": len(synthetic["security_events"]),
                },
            )
        )

    db.commit()


if __name__ == "__main__":
    session = SessionLocal()
    try:
        seed_database(session)
        print("CyberShield X seed completed.")
    finally:
        session.close()
