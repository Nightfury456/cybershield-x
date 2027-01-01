"""Deterministic Milestone 1 seed script for CyberShield X."""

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

DEMO_PASSWORD = "DemoPassword123!"


def seed_database(db: Session) -> None:
    """Seed the three simulated banks, RBAC demo users, and baseline simulated telemetry."""
    if db.query(Bank).count() > 0:
        return

    now = datetime.now(timezone.utc)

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

    # Baseline simulated telemetry for Milestone 1 dashboard verification
    tx_a = Transaction(
        bank_id=bank_a.id,
        account_id="A-1042",
        counterparty_account="EXT-9921",
        amount=480000.0,
        tx_type="RTGS",
        location="Mumbai, IN",
        device_id="DEV-UNK-91",
        is_simulated=True,
        occurred_at=now - timedelta(minutes=18),
    )
    tx_b = Transaction(
        bank_id=bank_b.id,
        account_id="B-2088",
        counterparty_account="MERC-4410",
        amount=12500.0,
        tx_type="UPI",
        location="Bengaluru, IN",
        device_id="DEV-B-12",
        is_simulated=True,
        occurred_at=now - timedelta(minutes=30),
    )
    db.add_all([tx_a, tx_b])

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
    ev_b1 = SecurityEvent(
        id="e2222222-2222-4222-8222-111111111111",
        bank_id=bank_b.id,
        event_type="network",
        source="api_gateway_sim",
        account_id="B-2088",
        ip_address="198.51.100.12",
        raw_features={"failed_auth_count": 1, "endpoint": "/api/balance", "is_simulated": True},
        is_simulated=True,
        occurred_at=now - timedelta(minutes=28),
    )
    ev_c1 = SecurityEvent(
        id="e3333333-3333-4333-8333-111111111111",
        bank_id=bank_c.id,
        event_type="transaction",
        source="treasury_sim",
        account_id="C-3011",
        ip_address="192.0.2.88",
        raw_features={"amount": 95000.0, "beneficiary_is_new": False, "is_simulated": True},
        is_simulated=True,
        occurred_at=now - timedelta(minutes=40),
    )
    db.add_all([ev_a1, ev_a2, ev_a3, ev_b1, ev_c1])
    db.flush()

    det_results = [
        DetectionResult(
            bank_id=bank_a.id,
            event_id=ev_a1.id,
            model_name="milestone1_baseline_seed",
            prediction="suspicious",
            confidence=0.94,
            risk_score=94.0,
            risk_level="critical",
            feature_attributions={"uses_https": -0.35, "suspicious_keywords": 0.41},
        ),
        DetectionResult(
            bank_id=bank_a.id,
            event_id=ev_a2.id,
            model_name="milestone1_baseline_seed",
            prediction="suspicious",
            confidence=0.86,
            risk_score=86.0,
            risk_level="high",
            feature_attributions={"failed_auth_count": 0.48},
        ),
        DetectionResult(
            bank_id=bank_a.id,
            event_id=ev_a3.id,
            model_name="milestone1_baseline_seed",
            prediction="suspicious",
            confidence=0.91,
            risk_score=91.0,
            risk_level="critical",
            feature_attributions={"amount": 0.52, "beneficiary_is_new": 0.29},
        ),
        DetectionResult(
            bank_id=bank_b.id,
            event_id=ev_b1.id,
            model_name="milestone1_baseline_seed",
            prediction="benign",
            confidence=0.96,
            risk_score=8.0,
            risk_level="low",
            feature_attributions={"failed_auth_count": -0.12},
        ),
        DetectionResult(
            bank_id=bank_c.id,
            event_id=ev_c1.id,
            model_name="milestone1_baseline_seed",
            prediction="benign",
            confidence=0.92,
            risk_score=14.0,
            risk_level="low",
            feature_attributions={"beneficiary_is_new": -0.18},
        ),
    ]
    db.add_all(det_results)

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
    db.commit()


if __name__ == "__main__":
    session = SessionLocal()
    try:
        seed_database(session)
        print("CyberShield X seed completed.")
    finally:
        session.close()
