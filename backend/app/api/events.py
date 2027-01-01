import csv
import random
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.deps import (
    ROLE_BANK_ADMIN,
    ROLE_PLATFORM_ADMIN,
    ROLE_SECURITY_ANALYST,
    assert_bank_access,
    get_current_user,
    require_roles,
)
from app.database.session import get_db
from app.ml.network_inference import predict_network_anomaly
from app.ml.phishing_inference import predict_phishing_url
from app.ml.transaction_inference import predict_transaction_anomaly
from app.models.entities import DetectionResult, SecurityEvent, Transaction, User
from app.services.audit import record_audit_log
from app.services.synthetic_generator import risk_level_from_score

RAW_DATASETS_DIR = Path(__file__).resolve().parents[3] / "datasets" / "raw"

router = APIRouter(prefix="/api/events", tags=["Security Events"])


class SecurityEventSummary(BaseModel):
    id: str
    bank_id: str
    event_type: str
    source: str
    account_id: str | None = None
    ip_address: str | None = None
    device_id: str | None = None
    domain_or_url: str | None = None
    tx_ref: str | None = None
    is_simulated: bool
    occurred_at: datetime
    prediction: str | None = None
    risk_score: float | None = None
    risk_level: str | None = None


class SecurityEventDetail(SecurityEventSummary):
    raw_features: dict[str, Any]
    model_name: str | None = None
    confidence: float | None = None
    feature_attributions: dict[str, Any] | None = None


class SimulateEventRequest(BaseModel):
    bank_id: str | None = None
    event_type: str = Field(default="phishing", pattern="^(phishing|transaction|network|auth)$")
    account_id: str = Field(default="SIM-9001", min_length=2, max_length=64)
    ip_address: str = Field(default="203.0.113.99", min_length=3, max_length=64)
    domain_or_url: str | None = "http://sim-bank-alert.example.invalid/verify"
    suspicious: bool = True


def _serialize_event(ev: SecurityEvent, det: DetectionResult | None) -> SecurityEventSummary:
    return SecurityEventSummary(
        id=ev.id,
        bank_id=ev.bank_id,
        event_type=ev.event_type,
        source=ev.source,
        account_id=ev.account_id,
        ip_address=ev.ip_address,
        device_id=ev.device_id,
        domain_or_url=ev.domain_or_url,
        tx_ref=ev.tx_ref,
        is_simulated=ev.is_simulated,
        occurred_at=ev.occurred_at,
        prediction=det.prediction if det else None,
        risk_score=det.risk_score if det else None,
        risk_level=det.risk_level if det else None,
    )


@router.get("", response_model=list[SecurityEventSummary])
def list_security_events(
    bank_id: str | None = None,
    event_type: str | None = None,
    risk_level: str | None = None,
    prediction: str | None = None,
    search: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List security events strictly scoped to the caller's bank tenant."""
    if bank_id:
        assert_bank_access(current_user, bank_id)
        target_bank_id = bank_id
    elif current_user.role != ROLE_PLATFORM_ADMIN:
        target_bank_id = current_user.bank_id
    else:
        target_bank_id = None

    query = (
        db.query(SecurityEvent, DetectionResult)
        .outerjoin(DetectionResult, DetectionResult.event_id == SecurityEvent.id)
    )
    if target_bank_id:
        query = query.filter(SecurityEvent.bank_id == target_bank_id)
    if event_type:
        query = query.filter(SecurityEvent.event_type == event_type)
    if risk_level:
        query = query.filter(DetectionResult.risk_level == risk_level)
    if prediction:
        query = query.filter(DetectionResult.prediction == prediction)
    if date_from:
        query = query.filter(SecurityEvent.occurred_at >= date_from)
    if date_to:
        query = query.filter(SecurityEvent.occurred_at <= date_to)
    if search:
        pattern = f"%{search.strip()}%"
        query = query.filter(
            or_(
                SecurityEvent.account_id.ilike(pattern),
                SecurityEvent.ip_address.ilike(pattern),
                SecurityEvent.domain_or_url.ilike(pattern),
                SecurityEvent.source.ilike(pattern),
            )
        )

    rows = (
        query.order_by(SecurityEvent.occurred_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return [_serialize_event(ev, det) for ev, det in rows]


@router.get("/{event_id}", response_model=SecurityEventDetail)
def get_security_event(
    event_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = (
        db.query(SecurityEvent, DetectionResult)
        .outerjoin(DetectionResult, DetectionResult.event_id == SecurityEvent.id)
        .filter(SecurityEvent.id == event_id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security event not found")
    ev, det = row
    assert_bank_access(current_user, ev.bank_id)

    return SecurityEventDetail(
        **_serialize_event(ev, det).model_dump(),
        raw_features=ev.raw_features,
        model_name=det.model_name if det else None,
        confidence=det.confidence if det else None,
        feature_attributions=det.feature_attributions if det else None,
    )


@router.post("/simulate", response_model=SecurityEventDetail, status_code=status.HTTP_201_CREATED)
def simulate_security_event(
    payload: SimulateEventRequest,
    current_user: User = Depends(require_roles([ROLE_BANK_ADMIN, ROLE_SECURITY_ANALYST, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Inject a clearly labelled simulated security event into the caller's bank tenant."""
    target_bank_id = payload.bank_id or current_user.bank_id
    if not target_bank_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="bank_id is required for platform admin")
    assert_bank_access(current_user, target_bank_id)

    ev = SecurityEvent(
        bank_id=target_bank_id,
        event_type=payload.event_type,
        source="live_simulator_ui",
        account_id=payload.account_id,
        ip_address=payload.ip_address,
        domain_or_url=payload.domain_or_url if payload.event_type == "phishing" else None,
        raw_features={
            "simulated_via": "api_trigger",
            "suspicious": payload.suspicious,
            "is_simulated": True,
        },
        is_simulated=True,
    )
    db.add(ev)
    db.flush()

    score = 88.0 if payload.suspicious else 12.0
    det = DetectionResult(
        bank_id=target_bank_id,
        event_id=ev.id,
        model_name="synthetic_demo_baseline",
        prediction="suspicious" if payload.suspicious else "benign",
        confidence=0.88 if payload.suspicious else 0.91,
        risk_score=score,
        risk_level=risk_level_from_score(score),
        feature_attributions={"live_simulator": True},
    )
    db.add(det)
    db.commit()
    db.refresh(ev)
    db.refresh(det)

    record_audit_log(
        db,
        action="event.simulated",
        bank_id=target_bank_id,
        user_id=current_user.id,
        resource_type="security_event",
        resource_id=ev.id,
        details={"event_type": ev.event_type, "suspicious": payload.suspicious},
    )

    return SecurityEventDetail(
        **_serialize_event(ev, det).model_dump(),
        raw_features=ev.raw_features,
        model_name=det.model_name,
        confidence=det.confidence,
        feature_attributions=det.feature_attributions,
    )


def _pick_csv_sample(csv_path: Path) -> dict[str, str] | None:
    if not csv_path.exists():
        return None
    with csv_path.open("r", encoding="utf-8", errors="ignore") as fh:
        reader = csv.DictReader(fh)
        rows = [row for _, row in zip(range(400), reader)]
    return random.choice(rows) if rows else None


@router.post("/stream-tick", response_model=SecurityEventDetail, status_code=status.HTTP_201_CREATED)
def stream_live_demo_tick(
    bank_id: str | None = None,
    current_user: User = Depends(require_roles([ROLE_BANK_ADMIN, ROLE_SECURITY_ANALYST, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Stream one live event sampled from loaded datasets and scored in real time by trained ML models."""
    target_bank_id = bank_id or current_user.bank_id
    if not target_bank_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="bank_id is required")
    assert_bank_access(current_user, target_bank_id)

    channel = random.choices(["transaction", "network", "phishing"], weights=[45, 35, 20])[0]
    acct = f"LIVE-{random.randint(1001, 1025)}"
    ip_addr = random.choice(["10.14.2.19", "10.14.5.88", "203.0.113.45", "198.51.100.77"])

    if channel == "phishing":
        sample = _pick_csv_sample(RAW_DATASETS_DIR / "real_phishing_urls.csv")
        target_url = (
            sample["url"]
            if sample and "url" in sample
            else random.choice([
                "http://sbi-kyc-verify-91.xyz/login?verify=1",
                "https://www.hdfcbank.com/personal-banking",
            ])
        )
        pred = predict_phishing_url(target_url)
        ev = SecurityEvent(
            bank_id=target_bank_id,
            event_type="phishing",
            source="live_dataset_stream",
            account_id=acct,
            ip_address=ip_addr,
            domain_or_url=target_url,
            raw_features={**pred["extracted_features"], "stream_source": "real_phishing_urls.csv" if sample else "demo_stream"},
            is_simulated=True,
        )
    elif channel == "transaction":
        sample = _pick_csv_sample(RAW_DATASETS_DIR / "real_paysim_transactions.csv")
        if sample:
            tx_payload = {
                "tx_type": sample.get("type", "TRANSFER"),
                "amount": float(sample.get("amount", 15000.0)),
                "oldbalance_org": float(sample.get("oldbalanceOrg", 50000.0)),
                "newbalance_orig": float(sample.get("newbalanceOrig", 35000.0)),
                "oldbalance_dest": float(sample.get("oldbalanceDest", 0.0)),
                "newbalance_dest": float(sample.get("newbalanceDest", 15000.0)),
                "hour_of_day": int(float(sample.get("step", 14))) % 24,
                "beneficiary_is_new": float(sample.get("oldbalanceDest", 1.0)) == 0.0,
            }
        else:
            tx_payload = {
                "tx_type": random.choice(["UPI", "RTGS", "IMPS"]),
                "amount": random.choice([4500.0, 19500.0, 480000.0]),
                "oldbalance_org": 520000.0,
                "newbalance_orig": 40000.0,
                "tx_velocity_1h": random.choice([1, 2, 7]),
                "beneficiary_is_new": random.choice([False, True]),
                "hour_of_day": random.choice([14, 2]),
            }
        pred = predict_transaction_anomaly(tx_payload)
        tx = Transaction(
            bank_id=target_bank_id,
            account_id=acct,
            counterparty_account=f"EXT-{random.randint(100, 999)}",
            amount=float(tx_payload["amount"]),
            tx_type=str(tx_payload["tx_type"]),
            location="Live Stream (Simulated)",
            device_id="DEV-LIVE-STREAM",
            is_simulated=True,
        )
        db.add(tx)
        db.flush()
        ev = SecurityEvent(
            bank_id=target_bank_id,
            event_type="transaction",
            source="live_dataset_stream",
            account_id=acct,
            ip_address=ip_addr,
            tx_ref=tx.id,
            raw_features={**pred["extracted_features"], "stream_source": "real_paysim_transactions.csv" if sample else "demo_stream"},
            is_simulated=True,
        )
    else:
        sample = _pick_csv_sample(RAW_DATASETS_DIR / "real_network_nslkdd.csv")
        if sample:
            net_payload = {
                "endpoint": sample.get("endpoint", "/api/v1/accounts/summary"),
                "requests_per_min": float(sample.get("requests_per_min", 12.0)),
                "failed_auth_count": int(float(sample.get("failed_auth_count", 0))),
                "http_4xx_ratio": float(sample.get("http_4xx_ratio", 0.02)),
                "bytes_per_sec": float(sample.get("bytes_per_sec", 4000.0)),
                "avg_packet_size": float(sample.get("avg_packet_size", 420.0)),
                "flow_duration_ms": float(sample.get("flow_duration_ms", 180.0)),
                "syn_flag_count": int(float(sample.get("syn_flag_count", 1))),
                "unique_endpoints_accessed": int(float(sample.get("unique_endpoints_accessed", 2))),
                "unusual_geo": bool(int(float(sample.get("unusual_geo", 0)))),
                "off_hours": bool(int(float(sample.get("off_hours", 0)))),
            }
        else:
            net_payload = {
                "endpoint": random.choice(["/api/v1/accounts/summary", "/api/v1/auth/login"]),
                "requests_per_min": random.choice([12.0, 95.0]),
                "failed_auth_count": random.choice([0, 16]),
                "http_4xx_ratio": random.choice([0.02, 0.78]),
                "unusual_geo": random.choice([False, True]),
            }
        pred = predict_network_anomaly(net_payload)
        ev = SecurityEvent(
            bank_id=target_bank_id,
            event_type="network",
            source="live_dataset_stream",
            account_id=acct,
            ip_address=ip_addr,
            raw_features={**pred["extracted_features"], "attack_category": pred["attack_category"], "stream_source": "real_network_nslkdd.csv" if sample else "demo_stream"},
            is_simulated=True,
        )

    db.add(ev)
    db.flush()

    det = DetectionResult(
        bank_id=target_bank_id,
        event_id=ev.id,
        model_name=pred["model_name"],
        prediction=pred["prediction"],
        confidence=pred["confidence"],
        risk_score=pred["risk_score"],
        risk_level=pred["risk_level"],
        feature_attributions=pred["top_contributions"],
    )
    db.add(det)
    db.commit()
    db.refresh(ev)
    db.refresh(det)

    return SecurityEventDetail(
        **_serialize_event(ev, det).model_dump(),
        raw_features=ev.raw_features,
        model_name=det.model_name,
        confidence=det.confidence,
        feature_attributions=det.feature_attributions,
    )
