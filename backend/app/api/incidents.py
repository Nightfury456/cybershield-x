from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.deps import (
    ROLE_BANK_ADMIN,
    ROLE_PLATFORM_ADMIN,
    ROLE_SECURITY_ANALYST,
    assert_bank_access,
    get_current_user,
    require_roles,
)
from app.correlation.engine import run_bank_correlation
from app.correlation.rules import CorrelationRuleConfig, DEFAULT_CORRELATION_CONFIG
from app.database.session import get_db
from app.ml.network_inference import predict_network_anomaly
from app.ml.phishing_inference import predict_phishing_url
from app.ml.transaction_inference import predict_transaction_anomaly
from app.models.entities import DetectionResult, Incident, IncidentEvent, SecurityEvent, Transaction, User
from app.services.audit import record_audit_log
from app.services.synthetic_generator import risk_level_from_score

incidents_router = APIRouter(prefix="/api/incidents", tags=["Incidents"])
correlation_router = APIRouter(prefix="/api/correlation", tags=["Threat Correlation"])


class IncidentSummary(BaseModel):
    id: str
    bank_id: str
    title: str
    description: str
    severity: str
    status: str
    correlation_score: float
    correlation_reasons: list[Any]
    event_count: int
    layers: list[str]
    created_at: datetime
    updated_at: datetime


class TimelineEventItem(BaseModel):
    sequence_order: int
    event_id: str
    event_type: str
    source: str
    account_id: str | None = None
    ip_address: str | None = None
    device_id: str | None = None
    domain_or_url: str | None = None
    occurred_at: datetime
    prediction: str | None = None
    risk_score: float | None = None
    risk_level: str | None = None
    model_name: str | None = None
    top_contributions: dict[str, Any] = Field(default_factory=dict)
    link_reason: str
    link_weight: float


class IncidentDetail(IncidentSummary):
    epistemic_note: str
    timeline: list[TimelineEventItem]


class IncidentStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(open|investigating|resolved|false_positive)$")


class RunCorrelationRequest(BaseModel):
    bank_id: str | None = None
    window_minutes: int = Field(default=60, ge=5, le=1440)
    min_score_threshold: float = Field(default=50.0, ge=10.0, le=100.0)


class SimulateChainRequest(BaseModel):
    bank_id: str | None = None
    account_id: str = Field(default="A-7721", min_length=2, max_length=64)
    ip_address: str = Field(default="203.0.113.77", min_length=3, max_length=64)


def _build_incident_summary(db: Session, inc: Incident) -> IncidentSummary:
    links = (
        db.query(IncidentEvent, SecurityEvent.event_type)
        .join(SecurityEvent, SecurityEvent.id == IncidentEvent.event_id)
        .filter(IncidentEvent.incident_id == inc.id)
        .order_by(IncidentEvent.sequence_order.asc())
        .all()
    )
    layers: list[str] = []
    for _, ev_type in links:
        if ev_type not in layers:
            layers.append(ev_type)
    return IncidentSummary(
        id=inc.id,
        bank_id=inc.bank_id,
        title=inc.title,
        description=inc.description,
        severity=inc.severity,
        status=inc.status,
        correlation_score=inc.correlation_score,
        correlation_reasons=inc.correlation_reasons,
        event_count=len(links),
        layers=layers,
        created_at=inc.created_at,
        updated_at=inc.updated_at,
    )


@incidents_router.get("", response_model=list[IncidentSummary])
def list_incidents(
    bank_id: str | None = None,
    severity: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if bank_id:
        assert_bank_access(current_user, bank_id)
        target_bank_id = bank_id
    elif current_user.role != ROLE_PLATFORM_ADMIN:
        target_bank_id = current_user.bank_id
    else:
        target_bank_id = None

    query = db.query(Incident)
    if target_bank_id:
        query = query.filter(Incident.bank_id == target_bank_id)
    if severity:
        query = query.filter(Incident.severity == severity)
    if status_filter:
        query = query.filter(Incident.status == status_filter)

    incidents = query.order_by(Incident.created_at.desc()).limit(limit).all()
    return [_build_incident_summary(db, inc) for inc in incidents]


@incidents_router.get("/{incident_id}", response_model=IncidentDetail)
def get_incident_detail(
    incident_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    assert_bank_access(current_user, inc.bank_id)

    rows = (
        db.query(IncidentEvent, SecurityEvent, DetectionResult)
        .join(SecurityEvent, SecurityEvent.id == IncidentEvent.event_id)
        .outerjoin(DetectionResult, DetectionResult.event_id == SecurityEvent.id)
        .filter(IncidentEvent.incident_id == inc.id)
        .order_by(IncidentEvent.sequence_order.asc(), SecurityEvent.occurred_at.asc())
        .all()
    )

    timeline = [
        TimelineEventItem(
            sequence_order=ie.sequence_order,
            event_id=ev.id,
            event_type=ev.event_type,
            source=ev.source,
            account_id=ev.account_id,
            ip_address=ev.ip_address,
            device_id=ev.device_id,
            domain_or_url=ev.domain_or_url,
            occurred_at=ev.occurred_at,
            prediction=det.prediction if det else None,
            risk_score=det.risk_score if det else None,
            risk_level=det.risk_level if det else None,
            model_name=det.model_name if det else None,
            top_contributions=det.feature_attributions if det else {},
            link_reason=ie.link_reason,
            link_weight=ie.link_weight,
        )
        for ie, ev, det in rows
    ]

    summary = _build_incident_summary(db, inc)
    return IncidentDetail(
        **summary.model_dump(),
        epistemic_note=(
            "Correlation groups related alerts into a suspected attack sequence for analyst investigation. "
            "Confirming malicious intent requires human verification."
        ),
        timeline=timeline,
    )


@incidents_router.patch("/{incident_id}/status", response_model=IncidentSummary)
def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    current_user: User = Depends(require_roles([ROLE_SECURITY_ANALYST, ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    assert_bank_access(current_user, inc.bank_id)

    old_status = inc.status
    inc.status = payload.status
    db.commit()
    db.refresh(inc)

    record_audit_log(
        db,
        action="incident.status_updated",
        bank_id=inc.bank_id,
        user_id=current_user.id,
        resource_type="incident",
        resource_id=inc.id,
        details={"old_status": old_status, "new_status": payload.status},
    )
    return _build_incident_summary(db, inc)


@correlation_router.get("/rules")
def get_correlation_rules(current_user: User = Depends(get_current_user)):
    """Expose configurable correlation weights and thresholds so the UI shows exact scoring logic."""
    _ = current_user
    return {
        "defaults": DEFAULT_CORRELATION_CONFIG.to_dict(),
        "rules": DEFAULT_CORRELATION_CONFIG.to_public_list(),
    }


@correlation_router.post("/run")
def trigger_correlation_run(
    payload: RunCorrelationRequest,
    current_user: User = Depends(require_roles([ROLE_SECURITY_ANALYST, ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Run the cross-layer correlation engine on the target bank's suspicious events."""
    target_bank_id = payload.bank_id or current_user.bank_id
    if not target_bank_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="bank_id is required for platform admin")
    assert_bank_access(current_user, target_bank_id)

    cfg = CorrelationRuleConfig(
        window_minutes=payload.window_minutes,
        min_score_threshold=payload.min_score_threshold,
    )
    result = run_bank_correlation(db, target_bank_id, config=cfg)

    record_audit_log(
        db,
        action="correlation.executed",
        bank_id=target_bank_id,
        user_id=current_user.id,
        resource_type="bank",
        resource_id=target_bank_id,
        details={
            "window_minutes": payload.window_minutes,
            "incidents_created": result["incidents_created"],
        },
    )
    return result


@correlation_router.post("/simulate-chain")
def simulate_coordinated_attack_chain(
    payload: SimulateChainRequest,
    current_user: User = Depends(require_roles([ROLE_SECURITY_ANALYST, ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Create a 4-stage simulated coordinated attack scored by ML models and correlate it into an incident."""
    target_bank_id = payload.bank_id or current_user.bank_id
    if not target_bank_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="bank_id is required for platform admin")
    assert_bank_access(current_user, target_bank_id)

    now = datetime.now(timezone.utc)
    phish_url = "https://www.sbi-kyc-verify.com.cn/online/portal/auth/login/index?verify=1"
    phish_res = predict_phishing_url(phish_url)
    net_res = predict_network_anomaly({
        "endpoint": "/api/v1/beneficiary/add",
        "requests_per_min": 96.0,
        "failed_auth_count": 18,
        "http_4xx_ratio": 0.72,
        "unusual_geo": True,
        "off_hours": True,
    })
    tx_payload = {
        "tx_type": "RTGS",
        "amount": 540000.0,
        "oldbalance_org": 550000.0,
        "newbalance_orig": 10000.0,
        "account_avg_amount": 25000.0,
        "tx_velocity_1h": 8,
        "beneficiary_is_new": True,
        "hour_of_day": 2,
    }
    tx_res = predict_transaction_anomaly(tx_payload)

    tx_record = Transaction(
        bank_id=target_bank_id,
        account_id=payload.account_id,
        counterparty_account="EXT-MULE-SIM-91",
        amount=tx_payload["amount"],
        tx_type="RTGS",
        location="Unusual Geo (Simulated)",
        device_id="DEV-SIM-UNTRUSTED",
        is_simulated=True,
        occurred_at=now - timedelta(minutes=2),
    )
    db.add(tx_record)
    db.flush()

    stages = [
        (
            SecurityEvent(
                bank_id=target_bank_id,
                event_type="phishing",
                source="email_gateway_sim",
                account_id=payload.account_id,
                ip_address=payload.ip_address,
                device_id="DEV-SIM-UNTRUSTED",
                domain_or_url=phish_url,
                raw_features=phish_res["extracted_features"],
                is_simulated=True,
                occurred_at=now - timedelta(minutes=16),
            ),
            phish_res["model_name"],
            phish_res["prediction"],
            phish_res["confidence"],
            phish_res["risk_score"],
            phish_res["risk_level"],
            phish_res["top_contributions"],
        ),
        (
            SecurityEvent(
                bank_id=target_bank_id,
                event_type="auth",
                source="iam_auth_sim",
                account_id=payload.account_id,
                ip_address=payload.ip_address,
                device_id="DEV-SIM-UNTRUSTED",
                raw_features={"mfa_challenges_failed": 4, "unusual_geo": True, "is_simulated": True},
                is_simulated=True,
                occurred_at=now - timedelta(minutes=10),
            ),
            "iam_auth_anomaly_sim",
            "suspicious",
            0.87,
            87.0,
            risk_level_from_score(87.0),
            {"mfa_challenges_failed": 0.44, "unusual_geo": 0.35},
        ),
        (
            SecurityEvent(
                bank_id=target_bank_id,
                event_type="network",
                source="api_gateway_sim",
                account_id=payload.account_id,
                ip_address=payload.ip_address,
                device_id="DEV-SIM-UNTRUSTED",
                raw_features={**net_res["extracted_features"], "attack_category": net_res["attack_category"]},
                is_simulated=True,
                occurred_at=now - timedelta(minutes=6),
            ),
            net_res["model_name"],
            net_res["prediction"],
            net_res["confidence"],
            net_res["risk_score"],
            net_res["risk_level"],
            net_res["top_contributions"],
        ),
        (
            SecurityEvent(
                bank_id=target_bank_id,
                event_type="transaction",
                source="core_banking_sim",
                account_id=payload.account_id,
                ip_address=payload.ip_address,
                device_id="DEV-SIM-UNTRUSTED",
                tx_ref=tx_record.id,
                raw_features=tx_res["extracted_features"],
                is_simulated=True,
                occurred_at=now - timedelta(minutes=2),
            ),
            tx_res["model_name"],
            tx_res["prediction"],
            tx_res["confidence"],
            tx_res["risk_score"],
            tx_res["risk_level"],
            tx_res["top_contributions"],
        ),
    ]

    for ev, model_name, pred, conf, score, level, contribs in stages:
        db.add(ev)
        db.flush()
        db.add(
            DetectionResult(
                bank_id=target_bank_id,
                event_id=ev.id,
                model_name=model_name,
                prediction=pred,
                confidence=conf,
                risk_score=score,
                risk_level=level,
                feature_attributions=contribs,
            )
        )
    db.commit()

    corr_result = run_bank_correlation(db, target_bank_id)
    record_audit_log(
        db,
        action="correlation.chain_simulated",
        bank_id=target_bank_id,
        user_id=current_user.id,
        resource_type="bank",
        resource_id=target_bank_id,
        details={"account_id": payload.account_id, "incidents_created": corr_result["incidents_created"]},
    )
    return {
        "simulated_events": len(stages),
        **corr_result,
    }
