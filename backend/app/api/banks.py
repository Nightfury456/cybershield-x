from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.deps import (
    ROLE_BANK_ADMIN,
    ROLE_PLATFORM_ADMIN,
    assert_bank_access,
    get_current_user,
    require_roles,
)
from app.database.session import get_db
from app.models.entities import (
    Bank,
    BlockchainRecord,
    DetectionResult,
    Incident,
    SecurityEvent,
    SharedIntelligence,
    User,
)
from app.schemas.common import (
    BankSummary,
    CategoryCount,
    DashboardMetrics,
    RecentEventItem,
    RecentVerificationItem,
    SeverityCount,
    UserProfile,
)

router = APIRouter(prefix="/api/banks", tags=["Banks"])


@router.get("", response_model=list[BankSummary])
def list_banks(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List participating banks visible to the authenticated user.

    Platform admins see all simulated banks; bank-scoped users see their own tenant bank.
    """
    query = db.query(Bank).order_by(Bank.code.asc())
    if current_user.role != ROLE_PLATFORM_ADMIN:
        query = query.filter(Bank.id == current_user.bank_id)
    return query.all()


@router.get("/{bank_id}", response_model=BankSummary)
def get_bank(
    bank_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    assert_bank_access(current_user, bank_id)
    bank = db.query(Bank).filter(Bank.id == bank_id).first()
    if bank is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Bank not found")
    return bank


@router.get("/{bank_id}/users", response_model=list[UserProfile])
def list_bank_users(
    bank_id: str,
    current_user: User = Depends(require_roles([ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    assert_bank_access(current_user, bank_id)
    return (
        db.query(User)
        .filter(User.bank_id == bank_id)
        .order_by(User.role.asc(), User.email.asc())
        .all()
    )


@router.get("/{bank_id}/dashboard", response_model=DashboardMetrics)
def get_bank_dashboard(
    bank_id: str,
    category: str | None = None,
    severity: str | None = None,
    incident_status: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    assert_bank_access(current_user, bank_id)
    bank = db.query(Bank).filter(Bank.id == bank_id).first()
    if bank is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Bank not found")

    event_filters = [SecurityEvent.bank_id == bank_id]
    if category:
        event_filters.append(SecurityEvent.event_type == category)
    if date_from:
        event_filters.append(SecurityEvent.occurred_at >= date_from)
    if date_to:
        event_filters.append(SecurityEvent.occurred_at <= date_to)

    incident_filters = [Incident.bank_id == bank_id]
    if severity:
        incident_filters.append(Incident.severity == severity)
    if incident_status:
        incident_filters.append(Incident.status == incident_status)
    if date_from:
        incident_filters.append(Incident.created_at >= date_from)
    if date_to:
        incident_filters.append(Incident.created_at <= date_to)

    total_security_events = (
        db.query(func.count(SecurityEvent.id))
        .filter(*event_filters)
        .scalar()
        or 0
    )

    alert_query = (
        db.query(func.count(DetectionResult.id))
        .join(SecurityEvent, DetectionResult.event_id == SecurityEvent.id)
        .filter(*event_filters, DetectionResult.prediction == "suspicious")
    )
    if severity:
        alert_query = alert_query.filter(DetectionResult.risk_level == severity)
    total_alerts = alert_query.scalar() or 0

    critical_alerts = (
        db.query(func.count(DetectionResult.id))
        .join(SecurityEvent, DetectionResult.event_id == SecurityEvent.id)
        .filter(
            *event_filters,
            DetectionResult.prediction == "suspicious",
            DetectionResult.risk_level == "critical",
        )
        .scalar()
        or 0
    )
    active_incidents = (
        db.query(func.count(Incident.id))
        .filter(*incident_filters, Incident.status.in_(["open", "investigating"]))
        .scalar()
        or 0
    )
    resolved_incidents = (
        db.query(func.count(Incident.id))
        .filter(*incident_filters, Incident.status == "resolved")
        .scalar()
        or 0
    )
    shared_indicators = (
        db.query(func.count(SharedIntelligence.id))
        .filter(
            (SharedIntelligence.source_bank_id == bank_id)
            | (SharedIntelligence.target_bank_id == bank_id)
            | (SharedIntelligence.target_bank_id.is_(None))
        )
        .scalar()
        or 0
    )
    participating_banks = db.query(func.count(Bank.id)).filter(Bank.status == "active").scalar() or 0

    category_rows = (
        db.query(SecurityEvent.event_type, func.count(SecurityEvent.id))
        .filter(*event_filters)
        .group_by(SecurityEvent.event_type)
        .all()
    )
    threat_distribution = [
        CategoryCount(category=cat, count=cnt) for cat, cnt in category_rows
    ]

    severity_rows = (
        db.query(Incident.severity, func.count(Incident.id))
        .filter(*incident_filters)
        .group_by(Incident.severity)
        .all()
    )
    severity_distribution = [
        SeverityCount(severity=sev, count=cnt) for sev, cnt in severity_rows
    ]

    recent_query = (
        db.query(SecurityEvent, DetectionResult)
        .outerjoin(DetectionResult, DetectionResult.event_id == SecurityEvent.id)
        .filter(*event_filters)
    )
    if severity:
        recent_query = recent_query.filter(DetectionResult.risk_level == severity)
    recent_event_rows = (
        recent_query
        .order_by(SecurityEvent.occurred_at.desc())
        .limit(8)
        .all()
    )
    recent_events = [
        RecentEventItem(
            id=ev.id,
            event_type=ev.event_type,
            source=ev.source,
            account_id=ev.account_id,
            ip_address=ev.ip_address,
            risk_level=det.risk_level if det else None,
            risk_score=det.risk_score if det else None,
            is_simulated=ev.is_simulated,
            occurred_at=ev.occurred_at,
        )
        for ev, det in recent_event_rows
    ]

    recent_verif_rows = (
        db.query(BlockchainRecord)
        .filter(BlockchainRecord.bank_id == bank_id)
        .order_by(BlockchainRecord.anchored_at.desc())
        .limit(5)
        .all()
    )
    recent_verifications = [
        RecentVerificationItem(
            id=rec.id,
            record_type=rec.record_type,
            record_hash=rec.record_hash,
            transaction_hash=rec.transaction_hash,
            status=rec.status,
            anchored_at=rec.anchored_at,
        )
        for rec in recent_verif_rows
    ]

    return DashboardMetrics(
        bank=BankSummary.model_validate(bank),
        total_security_events=total_security_events,
        total_alerts=total_alerts,
        critical_alerts=critical_alerts,
        active_incidents=active_incidents,
        resolved_incidents=resolved_incidents,
        shared_indicators=shared_indicators,
        participating_banks=participating_banks,
        threat_distribution=threat_distribution,
        severity_distribution=severity_distribution,
        recent_events=recent_events,
        recent_verifications=recent_verifications,
        is_simulated_environment=True,
    )
