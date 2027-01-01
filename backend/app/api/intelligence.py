from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.blockchain.registry_client import registry_manager
from app.core.deps import (
    ROLE_BANK_ADMIN,
    ROLE_PLATFORM_ADMIN,
    ROLE_SECURITY_ANALYST,
    assert_bank_access,
    get_current_user,
    require_roles,
)
from app.database.session import get_db
from app.intelligence.stix import build_stix_indicator, canonical_stix_hash
from app.models.entities import (
    Bank,
    BlockchainRecord,
    Incident,
    IncidentEvent,
    SecurityEvent,
    SharedIntelligence,
    ThreatIndicator,
    User,
)
from app.services.audit import record_audit_log

router = APIRouter(prefix="/api/intelligence", tags=["Collaborative Threat Intelligence"])


class ProposeIndicatorRequest(BaseModel):
    indicator_type: str = Field(..., pattern="^(url|domain|ip|hash|pattern)$")
    value: str = Field(..., min_length=3, max_length=512)
    threat_category: str = Field(default="phishing", min_length=2, max_length=64)
    confidence: int = Field(default=85, ge=1, le=100)
    incident_id: str | None = None
    expires_days: int = Field(default=30, ge=1, le=365)


class ShareIndicatorRequest(BaseModel):
    indicator_id: str
    target_bank_ids: list[str] | None = None


class MatchIntelligenceRequest(BaseModel):
    shared_id: str | None = None


class ExtractFromIncidentRequest(BaseModel):
    incident_id: str


class ThreatIndicatorItem(BaseModel):
    id: str
    bank_id: str
    incident_id: str | None = None
    indicator_type: str
    value: str
    threat_category: str
    confidence: int
    stix_payload: dict[str, Any]
    status: str
    expires_at: datetime | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


@router.post("/propose", response_model=ThreatIndicatorItem, status_code=status.HTTP_201_CREATED)
def propose_indicator(
    payload: ProposeIndicatorRequest,
    current_user: User = Depends(require_roles([ROLE_SECURITY_ANALYST, ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Propose a sanitized STIX 2.1 threat indicator for Bank Administrator approval."""
    bank_id = current_user.bank_id
    if not bank_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Bank-scoped user required to propose indicators")

    if payload.incident_id:
        inc = db.query(Incident).filter(Incident.id == payload.incident_id).first()
        if inc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        assert_bank_access(current_user, inc.bank_id)

    bank = db.query(Bank).filter(Bank.id == bank_id).first()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=payload.expires_days)

    try:
        stix_payload = build_stix_indicator(
            indicator_type=payload.indicator_type,
            value=payload.value,
            threat_category=payload.threat_category,
            confidence=payload.confidence,
            source_bank_code=bank.code if bank else "BANK",
            created_at=now,
            expires_at=expires_at,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    ind = ThreatIndicator(
        bank_id=bank_id,
        incident_id=payload.incident_id,
        indicator_type=payload.indicator_type.lower(),
        value=payload.value.strip(),
        threat_category=payload.threat_category.lower(),
        confidence=payload.confidence,
        stix_payload=stix_payload,
        status="proposed",
        proposed_by=current_user.id,
        expires_at=expires_at,
    )
    db.add(ind)
    db.commit()
    db.refresh(ind)

    record_audit_log(
        db,
        action="intelligence.proposed",
        bank_id=bank_id,
        user_id=current_user.id,
        resource_type="threat_indicator",
        resource_id=ind.id,
        details={"type": ind.indicator_type, "value": ind.value, "confidence": ind.confidence},
    )
    return ind


@router.post("/extract-from-incident", response_model=list[ThreatIndicatorItem])
def extract_indicators_from_incident(
    payload: ExtractFromIncidentRequest,
    current_user: User = Depends(require_roles([ROLE_SECURITY_ANALYST, ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Extract sanitized URL and IP IOCs from a correlated incident (stripping all customer PII)."""
    inc = db.query(Incident).filter(Incident.id == payload.incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    assert_bank_access(current_user, inc.bank_id)

    bank = db.query(Bank).filter(Bank.id == inc.bank_id).first()
    events = (
        db.query(SecurityEvent)
        .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
        .filter(IncidentEvent.incident_id == inc.id)
        .all()
    )

    candidates: list[tuple[str, str, str]] = []
    seen_values: set[str] = set()
    for ev in events:
        if ev.domain_or_url and ev.domain_or_url not in seen_values:
            seen_values.add(ev.domain_or_url)
            candidates.append(("url", ev.domain_or_url, "phishing"))
        if ev.ip_address and ev.ip_address not in seen_values:
            seen_values.add(ev.ip_address)
            candidates.append(("ip", ev.ip_address, ev.event_type))

    created: list[ThreatIndicator] = []
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=30)

    for ind_type, val, cat in candidates:
        existing = (
            db.query(ThreatIndicator)
            .filter(ThreatIndicator.bank_id == inc.bank_id, ThreatIndicator.value == val)
            .first()
        )
        if existing:
            created.append(existing)
            continue

        stix_payload = build_stix_indicator(
            indicator_type=ind_type,
            value=val,
            threat_category=cat,
            confidence=int(min(95, max(70, inc.correlation_score))),
            source_bank_code=bank.code if bank else "BANK",
            created_at=now,
            expires_at=expires_at,
        )
        ind = ThreatIndicator(
            bank_id=inc.bank_id,
            incident_id=inc.id,
            indicator_type=ind_type,
            value=val,
            threat_category=cat,
            confidence=int(min(95, max(70, inc.correlation_score))),
            stix_payload=stix_payload,
            status="proposed",
            proposed_by=current_user.id,
            expires_at=expires_at,
        )
        db.add(ind)
        db.flush()
        created.append(ind)

    db.commit()
    for ind in created:
        db.refresh(ind)
    return created


@router.post("/{indicator_id}/approve", response_model=ThreatIndicatorItem)
def approve_indicator(
    indicator_id: str,
    current_user: User = Depends(require_roles([ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Approve a proposed threat indicator for cross-bank sharing (Bank Admin / Platform Admin only)."""
    ind = db.query(ThreatIndicator).filter(ThreatIndicator.id == indicator_id).first()
    if ind is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
    assert_bank_access(current_user, ind.bank_id)

    ind.status = "approved"
    ind.approved_by = current_user.id
    db.commit()
    db.refresh(ind)

    record_audit_log(
        db,
        action="intelligence.approved",
        bank_id=ind.bank_id,
        user_id=current_user.id,
        resource_type="threat_indicator",
        resource_id=ind.id,
        details={"value": ind.value},
    )
    return ind


@router.get("", response_model=list[ThreatIndicatorItem])
def list_local_indicators(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List the caller's bank's local proposed/approved/shared threat indicators."""
    query = db.query(ThreatIndicator)
    if current_user.role != ROLE_PLATFORM_ADMIN:
        query = query.filter(ThreatIndicator.bank_id == current_user.bank_id)
    return query.order_by(ThreatIndicator.created_at.desc()).all()


@router.post("/share")
def share_indicator(
    payload: ShareIndicatorRequest,
    current_user: User = Depends(require_roles([ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Anchor an approved STIX 2.1 indicator hash on blockchain and distribute to peer banks."""
    ind = db.query(ThreatIndicator).filter(ThreatIndicator.id == payload.indicator_id).first()
    if ind is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
    assert_bank_access(current_user, ind.bank_id)

    if ind.status not in {"approved", "shared"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Indicator must be approved by a Bank Administrator before sharing",
        )

    source_bank = db.query(Bank).filter(Bank.id == ind.bank_id).first()
    digest = canonical_stix_hash(ind.stix_payload)

    chain_res = registry_manager.anchor_hash(
        db,
        bank_code=source_bank.code if source_bank else "BANK",
        reference_id=ind.id,
        sha256_hex=digest,
        record_type="threat_intelligence",
    )
    bc_rec = BlockchainRecord(
        bank_id=ind.bank_id,
        record_type="threat_intelligence",
        reference_id=ind.id,
        record_hash=digest,
        transaction_hash=chain_res["transaction_hash"],
        block_number=chain_res["block_number"],
        status="anchored",
    )
    db.add(bc_rec)
    db.flush()

    if payload.target_bank_ids:
        target_ids = [bid for bid in payload.target_bank_ids if bid != ind.bank_id]
    else:
        target_ids = [
            b.id
            for b in db.query(Bank).filter(Bank.status == "active", Bank.id != ind.bank_id).all()
        ]

    created_shares: list[SharedIntelligence] = []
    for target_id in target_ids:
        existing_share = (
            db.query(SharedIntelligence)
            .filter(
                SharedIntelligence.indicator_id == ind.id,
                SharedIntelligence.target_bank_id == target_id,
            )
            .first()
        )
        if existing_share:
            created_shares.append(existing_share)
            continue
        share = SharedIntelligence(
            source_bank_id=ind.bank_id,
            indicator_id=ind.id,
            target_bank_id=target_id,
            canonical_hash=digest,
            blockchain_tx=bc_rec.transaction_hash,
            blockchain_record_id=bc_rec.id,
            local_match_count=0,
        )
        db.add(share)
        db.flush()
        created_shares.append(share)

    ind.status = "shared"
    db.commit()

    record_audit_log(
        db,
        action="intelligence.shared",
        bank_id=ind.bank_id,
        user_id=current_user.id,
        resource_type="threat_indicator",
        resource_id=ind.id,
        details={
            "canonical_hash": digest,
            "tx_hash": bc_rec.transaction_hash,
            "target_banks": len(created_shares),
        },
    )

    return {
        "indicator_id": ind.id,
        "canonical_hash": digest,
        "blockchain_tx": bc_rec.transaction_hash,
        "block_number": bc_rec.block_number,
        "shared_with_count": len(created_shares),
    }


def _verify_shared_integrity(db: Session, shared: SharedIntelligence, ind: ThreatIndicator) -> bool:
    recalculated = canonical_stix_hash(ind.stix_payload)
    if recalculated != shared.canonical_hash:
        return False
    onchain = registry_manager.verify_hash(
        db,
        reference_id=ind.id,
        candidate_sha256_hex=recalculated,
    )
    return bool(onchain["matches"])


@router.get("/received")
def list_received_intelligence(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List STIX 2.1 intelligence received by the caller's bank with blockchain integrity status."""
    query = (
        db.query(SharedIntelligence, ThreatIndicator, Bank)
        .join(ThreatIndicator, ThreatIndicator.id == SharedIntelligence.indicator_id)
        .join(Bank, Bank.id == SharedIntelligence.source_bank_id)
    )
    if current_user.role != ROLE_PLATFORM_ADMIN:
        query = query.filter(
            (SharedIntelligence.target_bank_id == current_user.bank_id)
            | (SharedIntelligence.target_bank_id.is_(None))
        )

    rows = query.order_by(SharedIntelligence.shared_at.desc()).all()
    now = datetime.now(timezone.utc)
    items: list[dict[str, Any]] = []

    for shared, ind, src_bank in rows:
        is_verified = _verify_shared_integrity(db, shared, ind)
        exp = ind.expires_at
        if exp is not None and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        is_expired = bool(exp is not None and exp <= now)

        items.append(
            {
                "shared_id": shared.id,
                "indicator_id": ind.id,
                "source_bank_code": src_bank.code,
                "source_bank_name": src_bank.name,
                "target_bank_id": shared.target_bank_id,
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "threat_category": ind.threat_category,
                "confidence": ind.confidence,
                "stix_payload": ind.stix_payload,
                "canonical_hash": shared.canonical_hash,
                "blockchain_tx": shared.blockchain_tx,
                "integrity_verified": is_verified,
                "verification_label": "INTEGRITY VERIFIED" if is_verified else "UNVERIFIED",
                "is_expired": is_expired,
                "local_match_count": shared.local_match_count,
                "intelligence_state": (
                    "locally_matched"
                    if shared.local_match_count > 0
                    else ("integrity_verified" if is_verified else "received_unverified")
                ),
                "shared_at": shared.shared_at,
            }
        )
    return items


@router.post("/match")
def match_received_intelligence(
    payload: MatchIntelligenceRequest,
    current_user: User = Depends(require_roles([ROLE_SECURITY_ANALYST, ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Match verified, non-expired shared indicators against the caller bank's isolated local events."""
    target_bank_id = current_user.bank_id
    if not target_bank_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Log in as a specific bank user (Bank A, B, or C) to run bank-local indicator matching",
        )

    query = (
        db.query(SharedIntelligence, ThreatIndicator, Bank)
        .join(ThreatIndicator, ThreatIndicator.id == SharedIntelligence.indicator_id)
        .join(Bank, Bank.id == SharedIntelligence.source_bank_id)
        .filter(
            (SharedIntelligence.target_bank_id == target_bank_id)
            | (SharedIntelligence.target_bank_id.is_(None))
        )
    )
    if payload.shared_id:
        query = query.filter(SharedIntelligence.id == payload.shared_id)

    rows = query.all()
    if payload.shared_id and not rows:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Shared intelligence record not found")

    local_events = db.query(SecurityEvent).filter(SecurityEvent.bank_id == target_bank_id).all()
    now = datetime.now(timezone.utc)
    match_results: list[dict[str, Any]] = []

    for shared, ind, src_bank in rows:
        integrity_ok = _verify_shared_integrity(db, shared, ind)
        exp = ind.expires_at
        if exp is not None and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        is_expired = bool(exp is not None and exp <= now)

        matched_events: list[dict[str, Any]] = []
        if integrity_ok and not is_expired:
            val_lower = ind.value.lower()
            for ev in local_events:
                haystack = " ".join(
                    filter(
                        None,
                        [
                            ev.ip_address or "",
                            ev.domain_or_url or "",
                            str(ev.raw_features or ""),
                        ],
                    )
                ).lower()
                if val_lower in haystack:
                    matched_events.append(
                        {
                            "event_id": ev.id,
                            "event_type": ev.event_type,
                            "source": ev.source,
                            "ip_address": ev.ip_address,
                            "domain_or_url": ev.domain_or_url,
                            "occurred_at": ev.occurred_at.isoformat(),
                        }
                    )

        shared.local_match_count = len(matched_events)
        match_results.append(
            {
                "shared_id": shared.id,
                "source_bank_code": src_bank.code,
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "integrity_verified": integrity_ok,
                "is_expired": is_expired,
                "local_match_count": len(matched_events),
                "matched_events": matched_events,
                "status": "LOCALLY_MATCHED" if matched_events else "NO_LOCAL_MATCH",
                "epistemic_note": (
                    "Indicator match shows local telemetry overlap with shared intelligence; "
                    "analyst triage is required before confirming an active compromise."
                ),
            }
        )

    db.commit()

    record_audit_log(
        db,
        action="intelligence.local_match_executed",
        bank_id=target_bank_id,
        user_id=current_user.id,
        resource_type="shared_intelligence",
        resource_id=payload.shared_id,
        details={"checked": len(match_results), "total_matches": sum(r["local_match_count"] for r in match_results)},
    )

    return {
        "bank_id": target_bank_id,
        "checked_count": len(match_results),
        "results": match_results,
    }
