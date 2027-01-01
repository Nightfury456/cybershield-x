from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.deps import ROLE_PLATFORM_ADMIN, assert_bank_access, get_current_user
from app.database.session import get_db
from app.ml.phishing_inference import get_phishing_metrics, predict_phishing_url
from app.models.entities import DetectionResult, SecurityEvent, User
from app.services.audit import record_audit_log

router = APIRouter(prefix="/api/detection", tags=["Threat Detection"])


class PhishingPredictRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    account_id: str | None = Field(default=None, max_length=64)
    ip_address: str | None = Field(default=None, max_length=64)
    persist: bool = True


class PhishingPredictResponse(BaseModel):
    event_id: str | None = None
    detection_id: str | None = None
    url: str
    prediction: str
    classification_label: str
    confidence: float
    risk_score: float
    risk_level: str
    model_name: str
    is_synthetic_model: bool
    extracted_features: dict[str, float | int]
    top_contributions: dict[str, float]


class DetectionResultItem(BaseModel):
    id: str
    bank_id: str
    event_id: str
    event_type: str | None = None
    model_name: str
    prediction: str
    confidence: float
    risk_score: float
    risk_level: str
    feature_attributions: dict[str, Any]
    created_at: datetime


@router.post("/phishing", response_model=PhishingPredictResponse)
def detect_phishing_url(
    payload: PhishingPredictRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Run trained phishing URL classification and optionally persist event + detection."""
    result = predict_phishing_url(payload.url)
    event_id: str | None = None
    detection_id: str | None = None

    if payload.persist and current_user.bank_id:
        ev = SecurityEvent(
            bank_id=current_user.bank_id,
            event_type="phishing",
            source="phishing_ml_scanner",
            account_id=payload.account_id,
            ip_address=payload.ip_address,
            domain_or_url=payload.url,
            raw_features=result["extracted_features"],
            is_simulated=True,
        )
        db.add(ev)
        db.flush()

        det = DetectionResult(
            bank_id=current_user.bank_id,
            event_id=ev.id,
            model_name=result["model_name"],
            prediction=result["prediction"],
            confidence=result["confidence"],
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            feature_attributions=result["top_contributions"],
        )
        db.add(det)
        db.commit()
        db.refresh(ev)
        db.refresh(det)
        event_id = ev.id
        detection_id = det.id

        record_audit_log(
            db,
            action="detection.phishing_analyzed",
            bank_id=current_user.bank_id,
            user_id=current_user.id,
            resource_type="detection_result",
            resource_id=det.id,
            details={"prediction": result["prediction"], "risk_score": result["risk_score"]},
        )

    return PhishingPredictResponse(
        event_id=event_id,
        detection_id=detection_id,
        **result,
    )


@router.get("/results", response_model=list[DetectionResultItem])
def list_detection_results(
    bank_id: str | None = None,
    prediction: str | None = None,
    risk_level: str | None = None,
    model_name: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List bank-scoped ML detection results."""
    if bank_id:
        assert_bank_access(current_user, bank_id)
        target_bank_id = bank_id
    elif current_user.role != ROLE_PLATFORM_ADMIN:
        target_bank_id = current_user.bank_id
    else:
        target_bank_id = None

    query = (
        db.query(DetectionResult, SecurityEvent.event_type)
        .join(SecurityEvent, SecurityEvent.id == DetectionResult.event_id)
    )
    if target_bank_id:
        query = query.filter(DetectionResult.bank_id == target_bank_id)
    if prediction:
        query = query.filter(DetectionResult.prediction == prediction)
    if risk_level:
        query = query.filter(DetectionResult.risk_level == risk_level)
    if model_name:
        query = query.filter(DetectionResult.model_name.ilike(f"%{model_name.strip()}%"))

    rows = query.order_by(DetectionResult.created_at.desc()).limit(limit).all()
    return [
        DetectionResultItem(
            id=det.id,
            bank_id=det.bank_id,
            event_id=det.event_id,
            event_type=ev_type,
            model_name=det.model_name,
            prediction=det.prediction,
            confidence=det.confidence,
            risk_score=det.risk_score,
            risk_level=det.risk_level,
            feature_attributions=det.feature_attributions,
            created_at=det.created_at,
        )
        for det, ev_type in rows
    ]


@router.get("/models/phishing/metrics")
def phishing_model_metrics(current_user: User = Depends(get_current_user)):
    """Return recorded training evaluation metrics for phishing URL models."""
    _ = current_user
    return get_phishing_metrics()
