from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.deps import ROLE_PLATFORM_ADMIN, assert_bank_access, get_current_user
from app.database.session import get_db
from app.ml.network_inference import get_network_metrics, predict_network_anomaly
from app.ml.phishing_inference import get_phishing_metrics, predict_phishing_url
from app.ml.transaction_inference import get_transaction_metrics, predict_transaction_anomaly
from app.models.entities import DetectionResult, SecurityEvent, Transaction, User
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


class TransactionPredictRequest(BaseModel):
    account_id: str = Field(default="A-1042", min_length=2, max_length=64)
    counterparty_account: str = Field(default="EXT-NEW-881", min_length=2, max_length=64)
    tx_type: str = Field(default="RTGS", max_length=32)
    amount: float = Field(..., gt=0)
    oldbalance_org: float = Field(..., ge=0)
    newbalance_orig: float = Field(..., ge=0)
    oldbalance_dest: float = Field(default=0.0, ge=0)
    newbalance_dest: float = Field(default=0.0, ge=0)
    account_avg_amount: float = Field(default=25000.0, gt=0)
    tx_velocity_1h: int = Field(default=1, ge=1)
    beneficiary_is_new: bool = False
    hour_of_day: int = Field(default=14, ge=0, le=23)
    location: str | None = "Mumbai, IN"
    ip_address: str | None = None
    persist: bool = True


class TransactionPredictResponse(BaseModel):
    event_id: str | None = None
    detection_id: str | None = None
    transaction_id: str | None = None
    prediction: str
    anomaly_score: float
    confidence: float
    risk_score: float
    risk_level: str
    model_name: str
    is_synthetic_model: bool
    note: str
    extracted_features: dict[str, float]
    top_contributions: dict[str, float]


class NetworkPredictRequest(BaseModel):
    account_id: str | None = Field(default=None, max_length=64)
    ip_address: str = Field(default="203.0.113.45", min_length=3, max_length=64)
    endpoint: str = Field(default="/api/v1/beneficiary/add", max_length=256)
    requests_per_min: float = Field(default=85.0, ge=0)
    failed_auth_count: int = Field(default=12, ge=0)
    http_4xx_ratio: float = Field(default=0.65, ge=0, le=1)
    bytes_per_sec: float = Field(default=32000.0, ge=0)
    avg_packet_size: float = Field(default=480.0, ge=0)
    flow_duration_ms: float = Field(default=420.0, ge=1)
    syn_flag_count: int = Field(default=6, ge=0)
    unique_endpoints_accessed: int = Field(default=4, ge=1)
    unusual_geo: bool = True
    off_hours: bool = True
    persist: bool = True


class NetworkPredictResponse(BaseModel):
    event_id: str | None = None
    detection_id: str | None = None
    prediction: str
    attack_category: str
    anomaly_score: float
    confidence: float
    risk_score: float
    risk_level: str
    model_name: str
    is_synthetic_model: bool
    extracted_features: dict[str, float]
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

    return PhishingPredictResponse(event_id=event_id, detection_id=detection_id, **result)


@router.post("/transaction", response_model=TransactionPredictResponse)
def detect_transaction_anomaly(
    payload: TransactionPredictRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Run transaction anomaly detection and optionally persist transaction + event + detection."""
    result = predict_transaction_anomaly(payload.model_dump())
    event_id: str | None = None
    detection_id: str | None = None
    transaction_id: str | None = None

    if payload.persist and current_user.bank_id:
        tx = Transaction(
            bank_id=current_user.bank_id,
            account_id=payload.account_id,
            counterparty_account=payload.counterparty_account,
            amount=payload.amount,
            tx_type=payload.tx_type.upper(),
            location=payload.location,
            device_id="DEV-ML-SCAN",
            is_simulated=True,
        )
        db.add(tx)
        db.flush()
        transaction_id = tx.id

        ev = SecurityEvent(
            bank_id=current_user.bank_id,
            event_type="transaction",
            source="transaction_ml_scanner",
            account_id=payload.account_id,
            ip_address=payload.ip_address,
            tx_ref=tx.id,
            raw_features=result["extracted_features"],
            is_simulated=True,
        )
        db.add(ev)
        db.flush()
        event_id = ev.id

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
        db.refresh(det)
        detection_id = det.id

        record_audit_log(
            db,
            action="detection.transaction_analyzed",
            bank_id=current_user.bank_id,
            user_id=current_user.id,
            resource_type="detection_result",
            resource_id=det.id,
            details={"prediction": result["prediction"], "risk_score": result["risk_score"]},
        )

    return TransactionPredictResponse(
        event_id=event_id,
        detection_id=detection_id,
        transaction_id=transaction_id,
        **result,
    )


@router.post("/network", response_model=NetworkPredictResponse)
def detect_network_anomaly(
    payload: NetworkPredictRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Run network / API anomaly detection and optionally persist event + detection."""
    result = predict_network_anomaly(payload.model_dump())
    event_id: str | None = None
    detection_id: str | None = None

    if payload.persist and current_user.bank_id:
        ev = SecurityEvent(
            bank_id=current_user.bank_id,
            event_type="network",
            source="network_ml_scanner",
            account_id=payload.account_id,
            ip_address=payload.ip_address,
            raw_features={
                **result["extracted_features"],
                "endpoint": payload.endpoint,
                "attack_category": result["attack_category"],
            },
            is_simulated=True,
        )
        db.add(ev)
        db.flush()
        event_id = ev.id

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
        db.refresh(det)
        detection_id = det.id

        record_audit_log(
            db,
            action="detection.network_analyzed",
            bank_id=current_user.bank_id,
            user_id=current_user.id,
            resource_type="detection_result",
            resource_id=det.id,
            details={
                "prediction": result["prediction"],
                "attack_category": result["attack_category"],
                "risk_score": result["risk_score"],
            },
        )

    return NetworkPredictResponse(event_id=event_id, detection_id=detection_id, **result)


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


@router.get("/models/transaction/metrics")
def transaction_model_metrics(current_user: User = Depends(get_current_user)):
    """Return recorded training evaluation metrics for transaction anomaly models."""
    _ = current_user
    return get_transaction_metrics()


@router.get("/models/network/metrics")
def network_model_metrics(current_user: User = Depends(get_current_user)):
    """Return recorded training evaluation metrics for network/API anomaly models."""
    _ = current_user
    return get_network_metrics()
