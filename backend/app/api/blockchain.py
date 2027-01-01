from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.blockchain.registry_client import calculate_sha256, registry_manager
from app.core.deps import (
    ROLE_AUDITOR,
    ROLE_BANK_ADMIN,
    ROLE_PLATFORM_ADMIN,
    ROLE_SECURITY_ANALYST,
    assert_bank_access,
    get_current_user,
    require_roles,
)
from app.database.session import get_db
from app.models.entities import Bank, BlockchainRecord, InvestigationReport, ThreatIndicator, User
from app.services.audit import record_audit_log

router = APIRouter(prefix="/api/blockchain", tags=["Blockchain Evidence Integrity"])


class RegisterBlockchainRequest(BaseModel):
    record_type: str = Field(..., pattern="^(evidence_report|threat_intelligence)$")
    reference_id: str


class VerifyBlockchainRequest(BaseModel):
    record_id: str
    override_content: str | None = None


class BlockchainRecordItem(BaseModel):
    id: str
    bank_id: str
    record_type: str
    reference_id: str
    record_hash: str
    transaction_hash: str
    block_number: int | None = None
    status: str
    anchored_at: datetime

    model_config = {"from_attributes": True}


@router.get("/status")
def blockchain_network_status(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Expose active EVM mode, contract address, block height, and registered bank wallets."""
    _ = current_user
    return registry_manager.get_status(db)


@router.post("/register")
def register_evidence_hash(
    payload: RegisterBlockchainRequest,
    current_user: User = Depends(require_roles([ROLE_SECURITY_ANALYST, ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Hash an off-chain investigation report or threat indicator and anchor it on-chain."""
    if payload.record_type == "evidence_report":
        report = db.query(InvestigationReport).filter(InvestigationReport.id == payload.reference_id).first()
        if report is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation report not found")
        assert_bank_access(current_user, report.bank_id)
        bank_id = report.bank_id

        # Prefer calculating live SHA-256 of the off-chain stored file if present
        if report.storage_path and Path(report.storage_path).exists():
            digest = calculate_sha256(Path(report.storage_path).read_bytes())
        else:
            digest = calculate_sha256(report.content)
    else:
        indicator = db.query(ThreatIndicator).filter(ThreatIndicator.id == payload.reference_id).first()
        if indicator is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
        assert_bank_access(current_user, indicator.bank_id)
        bank_id = indicator.bank_id
        canonical = f"{indicator.indicator_type}:{indicator.value}:{indicator.threat_category}:{indicator.confidence}"
        digest = calculate_sha256(canonical)

    bank = db.query(Bank).filter(Bank.id == bank_id).first()
    bank_code = bank.code if bank else "PLATFORM"

    chain_res = registry_manager.anchor_hash(
        db,
        bank_code=bank_code,
        reference_id=payload.reference_id,
        sha256_hex=digest,
        record_type=payload.record_type,
    )

    rec = BlockchainRecord(
        bank_id=bank_id,
        record_type=payload.record_type,
        reference_id=payload.reference_id,
        record_hash=digest,
        transaction_hash=chain_res["transaction_hash"],
        block_number=chain_res["block_number"],
        status="anchored",
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    record_audit_log(
        db,
        action="blockchain.record_anchored",
        bank_id=bank_id,
        user_id=current_user.id,
        resource_type="blockchain_record",
        resource_id=rec.id,
        details={
            "record_type": payload.record_type,
            "reference_id": payload.reference_id,
            "record_hash": digest,
            "tx_hash": rec.transaction_hash,
            "version": chain_res["version"],
        },
    )

    return {
        "record": BlockchainRecordItem.model_validate(rec),
        "chain": chain_res,
    }


def _evaluate_verification(
    db: Session,
    rec: BlockchainRecord,
    candidate_hash: str,
    current_user: User,
    verification_source: str,
) -> dict[str, Any]:
    onchain = registry_manager.verify_hash(
        db,
        reference_id=rec.reference_id,
        candidate_sha256_hex=candidate_hash,
    )
    matches = onchain["matches"] and (rec.record_hash == candidate_hash)
    verdict = "VERIFIED" if matches else "INTEGRITY MISMATCH"

    # Persist latest verification status in audit log without overwriting original anchored hash
    record_audit_log(
        db,
        action="blockchain.record_verified",
        bank_id=rec.bank_id,
        user_id=current_user.id,
        resource_type="blockchain_record",
        resource_id=rec.id,
        details={"verdict": verdict, "source": verification_source, "candidate_hash": candidate_hash},
    )

    return {
        "record_id": rec.id,
        "reference_id": rec.reference_id,
        "record_type": rec.record_type,
        "verdict": verdict,
        "matches": matches,
        "verification_source": verification_source,
        "onchain_hash": onchain["onchain_hash"],
        "candidate_hash": candidate_hash,
        "transaction_hash": rec.transaction_hash,
        "block_number": rec.block_number,
        "version": onchain["version"],
        "contract_address": onchain["contract_address"],
        "evm_mode": onchain["evm_mode"],
        "epistemic_note": (
            "A VERIFIED match proves the checked content has not changed since anchoring; "
            "it does not independently prove original factual accuracy."
        ),
    }


@router.post("/verify")
def verify_blockchain_record(
    payload: VerifyBlockchainRequest,
    current_user: User = Depends(require_roles([ROLE_SECURITY_ANALYST, ROLE_BANK_ADMIN, ROLE_AUDITOR, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Verify off-chain report/evidence (or simulated edited content) against on-chain SHA-256 hash."""
    rec = db.query(BlockchainRecord).filter(BlockchainRecord.id == payload.record_id).first()
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Blockchain record not found")
    assert_bank_access(current_user, rec.bank_id)

    if payload.override_content is not None:
        candidate_hash = calculate_sha256(payload.override_content)
        source = "interactive_tamper_check"
    elif rec.record_type == "evidence_report":
        report = db.query(InvestigationReport).filter(InvestigationReport.id == rec.reference_id).first()
        if report is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Linked report missing")
        if report.storage_path and Path(report.storage_path).exists():
            candidate_hash = calculate_sha256(Path(report.storage_path).read_bytes())
            source = "offchain_storage_file"
        else:
            candidate_hash = calculate_sha256(report.content)
            source = "database_report_content"
    else:
        ind = db.query(ThreatIndicator).filter(ThreatIndicator.id == rec.reference_id).first()
        if ind is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Linked indicator missing")
        canonical = f"{ind.indicator_type}:{ind.value}:{ind.threat_category}:{ind.confidence}"
        candidate_hash = calculate_sha256(canonical)
        source = "canonical_indicator"

    return _evaluate_verification(db, rec, candidate_hash, current_user, source)


@router.post("/verify-file")
async def verify_uploaded_file(
    record_id: str = Form(...),
    file: UploadFile = File(...),
    current_user: User = Depends(require_roles([ROLE_SECURITY_ANALYST, ROLE_BANK_ADMIN, ROLE_AUDITOR, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Upload an off-chain report/evidence file (max 5 MB) to verify against an on-chain record."""
    rec = db.query(BlockchainRecord).filter(BlockchainRecord.id == record_id).first()
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Blockchain record not found")
    assert_bank_access(current_user, rec.bank_id)

    raw_bytes = await file.read()
    if len(raw_bytes) > 5 * 1024 * 1024:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="File exceeds 5 MB limit")

    candidate_hash = calculate_sha256(raw_bytes)
    return _evaluate_verification(db, rec, candidate_hash, current_user, f"uploaded_file:{file.filename}")


@router.get("/records", response_model=list[BlockchainRecordItem])
def list_blockchain_records(
    record_type: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(BlockchainRecord)
    if current_user.role != ROLE_PLATFORM_ADMIN:
        query = query.filter(BlockchainRecord.bank_id == current_user.bank_id)
    if record_type:
        query = query.filter(BlockchainRecord.record_type == record_type)
    return query.order_by(BlockchainRecord.anchored_at.desc()).limit(limit).all()


@router.get("/records/{record_id}", response_model=BlockchainRecordItem)
def get_blockchain_record(
    record_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rec = db.query(BlockchainRecord).filter(BlockchainRecord.id == record_id).first()
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Blockchain record not found")
    assert_bank_access(current_user, rec.bank_id)
    return rec
