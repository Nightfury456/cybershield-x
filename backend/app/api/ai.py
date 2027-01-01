from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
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
from app.models.entities import Incident, InvestigationReport, User
from app.rag.investigator import answer_analyst_question, generate_investigation_report
from app.rag.knowledge_index import list_knowledge_documents
from app.services.audit import record_audit_log

router = APIRouter(prefix="/api/ai", tags=["AI Investigation Assistant (RAG)"])


class InvestigateRequest(BaseModel):
    incident_id: str


class ChatRequest(BaseModel):
    incident_id: str
    question: str = Field(..., min_length=3, max_length=1000)


class ReportSummary(BaseModel):
    id: str
    bank_id: str
    incident_id: str
    title: str
    report_hash: str
    generation_mode: str
    created_at: datetime


class ReportDetail(ReportSummary):
    content: str
    structured_sections: dict[str, Any]
    storage_path: str | None = None
    retrieved_chunks: list[dict[str, Any]] = Field(default_factory=list)


@router.get("/knowledge-base")
def get_knowledge_base_summary(current_user: User = Depends(get_current_user)):
    """Expose indexed FAISS knowledge base documents and chunks for transparent UI inspection."""
    _ = current_user
    return list_knowledge_documents()


@router.post("/investigate", response_model=ReportDetail)
def investigate_incident(
    payload: InvestigateRequest,
    current_user: User = Depends(require_roles([ROLE_SECURITY_ANALYST, ROLE_BANK_ADMIN, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    """Generate and persist an evidence-grounded RAG investigation report with SHA-256 hash."""
    incident = db.query(Incident).filter(Incident.id == payload.incident_id).first()
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    assert_bank_access(current_user, incident.bank_id)

    report, retrieved = generate_investigation_report(db, incident, user_id=current_user.id)

    record_audit_log(
        db,
        action="ai.investigation_report_generated",
        bank_id=incident.bank_id,
        user_id=current_user.id,
        resource_type="investigation_report",
        resource_id=report.id,
        details={
            "incident_id": incident.id,
            "generation_mode": report.generation_mode,
            "report_hash": report.report_hash,
        },
    )

    return ReportDetail(
        id=report.id,
        bank_id=report.bank_id,
        incident_id=report.incident_id,
        title=report.title,
        report_hash=report.report_hash,
        generation_mode=report.generation_mode,
        created_at=report.created_at,
        content=report.content,
        structured_sections=report.structured_sections,
        storage_path=report.storage_path,
        retrieved_chunks=retrieved,
    )


@router.post("/chat")
def chat_with_assistant(
    payload: ChatRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Answer an analyst question strictly grounded in incident data and FAISS retrieval."""
    incident = db.query(Incident).filter(Incident.id == payload.incident_id).first()
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    assert_bank_access(current_user, incident.bank_id)

    return answer_analyst_question(db, incident, payload.question)


@router.get("/reports", response_model=list[ReportSummary])
def list_reports(
    incident_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(InvestigationReport)
    if current_user.role != ROLE_PLATFORM_ADMIN:
        query = query.filter(InvestigationReport.bank_id == current_user.bank_id)
    if incident_id:
        query = query.filter(InvestigationReport.incident_id == incident_id)

    reports = query.order_by(InvestigationReport.created_at.desc()).limit(limit).all()
    return [
        ReportSummary(
            id=r.id,
            bank_id=r.bank_id,
            incident_id=r.incident_id,
            title=r.title,
            report_hash=r.report_hash,
            generation_mode=r.generation_mode,
            created_at=r.created_at,
        )
        for r in reports
    ]


@router.get("/reports/{report_id}", response_model=ReportDetail)
def get_report(
    report_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = db.query(InvestigationReport).filter(InvestigationReport.id == report_id).first()
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation report not found")
    assert_bank_access(current_user, report.bank_id)

    return ReportDetail(
        id=report.id,
        bank_id=report.bank_id,
        incident_id=report.incident_id,
        title=report.title,
        report_hash=report.report_hash,
        generation_mode=report.generation_mode,
        created_at=report.created_at,
        content=report.content,
        structured_sections=report.structured_sections,
        storage_path=report.storage_path,
        retrieved_chunks=[],
    )
