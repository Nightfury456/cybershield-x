from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.deps import (
    ROLE_AUDITOR,
    ROLE_BANK_ADMIN,
    ROLE_PLATFORM_ADMIN,
    require_roles,
)
from app.database.session import get_db
from app.models.entities import AuditLog, User
from app.schemas.common import AuditLogItem

router = APIRouter(prefix="/api/audit", tags=["Audit"])


@router.get("", response_model=list[AuditLogItem])
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(require_roles([ROLE_BANK_ADMIN, ROLE_AUDITOR, ROLE_PLATFORM_ADMIN])),
    db: Session = Depends(get_db),
):
    query = db.query(AuditLog).order_by(AuditLog.created_at.desc())
    if current_user.role != ROLE_PLATFORM_ADMIN:
        query = query.filter(AuditLog.bank_id == current_user.bank_id)
    return query.limit(limit).all()
