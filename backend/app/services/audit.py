from typing import Any

from sqlalchemy.orm import Session

from app.models.entities import AuditLog


def record_audit_log(
    db: Session,
    *,
    action: str,
    bank_id: str | None = None,
    user_id: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Persist an application audit trail entry."""
    entry = AuditLog(
        bank_id=bank_id,
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details or {},
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
