from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.deps import ROLE_PLATFORM_ADMIN, assert_bank_access, get_current_user
from app.database.session import get_db
from app.models.entities import Transaction, User

router = APIRouter(prefix="/api/transactions", tags=["Transactions"])


class TransactionItem(BaseModel):
    id: str
    bank_id: str
    account_id: str
    counterparty_account: str
    amount: float
    tx_type: str
    location: str | None = None
    device_id: str | None = None
    is_simulated: bool
    occurred_at: datetime

    model_config = {"from_attributes": True}


@router.get("", response_model=list[TransactionItem])
def list_transactions(
    bank_id: str | None = None,
    tx_type: str | None = None,
    account_id: str | None = None,
    min_amount: float | None = Query(default=None, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List simulated bank transactions strictly scoped to the caller's bank tenant."""
    if bank_id:
        assert_bank_access(current_user, bank_id)
        target_bank_id = bank_id
    elif current_user.role != ROLE_PLATFORM_ADMIN:
        target_bank_id = current_user.bank_id
    else:
        target_bank_id = None

    query = db.query(Transaction)
    if target_bank_id:
        query = query.filter(Transaction.bank_id == target_bank_id)
    if tx_type:
        query = query.filter(Transaction.tx_type == tx_type)
    if account_id:
        query = query.filter(Transaction.account_id.ilike(f"%{account_id.strip()}%"))
    if min_amount is not None:
        query = query.filter(Transaction.amount >= min_amount)

    return (
        query.order_by(Transaction.occurred_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
