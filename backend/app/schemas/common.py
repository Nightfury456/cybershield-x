from datetime import datetime
from typing import Any

from pydantic import BaseModel, EmailStr


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class BankSummary(BaseModel):
    id: str
    code: str
    name: str
    wallet_address: str
    status: str
    description: str | None = None

    model_config = {"from_attributes": True}


class UserProfile(BaseModel):
    id: str
    email: EmailStr
    full_name: str
    role: str
    bank_id: str | None = None
    bank: BankSummary | None = None
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: UserProfile


class CategoryCount(BaseModel):
    category: str
    count: int


class SeverityCount(BaseModel):
    severity: str
    count: int


class RecentEventItem(BaseModel):
    id: str
    event_type: str
    source: str
    account_id: str | None = None
    ip_address: str | None = None
    risk_level: str | None = None
    risk_score: float | None = None
    is_simulated: bool
    occurred_at: datetime


class RecentVerificationItem(BaseModel):
    id: str
    record_type: str
    record_hash: str
    transaction_hash: str
    status: str
    anchored_at: datetime


class DashboardMetrics(BaseModel):
    bank: BankSummary
    total_security_events: int
    total_alerts: int
    critical_alerts: int
    active_incidents: int
    resolved_incidents: int
    shared_indicators: int
    participating_banks: int
    threat_distribution: list[CategoryCount]
    severity_distribution: list[SeverityCount]
    recent_events: list[RecentEventItem]
    recent_verifications: list[RecentVerificationItem]
    is_simulated_environment: bool = True


class AuditLogItem(BaseModel):
    id: str
    bank_id: str | None = None
    user_id: str | None = None
    action: str
    resource_type: str | None = None
    resource_id: str | None = None
    details: dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}
