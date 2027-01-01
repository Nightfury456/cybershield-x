# API Documentation — CyberShield X

Interactive OpenAPI/Swagger docs are served at `/docs` when running the FastAPI backend.

## Authentication
- `POST /api/auth/login` — Authenticate with email/password, returns `access_token`, `refresh_token`, and `user`.
- `POST /api/auth/refresh` — Rotate JWT access & refresh tokens.
- `GET /api/auth/me` — Retrieve authenticated user profile and bank tenant.

## Banks & Dashboard
- `GET /api/banks` — List visible bank tenants (`bank_id` scoped for bank users; all banks for `platform_admin`).
- `GET /api/banks/{bank_id}` — Get bank tenant summary.
- `GET /api/banks/{bank_id}/users` — List bank users (`bank_admin` / `platform_admin` only).
- `GET /api/banks/{bank_id}/dashboard` — Bank-scoped KPIs, charts, and recent events. Supports query filters: `category`, `severity`, `incident_status`, `date_from`, `date_to`.

## Security Events & Transactions (Milestone 2)
- `GET /api/events` — List bank-scoped security events (`event_type`, `risk_level`, `prediction`, `search`, `date_from`, `date_to`, `limit`, `offset`).
- `GET /api/events/{event_id}` — Get single event details + raw features (tenant-isolated).
- `POST /api/events/simulate` — Trigger a clearly labelled simulated event (`security_analyst`, `bank_admin`, `platform_admin`).
- `GET /api/transactions` — List bank-scoped simulated transactions (`tx_type`, `account_id`, `min_amount`, `limit`, `offset`).

## Threat Detection (Milestones 3 & 4)
- `POST /api/detection/phishing` — Extract URL features, run trained phishing model inference, return risk score & top contributing features, and optionally persist event + detection result.
- `POST /api/detection/transaction` — Score financial transactions for anomalies (`IsolationForest` + `RandomForest`/`XGBoost`) and optionally persist transaction + event + detection result.
- `POST /api/detection/network` — Score network/API flows with attack category classification and optionally persist event + detection result.
- `GET /api/detection/results` — List bank-scoped ML detection results (`prediction`, `risk_level`, `model_name`).
- `GET /api/detection/models/phishing/metrics` — Phishing URL benchmark metrics.
- `GET /api/detection/models/transaction/metrics` — Transaction anomaly benchmark metrics.
- `GET /api/detection/models/network/metrics` — Network/API anomaly benchmark metrics.

## Audit Trail
- `GET /api/audit` — Retrieve bank-scoped audit logs (`bank_admin`, `auditor`, `platform_admin`).
