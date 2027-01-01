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

## Threat Correlation & Incidents (Milestone 5)
- `GET /api/correlation/rules` — Inspect active correlation rule weights and default thresholds.
- `POST /api/correlation/run` — Run cross-layer correlation across suspicious bank events (`window_minutes`, `min_score_threshold`).
- `POST /api/correlation/simulate-chain` — Generate a 4-stage ML-scored attack chain and correlate it into an incident.
- `GET /api/incidents` — List bank-scoped correlated incidents (`severity`, `status`).
- `GET /api/incidents/{incident_id}` — Retrieve full ordered attack-chain timeline with link weights and epistemic notes.
- `PATCH /api/incidents/{incident_id}/status` — Update incident status (`open`, `investigating`, `resolved`, `false_positive`).

## AI Investigation Assistant (Milestone 6)
- `GET /api/ai/knowledge-base` — Return indexed FAISS knowledge base documents and chunk counts.
- `POST /api/ai/investigate` — Generate and persist an evidence-grounded investigation report with SHA-256 hash and retrieved FAISS chunks.
- `POST /api/ai/chat` — Ask incident-scoped questions grounded in observed database events and FAISS retrieval.
- `GET /api/ai/reports` & `GET /api/ai/reports/{report_id}` — List and retrieve bank-isolated investigation reports.

## Blockchain Evidence Integrity (Milestone 7)
- `GET /api/blockchain/status` — Return active EVM network mode, contract address, block height, and registered bank wallets.
- `POST /api/blockchain/register` — Calculate SHA-256 of an evidence report or indicator and anchor on `CyberShieldRegistry`.
- `POST /api/blockchain/verify` & `POST /api/blockchain/verify-file` — Verify stored content, edited text, or uploaded files (`VERIFIED` vs `INTEGRITY MISMATCH`).
- `GET /api/blockchain/records` & `GET /api/blockchain/records/{record_id}` — List and inspect bank-scoped blockchain anchor records.

## Collaborative Threat Intelligence (Milestone 8)
- `POST /api/intelligence/propose` & `POST /api/intelligence/extract-from-incident` — Propose sanitized STIX 2.1 indicators.
- `POST /api/intelligence/{indicator_id}/approve` — Bank Administrator approval gate.
- `POST /api/intelligence/share` — Anchor canonical STIX 2.1 SHA-256 on blockchain and distribute to peer banks.
- `GET /api/intelligence` & `GET /api/intelligence/received` — View local outbound indicators and verified incoming peer intelligence.
- `POST /api/intelligence/match` — Match verified, non-expired shared indicators against the caller bank's isolated telemetry.

## System & Research Evaluation (Milestones 9 & 10)
- `GET /api/system/status` — Safe runtime inspection (database engine, LLM mode, EVM status, ML models, FAISS counts).
- `GET /api/system/evaluation` — Retrieve recorded results for the 5 comparative experiments.
- `POST /api/system/evaluation/run` — Execute all 5 comparative experiments live and return updated metrics and latencies.

## Audit Trail
- `GET /api/audit` — Retrieve bank-scoped audit logs (`bank_admin`, `auditor`, `platform_admin`).
