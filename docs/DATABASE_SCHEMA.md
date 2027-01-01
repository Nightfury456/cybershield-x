# Database Schema — CyberShield X

Managed with SQLAlchemy 2.0 (`backend/app/models/entities.py`) and Alembic (`backend/alembic/versions/0001_initial_schema.py`).

## Tables (12 Core Entities)
1. `banks` — Simulated banking tenants (`BANK_A`, `BANK_B`, `BANK_C`) and assigned wallet addresses.
2. `users` — Authenticated users scoped to `bank_id` (nullable only for `platform_admin`) and RBAC `role`.
3. `transactions` — Bank-isolated simulated financial transactions.
4. `security_events` — Normalized multi-layer telemetry (`phishing`, `transaction`, `network`, `auth`).
5. `detection_results` — ML model predictions, confidence, risk scores, and SHAP feature attributions.
6. `incidents` — Correlated security incidents with correlation scores and reasons.
7. `incident_events` — Ordered timeline mapping between `incidents` and `security_events`.
8. `investigation_reports` — AI-generated investigation reports, storage path, and SHA-256 `report_hash`.
9. `threat_indicators` — STIX 2.1-compatible threat indicators (`proposed` -> `approved` -> `shared`).
10. `shared_intelligence` — Cross-bank indicator distribution and local match counts.
11. `blockchain_records` — On-chain anchor references (`record_hash`, `transaction_hash`, `block_number`, `status`).
12. `audit_logs` — Application-level audit trail for logins, approvals, and verifications.
