# System Architecture — CyberShield X

## Overview
CyberShield X is a multi-tenant AI-powered cybersecurity platform simulating three independent banks (`Bank A`, `Bank B`, `Bank C`) with backend-enforced tenant isolation and a shared local/testnet EVM verification layer.

## Layers
1. **Presentation Layer (`frontend/`):** React + TypeScript + Vite + Tailwind CSS + Recharts dark SOC dashboard. Reads `VITE_API_BASE_URL` for local or cloud deployment.
2. **Application & API Layer (`backend/app/api/`):** FastAPI REST API with JWT authentication (`access` + `refresh`), role-based access control (`bank_admin`, `security_analyst`, `auditor`, `platform_admin`), and strict `bank_id` tenant scoping.
3. **Persistence Layer (`backend/app/models/`, `backend/alembic/`):** PostgreSQL 16 (with SQLite dev fallback via `DATABASE_URL`) managing 12 tables.
4. **AI & Analytics Modules (Milestones 3–6):** Phishing detection, transaction anomaly detection, network/API anomaly detection, weighted cross-layer correlation, SHAP explainability, and FAISS RAG assistant.
5. **Blockchain & Intelligence Layer (Milestones 7–8):** Solidity evidence registry (`blockchain/`) and STIX 2.1 cross-bank indicator sharing.
