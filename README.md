# CyberShield X

**CyberShield X: An AI-Powered Multi-Bank Collaborative Cyber Threat Detection and Investigation Framework with Blockchain-Based Evidence Integrity.**

> **Academic Notice:** CyberShield X is a controlled academic prototype simulating three independent banking tenants (`Bank A`, `Bank B`, `Bank C`). It uses synthetic and public academic datasets and never connects to real banking infrastructure or real customer data.

## Project Status
- **Milestone 1 (Complete):** Monorepo setup, PostgreSQL/SQLAlchemy 12-table schema + Alembic migrations, JWT authentication + RBAC, 3 simulated bank tenants, React dark SOC dashboard foundation, and Docker/cloud deployment configuration.
- **Milestone 2 (Complete):** Deterministic 3-bank synthetic data generator (`datasets/synthetic/`), `/api/events`, `/api/transactions`, `/api/events/simulate`, dashboard query filters, Security Events Explorer, and cross-bank isolation tests.
- **Milestone 3 (Complete):** Phishing URL feature extractor, Logistic Regression / Random Forest / XGBoost training & evaluation pipeline (`models/phishing_metrics.json`), `POST /api/detection/phishing`, `GET /api/detection/results`, and interactive Phishing Analysis & Threat Detection UI.
- **Milestone 4 (Complete):** Transaction & Network/API anomaly detection (`IsolationForest`, `RandomForest`, `XGBoost`), `/api/detection/transaction` & `/api/detection/network` APIs, unified event/detection storage, and Transaction & Network Monitoring UI.
- **Milestone 5 (Complete):** Configurable weighted Cross-Layer Threat Correlation Engine, 4-stage attack-chain simulator, visible rule-weight breakdown, and chronological Incident Investigation Timeline UI.
- **Milestone 6 (Complete):** Real SHAP feature attributions (`TreeExplainer`/`LinearExplainer`), FAISS vector index over `knowledge_base/`, evidence-grounded RAG Investigation Assistant & Report Generator (with offline mode), and visual RAG Assistant UI.
- **Milestone 7 (Complete):** `CyberShieldRegistry.sol` smart contract + Foundry tests, compiled ABI/bytecode, `Web3.py` integration (Anvil/Sepolia RPC + embedded `py-evm` fallback), SHA-256 anchoring, and interactive Tamper Detection UI.
- **Milestone 8 (Complete):** STIX 2.1 collaborative intelligence workflow (`Propose` -> `Approve` -> `Anchor & Share` -> `Verify & Local Match`) across Bank A, Bank B, and Bank C.

## Architecture Overview
- **Frontend:** React + TypeScript + Vite + Tailwind CSS + Recharts + Lucide Icons (`frontend/`)
- **Backend:** Python + FastAPI + SQLAlchemy 2.0 + Alembic (`backend/`)
- **Blockchain (Milestone 7):** Solidity + Foundry/Anvil (`blockchain/`)
- **AI / ML / RAG (Milestones 3–6):** Scikit-learn, XGBoost, SHAP, FAISS, Sentence Transformers (`datasets/`, `models/`, `knowledge_base/`)

## Quick Local Setup

### 1. Backend (FastAPI)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy ..\.env.example .env
alembic upgrade head
python -m app.database.seed
uvicorn app.main:app --reload --port 8000
```
API docs will be available at `http://localhost:8000/docs`.

### 2. Frontend (React + Vite)
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser.

### 3. Demo Accounts (Simulated Banks)
All demo accounts use password `DemoPassword123!` (for local/academic demo only):

| Bank | Role | Email |
| :--- | :--- | :--- |
| **Bank A** | Security Analyst | `analyst@banka.sim` |
| **Bank A** | Bank Administrator | `admin@banka.sim` |
| **Bank A** | Auditor | `auditor@banka.sim` |
| **Bank B** | Security Analyst | `analyst@bankb.sim` |
| **Bank B** | Bank Administrator | `admin@bankb.sim` |
| **Bank C** | Security Analyst | `analyst@bankc.sim` |
| **Platform** | Platform Administrator | `platform@cybershield.sim` |

## Running Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
