# CyberShield X

**CyberShield X: An AI-Powered Multi-Bank Collaborative Cyber Threat Detection and Investigation Framework with Blockchain-Based Evidence Integrity.**

> **Academic Notice:** CyberShield X is a controlled academic prototype simulating three independent banking tenants (`Bank A`, `Bank B`, `Bank C`). It uses synthetic and public academic datasets and never connects to real banking infrastructure or real customer data.

## Project Status — All 10 Milestones Complete
- **Milestone 1:** Monorepo setup, 12-table PostgreSQL/SQLAlchemy schema + Alembic migrations, JWT authentication + RBAC, 3 simulated bank tenants, React dark SOC dashboard, and Docker/cloud configs.
- **Milestone 2:** Deterministic 3-bank synthetic data generator (`datasets/synthetic/`), `/api/events`, `/api/transactions`, `/api/events/simulate`, dashboard filters, and cross-bank isolation tests.
- **Milestone 3:** Phishing URL feature extractor, Logistic Regression / Random Forest / XGBoost pipeline, `POST /api/detection/phishing`, and Phishing Analysis UI.
- **Milestone 4:** PaySim-compatible Transaction & CIC-IDS2017/API Network anomaly detection (`IsolationForest`, `RandomForest`, `XGBoost`), `/api/detection/transaction` & `/api/detection/network`, and monitoring UI.
- **Milestone 5:** Configurable weighted Cross-Layer Threat Correlation Engine, 4-stage attack-chain simulator, visible rule weights, and Incident Investigation Timeline UI.
- **Milestone 6:** Real `SHAP` attributions (`TreeExplainer`/`LinearExplainer`), FAISS vector index over `knowledge_base/`, evidence-grounded RAG Investigation Assistant & Report Generator (with offline mode), and visual RAG UI.
- **Milestone 7:** `CyberShieldRegistry.sol` smart contract + Foundry suite, compiled ABI/bytecode, `Web3.py` client (Anvil/Sepolia RPC + local EVM fallback), SHA-256 anchoring, and interactive Tamper Detection UI.
- **Milestone 8:** STIX 2.1 collaborative intelligence workflow (`Propose` -> `Approve` -> `Anchor & Share` -> `Verify & Local Match`) across Bank A, Bank B, and Bank C.
- **Milestones 9 & 10:** System Settings & 5-Pillar Live Viva Guide, 5-Experiment Comparative Research Evaluation UI & API, full 3-bank E2E tests (`22 passed`), and complete 10-file documentation in `docs/`.

## Quick Local Setup
See [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md) for full setup instructions, [docs/TESTING_GUIDE.md](docs/TESTING_GUIDE.md) for tests, and [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md) to publish live on Vercel + Hugging Face Spaces / Render + Neon Postgres at \$0.

### Start Backend
```powershell
cd backend
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\python.exe -m app.database.seed
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

### Start Frontend
```powershell
cd frontend
npm run dev
```
Open `http://localhost:5173`.

## Demo Accounts (Simulated Banks)
All demo accounts use password `DemoPassword123!` (local academic demo only):

| Bank | Role | Email |
| :--- | :--- | :--- |
| **Bank A** | Security Analyst | `analyst@banka.sim` |
| **Bank A** | Bank Administrator | `admin@banka.sim` |
| **Bank A** | Auditor | `auditor@banka.sim` |
| **Bank B** | Security Analyst | `analyst@bankb.sim` |
| **Bank B** | Bank Administrator | `admin@bankb.sim` |
| **Bank C** | Security Analyst | `analyst@bankc.sim` |
| **Platform** | Platform Administrator | `platform@cybershield.sim` |

## Limitations
- Uses synthetic demo corpora by default until real PhishTank / PaySim / CIC-IDS2017 CSVs are supplied via `--csv`.
- Federated learning and zero-knowledge proofs are intentionally deferred as future research extensions.
- Correlation scores and ML anomaly flags require human analyst verification before confirming fraud or attacker attribution.
