# Testing Guide — CyberShield X

## Automated Backend Suite (`pytest`)
Run all milestone and end-to-end tests from `backend/`:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### Test Coverage by Milestone
- `tests/test_milestone1.py`: Health check, JWT login/refresh/`/me`, bank-level tenant isolation, RBAC enforcement.
- `tests/test_milestone2.py`: Deterministic synthetic telemetry generator, `/api/events` & `/api/transactions` tenant isolation, dashboard filters, `/api/events/simulate` RBAC.
- `tests/test_milestone3.py`: URL lexical feature extraction, Logistic Regression / Random Forest / XGBoost phishing pipeline, `/api/detection/phishing` persistence & isolation.
- `tests/test_milestone4.py`: PaySim-compatible transaction anomaly & CIC-IDS2017/API network anomaly training, inference, and isolation.
- `tests/test_milestone5.py`: Configurable correlation rule weights, 4-stage attack-chain simulation, deduplication, status workflow, and isolation.
- `tests/test_milestone6.py`: FAISS index build & retrieval, real `SHAP` feature attributions, evidence-grounded RAG investigation reports, analyst Q&A, and cross-bank report isolation.
- `tests/test_milestone7.py`: Smart contract anchoring, Auditor vs Analyst RBAC, `VERIFIED` vs 1-character `INTEGRITY MISMATCH` tamper checks, uploaded file verification, and isolation.
- `tests/test_milestone8.py`: STIX 2.1 validation & canonical SHA-256 hashing, Analyst propose vs Bank Admin approve gate, cross-bank distribution, Bank B local match vs Bank C clean check.
- `tests/test_milestone9_10_e2e.py`: Full 3-bank end-to-end demonstration flow + 5-experiment evaluation runner.

## Frontend Build & Type Check
```powershell
cd frontend
npm run build
```

## Solidity Foundry Tests (Optional when `forge` is installed)
```powershell
cd blockchain
forge test -vv
```
