# Setup Guide — CyberShield X

## Prerequisites
- **Python 3.11+** (verified on Python 3.13.17)
- **Node.js 20+** & **npm** (verified on Node v22.19.0)
- **Git**
- Optional: **Docker Desktop**, **PostgreSQL 16**, **Foundry (`forge` / `anvil`)**, or an LLM API key.

## 1. Environment Configuration
From the repository root:
```powershell
copy .env.example .env
```
By default, `.env` uses `DATABASE_URL=sqlite:///./storage/cybershield_dev.db` and `LLM_PROVIDER=mock` so the entire platform runs offline at zero cost. To use PostgreSQL or an external EVM RPC (`Anvil` / `Sepolia`), update `DATABASE_URL` and `BLOCKCHAIN_RPC_URL` in `.env`.

## 2. Backend Setup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\python.exe -m app.database.seed
.\.venv\Scripts\python.exe -m app.ml.train_phishing
.\.venv\Scripts\python.exe -m app.ml.train_transaction
.\.venv\Scripts\python.exe -m app.ml.train_network
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

## 3. Frontend Setup
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

## 4. Optional Real Public Datasets
To train on real datasets instead of the synthetic demo corpora:
- Phishing URLs (PhishTank / URLhaus CSV): `.\.venv\Scripts\python.exe -m app.ml.train_phishing --csv ..\datasets\raw\phishtank.csv`
- Transactions (PaySim CSV): `.\.venv\Scripts\python.exe -m app.ml.train_transaction --csv ..\datasets\raw\paysim.csv`
- Network/API (CIC-IDS2017 CSV): `.\.venv\Scripts\python.exe -m app.ml.train_network --csv ..\datasets\raw\cicids2017.csv`
