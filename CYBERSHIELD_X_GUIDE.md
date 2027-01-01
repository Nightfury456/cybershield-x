# CyberShield X — Complete End-to-End Project Guide

> **Full Title:** *CyberShield X: An AI-Powered Multi-Bank Collaborative Cyber Threat Detection and Investigation Framework with Blockchain-Based Evidence Integrity*

This document explains **everything** about what we are building, how it will look, how every feature works end to end, where the datasets come from, how we integrate AI + Blockchain, and how we will run the entire system at **zero cost ($0 / ₹0)**.

---

## 1. The Big Picture: What Are We Building?

### Website or App?
We are building a **full-stack Web Application (Website)** — **not** a mobile app or desktop `.exe` software.
- **Why a Website?** Real banking Security Operations Centers (SOCs) run in web browsers (like Splunk, IBM QRadar, or Microsoft Sentinel). A browser-based dashboard works on any laptop, needs zero installation for viewers, and lets you open **Bank A** in one browser tab/window and **Bank B** in an incognito window side-by-side during your project demo.
- **How you open it:** On your own computer in any browser (Chrome/Edge) at `http://localhost:5173`, talking to our Python backend at `http://localhost:8000` and our local blockchain node at `http://127.0.0.1:8545`.

### How Do "3 Banks" Work Without 3 Separate Servers?
We simulate **three independent banks (`Bank A`, `Bank B`, and `Bank C`)** inside one multi-tenant application:
- Every database row (transactions, login events, network logs, alerts, incidents, reports) carries a `bank_id`.
- **Strict Tenant Isolation:** When a **Bank A** analyst logs in, the backend strictly filters all queries to `Bank A`. They **cannot** view Bank B's or Bank C's private transactions or logs.
- **The Only Bridge Between Banks:** Approved **STIX 2.1 threat indicators** (e.g., a malicious URL or attacker IP — **never** customer names, balances, or private logs) and **cryptographic hashes** anchored on the shared blockchain.

### Live Data vs. Simulated Data (How Will Data Flow?)
Because real banks cannot share confidential customer logs with academic projects, **we never connect to real banking infrastructure or real customer accounts**. Instead, we combine **three realistic data modes**:
1. **Pre-Seeded Historical Data (Ready on Startup):** Each of the 3 banks starts with reproducible normal + suspicious transactions, logins, emails/URLs, and API logs so every chart and table looks realistic the moment you log in.
2. **Live Attack Simulator (Real-Time Demo Mode):** A built-in simulator / "Trigger Scenario" control streams events into the backend API in real time (e.g., Phishing email -> Unusual login -> API burst -> High-value transfer). You watch the AI models score each event, the correlation engine link them into an incident, and alerts appear live in the dashboard.
3. **Interactive Manual Testing:** Analysts can paste any URL, transaction payload, or network log directly into the UI to test the trained ML models live and see instant predictions + SHAP explanations.

---

## 2. How the UI Will Look (Page-by-Page Walkthrough)

The frontend is built with **React + TypeScript + Vite + Tailwind CSS + Recharts + Lucide Icons**, styled as a **dark-mode enterprise SOC dashboard** (deep slate/charcoal background, crisp monospace IDs and hashes, color-coded severity badges: `Low` blue, `Medium` amber, `High` orange, `Critical` red).

### Navigation & All 14 Pages

| Page | Who Uses It | What You See & Do |
| :--- | :--- | :--- |
| **1. Login** | All users | Email + password login (with quick-fill demo account switcher for Bank A, Bank B, Bank C and roles: Admin, Analyst, Auditor). |
| **2. Overview Dashboard** | All bank users | Top KPI cards (Total Events, Alerts, Critical Alerts, Active/Resolved Incidents, Shared Indicators, Participating Banks), threat category charts, severity breakdown, bank-scoped activity timeline, recent blockchain verification badges, and backend filters (date, category, severity, status). |
| **3. Bank Management** | Bank Admin / Platform Admin | View Bank A/B/C profile, assigned blockchain wallet address, and manage users & roles inside your bank. |
| **4. Threat Detection** | Analyst | Unified detection hub summarizing all 3 AI engines and recent flagged events. |
| **5. Phishing Analysis** | Analyst | Paste a URL (or email text) -> get `Benign` / `Phishing` classification, confidence %, risk score (0–100), and a **SHAP bar chart** showing which features triggered the score (e.g. URL length, no HTTPS, `@` symbol, suspicious keywords). |
| **6. Transaction Monitoring** | Analyst | Browse bank-local transactions, filter suspicious ones, test custom transactions, inspect anomaly score + SHAP reasons (e.g., amount far above baseline, rapid balance drain, unfamiliar beneficiary). |
| **7. Network Monitoring** | Analyst | View API & network flow logs (request bursts, failed logins, sensitive endpoint hits, unusual IPs) with ML classification and risk scores. |
| **8. Security Incidents** | Analyst | Table of correlated multi-layer incidents (`Open`, `Investigating`, `Resolved`) with correlation scores and severity badges. |
| **9. Incident Investigation** | Analyst | **Deep-dive workspace** for one incident: chronological timeline showing how `Phishing -> Login -> API -> Transaction` connected, exact correlation weights (same IP, same account, time window), and status controls. |
| **10. AI Investigation Assistant** | Analyst | Chat panel + **"Generate Investigation Report"** button. Uses RAG (MITRE ATT&CK, OWASP, NIST, CERT-In) to answer questions ("Why is this high risk?", "Has this IP hit another bank?") and output structured reports separating **observed facts** from **hypotheses**. |
| **11. Threat Intelligence Sharing** | Analyst & Admin | View candidate indicators extracted from incidents. Analysts **Propose** indicators; Bank Admins **Approve & Share**; receiving banks (Bank B/C) view incoming STIX 2.1 records and trigger **Local Match** checks against their own logs. |
| **12. Blockchain Verification** | Analyst & Auditor | Anchor investigation report hashes or shared intelligence hashes onto the blockchain. Includes a **Tamper Test Tool**: upload/edit a report file and click **Verify** to see `VERIFIED` (hash matches chain) or `INTEGRITY MISMATCH` (tampered). |
| **13. Audit Trail** | Admin & Auditor | Chronological record of who logged in, generated reports, approved intelligence sharing, or verified hashes. |
| **14. System Settings** | Admin | Toggle AI assistant mode (LLM API / Local / Offline Mock), adjust correlation time windows/weights, and trigger/reset synthetic demo scenarios. |

---

## 3. Datasets: Where We Get Them & What They Look Like

All datasets are **free and publicly available**. We keep raw downloaded CSVs in `datasets/raw/` (ignored by Git so the repo stays lightweight) and save clean processed splits in `datasets/processed/`.

### A. Phishing Detection Dataset
- **Where to get it (Free):**
  1. **PhishTank** (`phishtank.org`) — free community-verified phishing URL feed (CSV/JSON).
  2. **URLhaus** (`urlhaus.abuse.ch`) — free malicious URL feed by abuse.ch.
  3. **Tranco List** (`tranco-list.eu`) or Kaggle Phishing URL datasets — clean legitimate URLs for the benign class.
  4. *(Phase 2 extension for email body text)* **SpamAssassin Public Corpus** or Kaggle Phishing Email dataset.
- **What the raw data looks like:**
  ```text
  url: "http://hdfc-kyc-verify-account.xyz/login?ref=8821"
  label: 1 (phishing)
  ```
- **How our feature extractor transforms it for ML:**
  `url_length=49`, `domain_length=27`, `num_dots=2`, `num_hyphens=3`, `has_ip_address=0`, `uses_https=0`, `query_param_count=1`, `suspicious_keyword_count=3` (`kyc`, `verify`, `login`), `special_char_ratio=0.18`.

### B. Financial Transaction Anomaly Dataset
- **Where to get it (Free):**
  - **PaySim** on Kaggle (`ealaxi/paysim1`) — standard academic synthetic financial dataset simulating mobile/bank transfers (~6.3M rows; we sample a fast, balanced subset like 100,000 rows locally).
- **What a PaySim row looks like:**
  ```text
  step=245, type=TRANSFER, amount=450000.00,
  nameOrig=C1231006815, oldbalanceOrg=450000.00, newbalanceOrg=0.00,
  nameDest=C1666544295, oldbalanceDest=0.00, newbalanceDest=0.00,
  isFraud=1
  ```
- **How we adapt it for CyberShield X:**
  We compute derived features (`balance_drain_ratio`, `amount_vs_sender_avg`, `dest_balance_mismatch`, `tx_velocity`) and pair it with our **3-Bank Synthetic Banking Generator** (`datasets/synthetic/`) so transactions include `bank_id`, `account_id`, `device_id`, `location`, and `beneficiary_is_new` needed for cross-layer correlation.

### C. Network & Banking API Anomaly Dataset
- **Where to get it (Free):**
  - **CIC-IDS2017** (Canadian Institute for Cybersecurity / Kaggle mirror) — realistic labeled network traffic flows (`BENIGN`, `Brute Force`, `DDoS`, `PortScan`, `Web Attack`).
- **What a CIC-IDS2017 row looks like:**
  Flow duration, total forward/backward packets, packet length mean/std, SYN/ACK flag counts, flow bytes/sec, and attack label.
- **Supplemented with Synthetic Banking API Logs:**
  Because CIC-IDS2017 doesn't have banking API endpoints like `/api/transfer` or `/api/otp/verify`, we also generate synthetic API logs (`ip_address`, `account_id`, `endpoint`, `requests_per_minute`, `failed_auth_count`, `http_4xx_ratio`, `user_agent`).

### D. Knowledge Base for the RAG Assistant
- **Where to get it (Free):**
  - **MITRE ATT&CK** (Enterprise techniques like Phishing `T1566`, Valid Accounts `T1078`, Brute Force `T1110`, Exfiltration).
  - **OWASP API Security Top 10** (e.g., Broken Object Level Authorization, Unrestricted Access to Sensitive Business Flows).
  - **NIST SP 800-61** (Computer Security Incident Handling Guide).
  - **CERT-In** public advisory summaries & banking cybersecurity best practices.
- Stored as clean Markdown/JSON documents inside `knowledge_base/` and indexed into a local **FAISS** vector database.

> **Transparency Rule:** If you run the project before downloading the large Kaggle datasets, our `datasets/synthetic/` seed script generates a complete, clearly labelled **simulated demo dataset** so every dashboard page, correlation chain, and sharing workflow works immediately — and we never mislabel synthetic metrics as real dataset benchmarks.

---

## 4. Zero-Cost Architecture: How Everything Runs for $0 / ₹0

You do **not** need paid cloud servers, paid GPUs, paid LLM subscriptions, or real cryptocurrency.

| Layer | Paid Way (We Avoid) | Our $0 / ₹0 Solution |
| :--- | :--- | :--- |
| **Hosting** | AWS EC2 / RDS (\$50+/mo) | Runs locally on your laptop (`localhost` / `Docker Compose`). |
| **Database** | Managed Cloud Postgres | **PostgreSQL** locally (or zero-setup **SQLite** dev file fallback). |
| **ML & Embeddings** | Paid GPU instances / OpenAI Embeddings | `scikit-learn`, `xgboost`, `shap`, `faiss-cpu`, and `sentence-transformers` (`all-MiniLM-L6-v2`) run **100% locally on CPU** for free. |
| **LLM (GenAI)** | Paid OpenAI GPT-4 API | **3 Free Options:** (1) **Ollama** running a local open-source model (`Llama 3.2` / `Qwen 2.5`) on your laptop, OR (2) **Google Gemini / Groq Free Tier** API key, OR (3) **Built-in Offline Evidence-Grounded Mode** (assembles FAISS + SHAP + timeline into a structured report with zero API key). |
| **Blockchain** | Ethereum Mainnet (real ETH gas fees) | **Local EVM Node (`Anvil` or `Hardhat`)** running at `127.0.0.1:8545`. Gives 10 free wallets with 10,000 test ETH each, instant blocks, real Solidity execution, and zero cost forever. |

---

## 5. End-to-End Integration: How Every Module Works Together

Let's trace **one real scenario** from start to finish across all 6 modules:

### Step 1: Multi-Layer AI Detection (Module 1) + SHAP (XAI)
1. An attacker targets **Bank A**. Three events occur over 15 minutes:
   - **Event 1 (Phishing):** Employee/customer receives email with URL `http://banka-secure-verify.xyz/auth`. The **Phishing XGBoost model** scores it `0.94` (`Critical`) and **SHAP** outputs top contributors (`uses_https=0`, `suspicious_keywords=3`, `domain_entropy=high`).
   - **Event 2 (Network/API):** 10 minutes later, IP `203.0.113.45` makes 42 failed/unusual API requests to `/api/auth/login` and `/api/beneficiary/add` for `account_id = A_1042`. The **Network/API model** flags it (`risk_score = 86`).
   - **Event 3 (Transaction):** 4 minutes later, `A_1042` initiates a `₹4,80,000` transfer to a brand-new beneficiary from that same IP/session. The **Transaction Isolation Forest / XGBoost model** flags it (`risk_score = 91`) because the amount is `12x` above `A_1042`'s baseline and drains 95% of balance.
2. Each prediction is saved to `detection_results` linked to `security_events` (all scoped to `bank_id = BANK_A`).

### Step 2: Cross-Layer Threat Correlation Engine (Module 2)
Instead of leaving 3 disconnected alerts, the **Correlation Engine** scans recent flagged events inside `Bank A` within a configurable time window (e.g., 30 minutes) and scores shared attributes:
- Same `account_id` (`A_1042`) -> `+40` weight
- Same `ip_address` (`203.0.113.45`) -> `+30` weight
- Temporal proximity (< 20 mins) -> `+20` weight
- Phishing -> Auth/API -> High-value Transaction sequence -> `+15` sequence bonus
- Total correlation score crosses threshold -> creates **1 unified Incident** (`INC-A-001`) with an ordered `incident_events` timeline and explicit correlation reasons.
- *Important:* Correlation indicates a **suspected coordinated sequence**, not automatic legal proof.

### Step 3: RAG-Powered GenAI Investigation Assistant (Module 3)
An analyst opens `INC-A-001` and clicks **Generate Investigation Report** (or asks questions in chat):
1. **Context Builder** gathers the exact events, timestamps, SHAP feature explanations, and correlation weights from PostgreSQL.
2. **Retriever (FAISS)** fetches matching chunks from `knowledge_base/` (e.g., MITRE `T1566` Phishing, `T1078` Valid Accounts, OWASP API2 Broken Authentication, CERT-In guidelines).
3. **LLM (or Offline Grounded Mode)** produces a structured report containing:
   - Executive Summary & Timeline
   - Observed Evidence (citing exact event IDs & SHAP scores — never inventing IPs or accounts)
   - Mapped Attack Techniques (with RAG citations)
   - Hypotheses vs. Confirmed Facts
   - Recommended Next Steps & Mitigations
4. The backend saves the report file in `storage/reports/` and computes its **SHA-256 hash** (e.g., `a83f9c...d712`).

### Step 4: Blockchain Evidence Integrity (Module 4)
How does Blockchain integrate without storing sensitive data on-chain?
- **Off-chain (`PostgreSQL` + `storage/`):** Full report text, customer account IDs, transaction amounts, raw logs.
- **On-chain (`CyberShieldRegistry.sol` on local Anvil EVM):**
  - Only **bank wallet registration**, **record ID**, **SHA-256 hash**, **record type** (`EVIDENCE_REPORT` or `STIX_INTEL`), **submitting bank wallet**, and **block timestamp**.
- **Backend Integration (`Web3.py`):**
  1. When Bank A anchors `INC-A-001`'s report, FastAPI signs a transaction using Bank A's local dev wallet (private key stored safely in `.env`, **never** in React frontend) and calls `registerRecord(recordId, sha256Hash, RecordType.EVIDENCE_REPORT)`.
  2. The smart contract stores the hash immutably and emits a `RecordAnchored` event.
  3. **Tamper Demonstration:** If anyone edits even 1 word in `storage/reports/INC-A-001.json` (or uploads a modified PDF in the UI), the backend recalculates the SHA-256 hash, compares it with `verifyRecord(recordId, currentHash)` on the smart contract, and immediately flags **`INTEGRITY MISMATCH`**.
  4. Records are **never overwritten** — updates append a new versioned hash.

### Step 5: Collaborative Multi-Bank Intelligence Sharing (Module 5)
Now Bank A protects Bank B and Bank C without exposing Bank A's customers:
1. **Propose:** Bank A's analyst selects the malicious URL (`banka-secure-verify.xyz`) and attacker IP (`203.0.113.45`) and clicks **Propose for Sharing**.
2. **Canonical STIX 2.1 Format:** Backend builds a validated STIX 2.1 indicator JSON (`type: "indicator"`, `spec_version: "2.1"`, `pattern`, `confidence`, `valid_until`, `source_bank: "BANK_A"`).
3. **Approve & Anchor:** Bank A's **Administrator** approves sharing -> backend hashes the canonical STIX payload -> anchors that hash on the blockchain -> marks it `shared`.
4. **Distribute & Local Match:**
   - **Bank B** and **Bank C** see the new shared indicator in their **Threat Intelligence Sharing** inbox and verify its hash against the blockchain (`INTEGRITY VERIFIED`).
   - **Bank B** runs **Local Match** against its own isolated `security_events` -> discovers `203.0.113.45` also probed Bank B's login API! Bank B immediately raises a local early-warning alert.
   - **Bank C** runs **Local Match** -> finds `0` matches, confirming its environment has not seen that indicator yet.

---

## 6. How We Will Build It (Step-by-Step)

Rather than generating disconnected files all at once, we build and test in **10 incremental milestones**:

1. **Milestone 1 — Core Foundation:** Monorepo setup, FastAPI + SQLAlchemy + Alembic, 12 database tables, JWT auth + RBAC + 3 simulated banks (`Bank A`, `Bank B`, `Bank C`), dark React SOC layout.
2. **Milestone 2 — Synthetic Banking Data & Tenant Isolation:** Reproducible 3-bank synthetic data seeder, live backend-fed Overview Dashboard, automated tests proving Bank A cannot read Bank B/C private records.
3. **Milestone 3 — Phishing Detection:** URL feature extractor + Logistic Regression / Random Forest / XGBoost training script, saved model, `/api/detection/phishing` API, Phishing Analysis UI.
4. **Milestone 4 — Transaction & Network/API Detection:** PaySim + synthetic transaction anomaly model, CIC-IDS2017 + synthetic API anomaly model, Transaction & Network Monitoring UI.
5. **Milestone 5 — Threat Correlation Engine:** Weighted rule-based cross-layer correlator, incident timeline builder, Security Incidents & Investigation UI.
6. **Milestone 6 — SHAP + RAG Investigation Assistant:** Real SHAP feature explanations, FAISS index over MITRE/OWASP/NIST/CERT-In, RAG report generator + chat + offline mock mode.
7. **Milestone 7 — Blockchain Evidence Integrity:** `CyberShieldRegistry.sol`, Foundry/Anvil (or Hardhat) local EVM setup, Web3.py integration, SHA-256 tamper verification UI.
8. **Milestone 8 — Collaborative Intelligence Network:** STIX 2.1 validation, propose/approve workflow, blockchain provenance, Bank B/C local matching alerts.
9. **Milestone 9 — Full Integration & E2E Demo:** All 14 pages polished, live attack simulator, Audit Trail, end-to-end automated tests for the full 3-bank scenario.
10. **Milestone 10 — Evaluation & Documentation:** Run all 5 comparative experiments, record genuine metrics, and complete all 10 markdown docs in `docs/` and `README.md`.

---

## 7. What We Need Installed on Your Machine

Already installed:
- `Python 3.13.17`
- `Node.js v22.19.0` & `npm 11.6.0`
- `Git 2.51.0`

Optional/Needed as we progress:
- **Now (Milestones 1–6):** Nothing extra required to start! Python virtual environment (`backend/.venv`) + SQLite dev database fallback + Node/Vite work immediately. (Installing **Docker Desktop** or **PostgreSQL** later lets you run full PostgreSQL with one command.)
- **Before Milestone 7 (Blockchain):** Install **Foundry** (`foundryup` for `forge` & `anvil`) — or use **Hardhat** via Node.js as a zero-install-friction local EVM alternative.
- **Before Milestone 6 (GenAI, optional):** Either a free **Gemini / Groq API key** in `.env`, **Ollama** locally, or use the built-in **offline grounded mock mode**.

---

## 8. Making It Live on the Internet (Working Public Link at $0) & GitHub Workflow

Because you want CyberShield X to become a **real live website accessible from any system via a working URL**, we will build it **cloud-deployment-ready from Milestone 1**, with regular **Git milestone tracking** so pushing to GitHub deploys cleanly.

### A. Zero-Cost Live Deployment Architecture (When You Go Live)
To avoid hardcoded `localhost` bugs later, every URL, database connection, CORS origin, and blockchain RPC is controlled strictly via environment variables:

| Component | Local Development | Live Public Website ($0 Free Tier) |
| :--- | :--- | :--- |
| **Frontend Website** | `http://localhost:5173` (Vite) | **Vercel** or **Netlify** (free tier, auto-deploys from GitHub `main`, gives a public `https://...` URL) |
| **Backend + AI API** | `http://localhost:8000` (FastAPI) | **Hugging Face Spaces (Docker SDK — 16 GB RAM free, great for ML/FAISS)** or **Render** (free web service via `backend/Dockerfile`) |
| **PostgreSQL Database** | Local Postgres or SQLite dev fallback | **Neon** (`neon.tech`) or **Supabase** (free hosted PostgreSQL, persistent across restarts) |
| **Blockchain Network** | Local `Anvil` / `Hardhat` (`127.0.0.1:8545`) | **Ethereum Sepolia** or **Polygon Amoy Testnet** (free faucet test tokens, real public block explorer links!) |
| **GenAI Assistant** | Offline mock mode / Ollama | **Gemini / Groq Free Tier API key** in backend secrets (with automatic offline fallback if unset) |

### B. Engineering Rules Baked In From Day 1
- **No hardcoded `localhost`:** Frontend reads `VITE_API_BASE_URL`; backend reads `CORS_ORIGINS`, `DATABASE_URL`, `BLOCKCHAIN_RPC_URL`, and `JWT_SECRET_KEY` from environment variables.
- **Deployment Config Included:** We will include `frontend/vercel.json` (for SPA routing), `backend/Dockerfile`, `docker-compose.yml`, `.env.example`, and a step-by-step `docs/DEPLOYMENT_GUIDE.md`.
- **Clean Repo Hygiene:** `.gitignore` excludes `.venv/`, `node_modules/`, `.env`, `datasets/raw/`, `storage/`, and `*.db` files so secrets and multi-gigabyte raw CSVs are never committed to GitHub.

### C. Regular Git & GitHub Commit Workflow
1. **Milestone 1 initializes Git** right away with an initial `.gitignore` and clean baseline commit.
2. **Every completed milestone gets a clean commit** (e.g., `feat(m1): core foundation, auth, RBAC, and 3-bank setup`, `feat(m2): synthetic banking data and tenant isolation`, etc.) after tests pass.
3. Whenever you connect your GitHub repository (`git remote add origin <your-repo-url>`), you can run `git push -u origin main` after any milestone—keeping a verified, professional commit history and ready-to-deploy code.

