# AI Model Documentation — CyberShield X

## 1. Phishing URL Detection (Milestone 3)
- **Feature Extractor:** `backend/app/ml/phishing_features.py` (16 lexical & structural features including `url_length`, `domain_length`, `path_length`, `num_dots`, `num_hyphens`, `num_subdomains`, `num_digits`, `special_char_count`, `uses_https`, `has_ip_address`, `query_param_count`, `suspicious_keyword_count`, `has_at_symbol`, `has_risky_tld`, `domain_entropy`, `digit_ratio`).
- **Training Pipeline:** `backend/app/ml/train_phishing.py`
  - Evaluates **Logistic Regression** (scaled baseline), **Random Forest**, and **XGBoost** on an 80/20 stratified split.
  - Supports real CSVs (`--csv path/to/phishtank_or_urlhaus.csv`) or falls back to a clearly labelled synthetic demo URL corpus (`datasets/synthetic/phishing_urls_synthetic.csv`).
  - Saves serialized artifact to `models/phishing_model.joblib` and real measured metrics to `models/phishing_metrics.json`.
- **Inference Service:** `backend/app/ml/phishing_inference.py` loads the saved `.joblib` artifact once and caches it in memory (never retraining on API requests).

## 2. Transaction Anomaly Detection (Milestone 4)
- **Feature Extractor:** `backend/app/ml/transaction_features.py` (13 PaySim-compatible + behavioural features: `amount`, `log_amount`, `tx_type_code`, `oldbalance_org`, `newbalance_orig`, `balance_drain_ratio`, `oldbalance_dest`, `newbalance_dest`, `dest_balance_delta`, `tx_velocity_1h`, `beneficiary_is_new`, `unusual_hour`, `amount_vs_account_avg`).
- **Training Pipeline:** `backend/app/ml/train_transaction.py` evaluates **Isolation Forest**, **Random Forest**, and **XGBoost** (`--csv` for PaySim CSV or synthetic fallback `datasets/synthetic/transactions_synthetic.csv`).
- **Important Note:** Outputs anomaly scores requiring human verification — never auto-labels anomalies as confirmed fraud.

## 3. Network & API Anomaly Detection (Milestone 4)
- **Feature Extractor:** `backend/app/ml/network_features.py` (11 CIC-IDS2017 & banking API features: `requests_per_min`, `failed_auth_count`, `http_4xx_ratio`, `bytes_per_sec`, `avg_packet_size`, `flow_duration_ms`, `syn_flag_count`, `unique_endpoints_accessed`, `sensitive_endpoint_hit`, `unusual_geo`, `off_hours`).
- **Training Pipeline:** `backend/app/ml/train_network.py` evaluates **Isolation Forest**, **Random Forest**, and **XGBoost**, plus a category classifier (`normal`, `brute_force`, `api_abuse`, `ddos_burst`, `recon_scan`).

## 4. Explainable AI & FAISS RAG Assistant (Milestone 6)
- **Explainability (SHAP):** `backend/app/ml/common.py` computes real `shap.TreeExplainer` and `shap.LinearExplainer` attributions for phishing, transaction, and network predictions.
- **RAG Index:** `backend/app/rag/knowledge_index.py` chunks Markdown knowledge sources (`knowledge_base/*.md` covering MITRE ATT&CK, OWASP API Top 10, NIST SP 800-61, CERT-In advisories, and CyberShield Playbook) and indexes L2-normalized vectors in **FAISS** (`IndexFlatIP`).
- **Evidence-Grounded Assistant:** `backend/app/rag/investigator.py` synthesizes structured 10-section reports (with SHA-256 hash) and analyst Q&A responses using configured LLM APIs or an offline evidence-grounded mode when no API key is present.
