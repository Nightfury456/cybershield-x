# Research Evaluation — CyberShield X

All metrics below are **genuine measured outputs** recorded by `backend/app/services/evaluator.py` (`models/research_evaluation.json`), clearly noting where synthetic academic corpora were used (`is_synthetic_benchmark: true`) so results are never misrepresented as production bank data.

## Experiment 1: Individual Models vs. Multi-Layer Detection
- **Synthetic Benchmark Splits (80/20 stratified):**
  - Phishing URL (`logistic_regression` selected, 1,200 samples): Accuracy `1.00`, Precision `1.00`, Recall `1.00`, F1 `1.00`.
  - Transaction Anomaly (`xgboost` selected, 1,500 samples; `isolation_forest` F1 `0.8627`): Accuracy `1.00`, Precision `1.00`, Recall `1.00`, F1 `1.00`.
  - Network/API Anomaly (`random_forest` selected, 1,500 samples; `isolation_forest` F1 `0.9896`, `xgboost` F1 `0.9948`): Accuracy `1.00`, Precision `1.00`, Recall `1.00`, F1 `1.00`.
- **Multi-Layer Attack Probe:** Scored `98.57` (Phishing), `88.3` (Transaction), and `89.91` (Network/API) across the three stages (`2769.41 ms` combined cold+warm inference latency).
- **Finding:** Single-layer detectors only observe one isolated signal; multi-layer scoring captures phishing, API abuse, and anomalous transfers across the full kill chain.

## Experiment 2: Isolated Alerts vs. Cross-Layer Correlated Incidents
- **Measured on Bank A Telemetry:** `12` isolated suspicious alerts consolidated into `1` correlated incident (`91.7%` alert reduction, `44.53 ms` correlation latency).
- **Finding:** Weighted correlation (`account_id`, `ip_address`, `domain_or_url`, `device_id`, time window, multi-layer progression) converts fragmented alerts into explainable attack timelines.

## Experiment 3: Standalone Baseline vs. FAISS RAG Grounded Investigation
- **Standalone Ungrounded Citations:** `0` verified framework citations.
- **FAISS RAG Retrieval:** Retrieved `4` framework chunks (`cert_in_banking_advisories.md`, `mitre_attack_banking.md`, `nist_incident_response.md`, `owasp_api_security.md`, average cosine similarity `0.1074`, retrieval latency `147.78 ms`).
- **Finding:** FAISS grounds incident reports with verifiable MITRE ATT&CK, OWASP, NIST, and CERT-In citations.

## Experiment 4: Isolated Banks vs. Collaborative STIX 2.1 Intelligence Sharing
- **Shared Indicator:** `203.0.113.45` (`canonical_stix_sha256: 43bce82881b95f379e9d51afddf9e2a3b5c4c738c0d89b95dd8e54fb630b446f`).
- **Measured Cross-Bank Detection:** `0` visibility without sharing -> `9` local matches detected in **Bank B** and `0` matches in **Bank C** (`12.44 ms` STIX build + match latency), with zero Bank A customer PII exposed.

## Experiment 5: Database-Only vs. Blockchain-Anchored Evidence Integrity
- **Measured Verification (`CyberShieldRegistry`):** Anchor latency `48.17 ms`, verification latency `0.02 ms`.
- **Tamper Detection:** Intact report returned `VERIFIED`; 1-edit modification returned `INTEGRITY MISMATCH` (`tamper_detected_on_1_edit: true`, vs `db_only_independent_tamper_proof: false`).
