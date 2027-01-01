# Research Evaluation — CyberShield X

All metrics below are **genuine measured outputs** recorded by `backend/app/services/evaluator.py` (`models/research_evaluation.json`).

## Experiment 1: Individual Models vs. Multi-Layer Detection
- **Phishing URL (`real_phishing_urls.csv` — 600 real URLs: OpenPhish + Cisco Umbrella, `is_synthetic: false`):**
  - Logistic Regression baseline: Accuracy `0.7667`, Precision `0.8200`, Recall `0.6833`, F1 `0.7455` (`[[51, 9], [19, 41]]`).
  - Random Forest: Accuracy `0.9917`, Precision `1.0000`, Recall `0.9833`, F1 `0.9916` (`[[60, 0], [1, 59]]`).
  - XGBoost (selected): Accuracy `1.0000`, Precision `1.0000`, Recall `1.0000`, F1 `1.0000` (`[[60, 0], [0, 60]]`).
- **Transaction Anomaly (`synthetic_paysim_demo_corpus` — 1,500 PaySim-formatted samples, `is_synthetic: true`):**
  - Isolation Forest: Accuracy `0.9300`, Precision `0.8462`, Recall `0.8800`, F1 `0.8627`.
  - XGBoost (selected): Accuracy `1.0000`, Precision `1.0000`, Recall `1.0000`, F1 `1.0000`.
- **Network/API Anomaly (`real_network_nslkdd.csv` — 2,500 real NSL-KDD records, `is_synthetic: false`):**
  - Isolation Forest: Accuracy `0.9220`, Precision `0.9653`, Recall `0.8350`, F1 `0.8954` (`[[294, 6], [33, 167]]`).
  - Random Forest: Accuracy `0.9940`, Precision `1.0000`, Recall `0.9850`, F1 `0.9924` (`[[300, 0], [3, 197]]`).
  - XGBoost (selected): Accuracy `0.9940`, Precision `0.9950`, Recall `0.9900`, F1 `0.9925` (`[[299, 1], [2, 198]]`).
- **Multi-Layer Attack Probe:** Scored `97.27` (Phishing), `88.3` (Transaction), and `93.68` (Network/API) across the three stages (`2444.78 ms` combined inference latency).

## Experiment 2: Isolated Alerts vs. Cross-Layer Correlated Incidents
- **Measured on Bank A Telemetry:** `12` isolated suspicious alerts consolidated into `1` correlated incident (`91.7%` alert reduction, `44.53 ms` correlation latency).

## Experiment 3: Standalone Baseline vs. FAISS RAG Grounded Investigation
- **Standalone Ungrounded Citations:** `0` verified framework citations.
- **FAISS RAG Retrieval:** Retrieved `4` framework chunks (`cert_in_banking_advisories.md`, `mitre_attack_banking.md`, `nist_incident_response.md`, `owasp_api_security.md`, retrieval latency `147.78 ms`).

## Experiment 4: Isolated Banks vs. Collaborative STIX 2.1 Intelligence Sharing
- **Shared Indicator:** `203.0.113.45` (`canonical_stix_sha256: 43bce82881b95f379e9d51afddf9e2a3b5c4c738c0d89b95dd8e54fb630b446f`).
- **Measured Cross-Bank Detection:** `0` visibility without sharing -> `9` local matches detected in **Bank B** and `0` matches in **Bank C** (`12.44 ms` STIX build + match latency), with zero Bank A customer PII exposed.

## Experiment 5: Database-Only vs. Blockchain-Anchored Evidence Integrity
- **Measured Verification (`CyberShieldRegistry`):** Anchor latency `48.17 ms`, verification latency `0.02 ms`.
- **Tamper Detection:** Intact report returned `VERIFIED`; 1-edit modification returned `INTEGRITY MISMATCH`.
