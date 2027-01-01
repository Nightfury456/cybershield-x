# CyberShield X SOC Investigation Playbook

## Grounding & Verification Rules
1. Every claim in an investigation report must reference observed event IDs, timestamps, accounts, IPs, or ML/SHAP outputs recorded in the bank's database.
2. Correlation scores indicate statistical and temporal linkage across layers; they represent suspected attack chains requiring analyst verification rather than final attribution.
3. Anomaly detection models highlight unusual behavioural deviations; never equate an unverified anomaly score with confirmed fraud.
4. When a bank confirms a malicious indicator (domain, URL, IP), propose it as a sanitized STIX 2.1 indicator for Bank Administrator approval before cross-bank distribution.
