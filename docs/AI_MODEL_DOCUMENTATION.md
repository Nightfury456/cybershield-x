# AI Model Documentation — CyberShield X

## 1. Phishing URL Detection (Milestone 3)
- **Feature Extractor:** `backend/app/ml/phishing_features.py` (16 lexical & structural features including `url_length`, `domain_length`, `path_length`, `num_dots`, `num_hyphens`, `num_subdomains`, `num_digits`, `special_char_count`, `uses_https`, `has_ip_address`, `query_param_count`, `suspicious_keyword_count`, `has_at_symbol`, `has_risky_tld`, `domain_entropy`, `digit_ratio`).
- **Training Pipeline:** `backend/app/ml/train_phishing.py`
  - Evaluates **Logistic Regression** (scaled baseline), **Random Forest**, and **XGBoost** on an 80/20 stratified split.
  - Supports real CSVs (`--csv path/to/phishtank_or_urlhaus.csv`) or falls back to a clearly labelled synthetic demo URL corpus (`datasets/synthetic/phishing_urls_synthetic.csv`).
  - Saves serialized artifact to `models/phishing_model.joblib` and real measured metrics to `models/phishing_metrics.json`.
- **Inference Service:** `backend/app/ml/phishing_inference.py` loads the saved `.joblib` artifact once and caches it in memory (never retraining on API requests).
