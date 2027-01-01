# OWASP API Security Top 10 (Banking API Context)

## API1:2023 - Broken Object Level Authorization (BOLA)
APIs that fail to validate object ownership allow attackers to access or manipulate accounts, beneficiaries, or transaction records belonging to other users or tenants.
- Mitigation: Enforce strict server-side tenant (`bank_id`) and user ownership checks on every object lookup and mutation endpoint.

## API2:2023 - Broken Authentication
Weaknesses in login, OTP validation, or JWT token handling allow attackers to compromise accounts via credential stuffing, token replay, or missing rate limits.
- Mitigation: Enforce MFA, strict brute-force rate limiting, short-lived JWT access tokens, and IP/device anomaly monitoring on `/auth/login` and `/otp/verify`.

## API4:2023 - Unrestricted Resource Consumption
High-rate API bursts and automated scraping degrade banking API availability or mask credential abuse.
- Mitigation: Apply per-IP and per-account rate limiting, anomaly detection on `requests_per_min`, and automated WAF throttling.

## API6:2023 - Unrestricted Access to Sensitive Business Flows
Automated abuse of high-impact business endpoints such as `/beneficiary/add`, `/transfer/rtgs`, or `/kyc/update` causes direct financial fraud even when syntax is valid.
- Mitigation: Require step-up verification, velocity limits, and behavioural anomaly scoring on sensitive financial endpoints.
