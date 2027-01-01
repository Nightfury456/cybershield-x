# CERT-In & Financial-Sector Cyber Preparedness Guidelines

## Phishing & Credential Compromise Advisories
Indian financial institutions face targeted credential harvesting, fake KYC/OTP portals, and brand impersonation campaigns. Organizations should monitor lookalike URLs, anomalous login origins, and sudden beneficiary changes as linked risk signals.

## API & Digital Channel Monitoring (IMPS / RTGS / UPI)
Unexpected API request spikes, repeated authentication failures, and rapid high-value transfers to newly added beneficiaries require rapid SOC triage and human-in-the-loop verification before classifying activity as confirmed fraud.

## Evidence Integrity & Collaborative Threat Intelligence
- Preserve forensic logs and investigation reports with verifiable cryptographic hashes to prevent post-hoc tampering.
- Share sanitized threat indicators (malicious URLs, attacker IPs, file hashes) in standardized formats (STIX 2.1) across trusted banking peers without exposing customer PII or raw transaction logs.
