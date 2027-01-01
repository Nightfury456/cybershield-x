# NIST SP 800-61 Incident Handling Framework (Banking SOC)

## Phase 1: Preparation & Telemetry Readiness
Maintain centralized logging across email gateways, IAM authentication, API gateways, and core transaction engines with synchronized UTC timestamps and immutable audit trails.

## Phase 2: Detection & Cross-Layer Analysis
Correlate alerts across security layers using common identifiers (`account_id`, `ip_address`, `device_id`, `domain_or_url`) within a defined time window. Distinguish raw ML anomaly alerts from confirmed security incidents until analyst verification is complete.

## Phase 3: Containment, Eradication & Recovery
- Short-term containment: Revoke active user sessions/tokens, temporarily block suspicious source IPs, and place manual review holds on flagged beneficiary additions or high-value transfers.
- Eradication: Reset compromised credentials, remove unauthorized beneficiaries, and block confirmed phishing domains across mail gateways.
- Recovery: Restore normal account access only after out-of-band identity verification and continuous post-recovery monitoring.

## Phase 4: Post-Incident Evidence Preservation
Preserve incident timelines, feature attributions, and structured investigation reports with cryptographic integrity hashes (SHA-256) so post-incident audits can verify that records have not been altered.
