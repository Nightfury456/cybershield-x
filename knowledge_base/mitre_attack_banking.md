# MITRE ATT&CK Techniques for Digital Banking Environments

## T1566 - Phishing (Initial Access)
Adversaries send deceptive emails or SMS messages containing lookalike banking domains (e.g., KYC verification, OTP unlock, or urgent account suspension lures) to harvest employee or customer credentials.
- Indicators: Unencrypted HTTP or newly registered lookalike domains, urgency language, IP-literal links, suspicious URL query tokens (`verify`, `session`, `otp`).
- Investigation focus: Inspect email gateway headers, sender SPF/DKIM alignment, URL lexical features, and check whether any internal account authenticated shortly after URL click.

## T1078 - Valid Accounts (Initial Access / Persistence / Privilege Escalation)
Adversaries use stolen or compromised credentials to log into banking portals or internal APIs as legitimate users, often bypassing perimeter signature rules.
- Indicators: Logins from unfamiliar geolocation or ASN, new device fingerprints, off-hours access, or login immediately following a phishing event.
- Investigation focus: Correlate IAM authentication logs with prior phishing alerts, invalidate active refresh tokens, and verify MFA challenge telemetry.

## T1110 - Brute Force & Credential Stuffing (Credential Access)
Automated high-frequency authentication attempts against login or OTP verification endpoints to guess credentials or replay leaked passwords.
- Indicators: High `requests_per_min`, elevated `failed_auth_count`, high HTTP `4xx` error ratios on `/auth/login` or `/otp/verify`.
- Investigation focus: Rate-limit offending source IPs, inspect account lockout logs, and check whether a successful login followed repeated failures.

## T1098 - Account Manipulation (Persistence)
After gaining access, attackers add unauthorized beneficiaries, modify notification preferences, or register new API keys/devices to enable fund extraction.
- Indicators: Unusual requests to `/beneficiary/add` from unfamiliar IP/device shortly after anomalous authentication.
- Investigation focus: Audit newly added beneficiaries, freeze pending outbound payee activations, and verify out-of-band customer/employee confirmation.

## T1657 - Financial Theft (Impact)
Adversaries initiate high-value RTGS, IMPS, NEFT, or wallet transfers to unfamiliar or mule accounts to monetize compromised access.
- Indicators: Transaction amount significantly above account historical baseline, high 1-hour transfer velocity, rapid sender balance drain, and off-hours execution.
- Investigation focus: Place temporary hold on high-risk settlements, correlate with upstream auth/API events, and verify beneficiary history.
