# Collaborative Threat Intelligence — CyberShield X

## Privacy & Trust Boundaries
Participating banks (`BANK_A`, `BANK_B`, `BANK_C`) **never** share customer names, account IDs, raw transactions, or confidential investigation reports. Only sanitized **STIX 2.1** threat indicators (`ip`, `url`, `domain`, `hash`) and cryptographic hashes are exchanged.

## Sharing Workflow
1. **Propose (`Security Analyst`):** Proposes an indicator manually or extracts sanitized IOCs from a correlated incident (`POST /api/intelligence/propose` / `/extract-from-incident`).
2. **Approve (`Bank Administrator`):** Reviews and approves (`POST /api/intelligence/{id}/approve`). Analysts cannot self-approve.
3. **Anchor & Broadcast (`Bank Administrator`):** Computes canonical STIX 2.1 SHA-256, anchors on `CyberShieldRegistry.sol`, and distributes to peer banks (`POST /api/intelligence/share`).
4. **Verify & Match Locally (`Receiving Banks`):** Peer banks verify the received STIX payload hash against the blockchain (`INTEGRITY VERIFIED`) and scan their own isolated `security_events` (`POST /api/intelligence/match`) without exposing logs to the sender.
