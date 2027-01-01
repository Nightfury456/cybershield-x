# Blockchain Design — CyberShield X

## Purpose & Boundaries
Blockchain serves strictly as a **tamper-evident verification and provenance layer**, never as storage for raw banking logs, customer PII, or confidential investigation reports.

## Smart Contract (`blockchain/src/CyberShieldRegistry.sol`)
- `registerBank(address bankWallet, string bankCode)` — Owner registers participating bank wallets (`BANK_A`, `BANK_B`, `BANK_C`).
- `anchorRecord(string recordId, bytes32 contentHash, RecordType recordType)` — Appends an immutable versioned record (`EVIDENCE_REPORT` or `THREAT_INTELLIGENCE`) and emits `RecordAnchored`. Prior versions are never overwritten.
- `verifyRecord(string recordId, bytes32 candidateHash)` — Returns `(matches, version, latestHash, anchoredAt, submitter)`.

## Backend Integration (`backend/app/blockchain/registry_client.py`)
- Connects via `Web3.py` to `BLOCKCHAIN_RPC_URL` (local **Anvil** or **Sepolia/Polygon Amoy** testnet) when reachable.
- Falls back cleanly to an embedded **py-evm** (`EthereumTesterProvider`) executing the compiled `CyberShieldRegistry.json` bytecode when no external RPC node is running.
- Computes **SHA-256** off-chain over stored reports (`storage/reports/`) and canonical STIX indicators.

## Verification Semantics
- `VERIFIED`: Recalculated SHA-256 matches the anchored on-chain digest.
- `INTEGRITY MISMATCH`: Content differs from the anchored record (tampering detected).
- Note: A hash match proves content integrity since anchoring, not original factual accuracy.
