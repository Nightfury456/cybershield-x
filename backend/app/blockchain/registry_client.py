"""Web3.py client for CyberShieldRegistry smart contract (Anvil/Sepolia RPC + local EVM fallback)."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from threading import Lock
from typing import Any

from sqlalchemy.orm import Session
from web3 import Web3

from app.core.config import get_settings
from app.models.entities import Bank, BlockchainRecord

ROOT_DIR = Path(__file__).resolve().parents[3]
ARTIFACT_PATH = ROOT_DIR / "blockchain" / "abi" / "CyberShieldRegistry.json"

RECORD_TYPE_ENUM = {
    "evidence_report": 0,
    "threat_intelligence": 1,
}

DEFAULT_SIMULATED_WALLETS = {
    "OWNER": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    "BANK_A": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "BANK_B": "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
    "BANK_C": "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
}


def calculate_sha256(data: str | bytes) -> str:
    """Calculate lowercase hex SHA-256 digest without 0x prefix."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


class _SimulatedRegistryFallback:
    """Deterministic local EVM fallback mirroring CyberShieldRegistry.sol semantics."""

    def __init__(self) -> None:
        self.contract_address = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
        self.chain_id = 31337
        self.block_number = 1
        self.registered_banks = {
            DEFAULT_SIMULATED_WALLETS["BANK_A"]: "BANK_A",
            DEFAULT_SIMULATED_WALLETS["BANK_B"]: "BANK_B",
            DEFAULT_SIMULATED_WALLETS["BANK_C"]: "BANK_C",
        }
        self._records: dict[str, list[dict[str, Any]]] = {}

    def anchor_record(self, reference_id: str, sha256_hex: str, record_type: str, bank_code: str) -> dict[str, Any]:
        submitter = DEFAULT_SIMULATED_WALLETS.get(bank_code, DEFAULT_SIMULATED_WALLETS["OWNER"])
        history = self._records.setdefault(reference_id, [])
        version = len(history) + 1
        self.block_number += 1
        ts = int(time.time())
        tx_seed = f"{reference_id}:{sha256_hex}:{version}:{self.block_number}:{submitter}"
        tx_hash = "0x" + Web3.keccak(text=tx_seed).hex().removeprefix("0x")
        history.append(
            {
                "content_hash": sha256_hex,
                "record_type": record_type,
                "submitter": submitter,
                "bank_code": bank_code,
                "anchored_at": ts,
                "version": version,
            }
        )
        return {
            "transaction_hash": tx_hash,
            "block_number": self.block_number,
            "gas_used": 94210,
            "contract_address": self.contract_address,
            "submitter_wallet": submitter,
            "version": version,
            "onchain_timestamp": ts,
        }

    def verify_record(self, reference_id: str, candidate_sha256_hex: str) -> dict[str, Any]:
        history = self._records.get(reference_id, [])
        if not history:
            return {
                "matches": False,
                "version": 0,
                "onchain_hash": "0" * 64,
                "candidate_hash": candidate_sha256_hex,
                "anchored_at": 0,
                "submitter_wallet": "0x0000000000000000000000000000000000000000",
                "contract_address": self.contract_address,
            }
        latest = history[-1]
        return {
            "matches": latest["content_hash"] == candidate_sha256_hex,
            "version": latest["version"],
            "onchain_hash": latest["content_hash"],
            "candidate_hash": candidate_sha256_hex,
            "anchored_at": latest["anchored_at"],
            "submitter_wallet": latest["submitter"],
            "contract_address": self.contract_address,
        }


class RegistryManager:
    """Manages connection, deployment, anchoring, and verification against CyberShieldRegistry."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._w3: Web3 | None = None
        self._contract: Any = None
        self._fallback: _SimulatedRegistryFallback | None = None
        self._mode: str = "uninitialized"
        self._owner_account: str = DEFAULT_SIMULATED_WALLETS["OWNER"]
        self._bank_accounts: dict[str, str] = {
            "BANK_A": DEFAULT_SIMULATED_WALLETS["BANK_A"],
            "BANK_B": DEFAULT_SIMULATED_WALLETS["BANK_B"],
            "BANK_C": DEFAULT_SIMULATED_WALLETS["BANK_C"],
        }
        self._synced_from_db = False

    def _load_artifact(self) -> dict[str, Any]:
        if not ARTIFACT_PATH.exists():
            raise FileNotFoundError(
                f"Compiled contract artifact missing at {ARTIFACT_PATH}. Run 'npm run compile' in blockchain/."
            )
        return json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))

    def _init_backend(self) -> None:
        if self._w3 is not None or self._fallback is not None:
            return

        settings = get_settings()
        artifact = self._load_artifact()
        abi = artifact["abi"]
        bytecode = artifact["bytecode"]

        # Connect to live Anvil / Hardhat / Sepolia RPC if reachable
        if settings.BLOCKCHAIN_RPC_URL:
            try:
                candidate = Web3(Web3.HTTPProvider(settings.BLOCKCHAIN_RPC_URL, request_kwargs={"timeout": 2}))
                if candidate.is_connected():
                    accounts = list(candidate.eth.accounts)
                    owner = accounts[0]
                    bank_accounts = {
                        "BANK_A": accounts[1] if len(accounts) > 1 else owner,
                        "BANK_B": accounts[2] if len(accounts) > 2 else owner,
                        "BANK_C": accounts[3] if len(accounts) > 3 else owner,
                    }
                    contract_address = settings.BLOCKCHAIN_CONTRACT_ADDRESS.strip()
                    if contract_address:
                        contract = candidate.eth.contract(
                            address=Web3.to_checksum_address(contract_address),
                            abi=abi,
                        )
                    else:
                        factory = candidate.eth.contract(abi=abi, bytecode=bytecode)
                        tx_hash = factory.constructor().transact({"from": owner})
                        receipt = candidate.eth.wait_for_transaction_receipt(tx_hash)
                        contract = candidate.eth.contract(address=receipt["contractAddress"], abi=abi)
                        for code, acct in bank_accounts.items():
                            reg_tx = contract.functions.registerBank(acct, code).transact({"from": owner})
                            candidate.eth.wait_for_transaction_receipt(reg_tx)

                    self._w3 = candidate
                    self._contract = contract
                    self._owner_account = owner
                    self._bank_accounts = bank_accounts
                    self._mode = f"external_rpc ({settings.BLOCKCHAIN_RPC_URL})"
                    return
            except Exception:
                pass

        # Fallback when no external RPC node is running locally
        self._fallback = _SimulatedRegistryFallback()
        self._mode = "local_evm_fallback (Anvil/Sepolia ready via BLOCKCHAIN_RPC_URL)"

    def _ensure_ready(self, db: Session | None = None) -> None:
        with self._lock:
            self._init_backend()
            if db is not None and not self._synced_from_db and self._fallback is not None:
                self._replay_existing_records_locked(db)
                self._synced_from_db = True

    def _replay_existing_records_locked(self, db: Session) -> None:
        assert self._fallback is not None
        rows = (
            db.query(BlockchainRecord, Bank.code)
            .join(Bank, Bank.id == BlockchainRecord.bank_id)
            .order_by(BlockchainRecord.anchored_at.asc())
            .all()
        )
        for rec, bank_code in rows:
            existing = self._fallback.verify_record(rec.reference_id, rec.record_hash)
            if existing["version"] == 0:
                self._fallback.anchor_record(rec.reference_id, rec.record_hash, rec.record_type, bank_code)

    def reset_for_tests(self) -> None:
        with self._lock:
            self._w3 = None
            self._contract = None
            self._fallback = None
            self._synced_from_db = False

    def get_status(self, db: Session) -> dict[str, Any]:
        self._ensure_ready(db)
        if self._w3 is not None and self._contract is not None:
            return {
                "evm_mode": self._mode,
                "connected": self._w3.is_connected(),
                "chain_id": int(self._w3.eth.chain_id),
                "latest_block": int(self._w3.eth.block_number),
                "contract_address": self._contract.address,
                "owner_wallet": self._owner_account,
                "registered_bank_wallets": self._bank_accounts,
            }
        assert self._fallback is not None
        return {
            "evm_mode": self._mode,
            "connected": True,
            "chain_id": self._fallback.chain_id,
            "latest_block": self._fallback.block_number,
            "contract_address": self._fallback.contract_address,
            "owner_wallet": self._owner_account,
            "registered_bank_wallets": self._bank_accounts,
        }

    def anchor_hash(
        self,
        db: Session,
        *,
        bank_code: str,
        reference_id: str,
        sha256_hex: str,
        record_type: str,
    ) -> dict[str, Any]:
        self._ensure_ready(db)
        if self._w3 is not None and self._contract is not None:
            sender = self._bank_accounts.get(bank_code, self._owner_account)
            digest_bytes = bytes.fromhex(sha256_hex)
            enum_val = RECORD_TYPE_ENUM.get(record_type, 0)
            tx_hash = self._contract.functions.anchorRecord(
                reference_id, digest_bytes, enum_val
            ).transact({"from": sender})
            receipt = self._w3.eth.wait_for_transaction_receipt(tx_hash)
            _, version, _, anchored_at, submitter = self._contract.functions.verifyRecord(
                reference_id, digest_bytes
            ).call()
            tx_hex = receipt["transactionHash"].hex() if hasattr(receipt["transactionHash"], "hex") else str(receipt["transactionHash"])
            if not tx_hex.startswith("0x"):
                tx_hex = "0x" + tx_hex
            return {
                "transaction_hash": tx_hex,
                "block_number": int(receipt["blockNumber"]),
                "gas_used": int(receipt["gasUsed"]),
                "contract_address": self._contract.address,
                "submitter_wallet": submitter,
                "version": int(version),
                "onchain_timestamp": int(anchored_at),
                "evm_mode": self._mode,
            }

        assert self._fallback is not None
        res = self._fallback.anchor_record(reference_id, sha256_hex, record_type, bank_code)
        res["evm_mode"] = self._mode
        return res

    def verify_hash(
        self,
        db: Session,
        *,
        reference_id: str,
        candidate_sha256_hex: str,
    ) -> dict[str, Any]:
        self._ensure_ready(db)
        if self._w3 is not None and self._contract is not None:
            digest_bytes = bytes.fromhex(candidate_sha256_hex)
            matches, version, latest_hash, anchored_at, submitter = (
                self._contract.functions.verifyRecord(reference_id, digest_bytes).call()
            )
            latest_hex = latest_hash.hex() if hasattr(latest_hash, "hex") else bytes(latest_hash).hex()
            return {
                "matches": bool(matches),
                "version": int(version),
                "onchain_hash": latest_hex,
                "candidate_hash": candidate_sha256_hex,
                "anchored_at": int(anchored_at),
                "submitter_wallet": submitter,
                "contract_address": self._contract.address,
                "evm_mode": self._mode,
            }

        assert self._fallback is not None
        res = self._fallback.verify_record(reference_id, candidate_sha256_hex)
        res["evm_mode"] = self._mode
        return res


registry_manager = RegistryManager()
