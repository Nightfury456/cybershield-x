// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title CyberShieldRegistry
 * @notice Tamper-evident registry for anchoring cryptographic SHA-256 hashes
 *         of off-chain banking investigation reports and STIX 2.1 threat intelligence.
 * @dev Never stores customer PII, raw transactions, or confidential report contents on-chain.
 */
contract CyberShieldRegistry {
    enum RecordType {
        EVIDENCE_REPORT,
        THREAT_INTELLIGENCE
    }

    struct AnchoredEntry {
        bytes32 contentHash;
        RecordType recordType;
        address submitter;
        string bankCode;
        uint256 anchoredAt;
        uint256 version;
    }

    address public owner;
    mapping(address => string) public bankCodes;
    mapping(address => bool) public registeredBanks;
    mapping(string => AnchoredEntry[]) private _records;

    event BankRegistered(address indexed bankWallet, string bankCode, uint256 timestamp);
    event RecordAnchored(
        string indexed recordIdIndexed,
        string recordId,
        bytes32 indexed contentHash,
        RecordType recordType,
        address indexed submitter,
        string bankCode,
        uint256 version,
        uint256 timestamp
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Only coordinator");
        _;
    }

    modifier onlyAuthorizedSubmitter() {
        require(msg.sender == owner || registeredBanks[msg.sender], "Bank wallet not registered");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function registerBank(address bankWallet, string calldata bankCode) external onlyOwner {
        require(bankWallet != address(0), "Invalid wallet");
        require(bytes(bankCode).length > 0, "Bank code required");
        registeredBanks[bankWallet] = true;
        bankCodes[bankWallet] = bankCode;
        emit BankRegistered(bankWallet, bankCode, block.timestamp);
    }

    /**
     * @notice Anchor a SHA-256 digest for an investigation report or STIX 2.1 indicator.
     * @dev Appends a new immutable version instead of overwriting prior records.
     */
    function anchorRecord(
        string calldata recordId,
        bytes32 contentHash,
        RecordType recordType
    ) external onlyAuthorizedSubmitter returns (uint256 version) {
        require(bytes(recordId).length > 0, "Record ID required");
        require(contentHash != bytes32(0), "Hash cannot be zero");

        AnchoredEntry[] storage history = _records[recordId];
        version = history.length + 1;
        string memory code = registeredBanks[msg.sender] ? bankCodes[msg.sender] : "PLATFORM";

        history.push(
            AnchoredEntry({
                contentHash: contentHash,
                recordType: recordType,
                submitter: msg.sender,
                bankCode: code,
                anchoredAt: block.timestamp,
                version: version
            })
        );

        emit RecordAnchored(
            recordId,
            recordId,
            contentHash,
            recordType,
            msg.sender,
            code,
            version,
            block.timestamp
        );
    }

    function verifyRecord(
        string calldata recordId,
        bytes32 candidateHash
    )
        external
        view
        returns (
            bool matches,
            uint256 version,
            bytes32 latestHash,
            uint256 anchoredAt,
            address submitter
        )
    {
        AnchoredEntry[] storage history = _records[recordId];
        if (history.length == 0) {
            return (false, 0, bytes32(0), 0, address(0));
        }
        AnchoredEntry storage latest = history[history.length - 1];
        return (
            latest.contentHash == candidateHash,
            latest.version,
            latest.contentHash,
            latest.anchoredAt,
            latest.submitter
        );
    }

    function getRecordHistoryCount(string calldata recordId) external view returns (uint256) {
        return _records[recordId].length;
    }

    function getRecordAt(
        string calldata recordId,
        uint256 index
    )
        external
        view
        returns (
            bytes32 contentHash,
            RecordType recordType,
            address submitter,
            string memory bankCode,
            uint256 anchoredAt,
            uint256 version
        )
    {
        AnchoredEntry storage entry = _records[recordId][index];
        return (
            entry.contentHash,
            entry.recordType,
            entry.submitter,
            entry.bankCode,
            entry.anchoredAt,
            entry.version
        );
    }
}
