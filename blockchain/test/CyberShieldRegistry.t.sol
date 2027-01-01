// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../src/CyberShieldRegistry.sol";

interface Vm {
    function prank(address) external;
    function expectRevert(bytes calldata) external;
}

contract CyberShieldRegistryTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    CyberShieldRegistry registry;
    address bankA = address(0xA1);
    address stranger = address(0xBEEF);

    function setUp() public {
        registry = new CyberShieldRegistry();
        registry.registerBank(bankA, "BANK_A");
    }

    function testAnchorAndVerify() public {
        bytes32 digest = keccak256("sample-report-v1");
        vm.prank(bankA);
        uint256 version = registry.anchorRecord("report-1", digest, CyberShieldRegistry.RecordType.EVIDENCE_REPORT);
        require(version == 1, "Expected version 1");

        (bool matches, uint256 ver, bytes32 latestHash, , address submitter) =
            registry.verifyRecord("report-1", digest);
        require(matches, "Expected hash match");
        require(ver == 1, "Expected version 1");
        require(latestHash == digest, "Hash mismatch");
        require(submitter == bankA, "Submitter mismatch");

        (bool tamperedMatches, , , , ) = registry.verifyRecord("report-1", keccak256("tampered"));
        require(!tamperedMatches, "Tampered hash must not match");
    }

    function testAppendOnlyVersioning() public {
        vm.prank(bankA);
        registry.anchorRecord("report-2", keccak256("v1"), CyberShieldRegistry.RecordType.EVIDENCE_REPORT);
        vm.prank(bankA);
        uint256 v2 = registry.anchorRecord("report-2", keccak256("v2"), CyberShieldRegistry.RecordType.EVIDENCE_REPORT);
        require(v2 == 2, "Expected version 2");
        require(registry.getRecordHistoryCount("report-2") == 2, "History should keep all versions");
    }

    function testRejectsUnregisteredSubmitter() public {
        vm.prank(stranger);
        vm.expectRevert("Bank wallet not registered");
        registry.anchorRecord("report-3", keccak256("unauth"), CyberShieldRegistry.RecordType.THREAT_INTELLIGENCE);
    }
}
