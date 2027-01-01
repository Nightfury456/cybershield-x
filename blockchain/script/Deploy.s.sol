// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../src/CyberShieldRegistry.sol";

contract DeployCyberShieldRegistry {
    function run() external returns (CyberShieldRegistry registry) {
        registry = new CyberShieldRegistry();
        registry.registerBank(0x70997970C51812dc3A010C7d01b50e0d17dc79C8, "BANK_A");
        registry.registerBank(0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC, "BANK_B");
        registry.registerBank(0x90F79bf6EB2c4f870365E785982E1f101E93b906, "BANK_C");
    }
}
