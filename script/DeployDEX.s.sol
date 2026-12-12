// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {AMMV3Factory} from "@luxfi/amm/AMMV3Factory.sol";

/// @notice The V3 DEX on Hanzo: luxfi/standard's AMMV3Factory, owned by the DAO Timelock from the
/// moment it exists (it may enable fee tiers; nobody else can).
///   forge script script/DeployDEX.s.sol --broadcast  (env: TIMELOCK)
contract DeployDEX is Script {
    function run() external {
        vm.startBroadcast();
        AMMV3Factory factory = deploy(vm.envAddress("TIMELOCK"));
        vm.stopBroadcast();
        console2.log("AMMV3Factory", address(factory));
    }

    function deploy(address timelock) public returns (AMMV3Factory factory) {
        factory = new AMMV3Factory();
        factory.setOwner(timelock);
    }
}
