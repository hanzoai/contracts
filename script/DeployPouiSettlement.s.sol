// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {PouiSettlement} from "../src/PouiSettlement.sol";

/// @notice Deploy PouiSettlement on Hanzo L1 (mainnet 36963, testnet 36962, devnet 36964).
///
/// Required env vars:
///   GOVERNOR           - $SI Timelock / Governor / DAO Safe authority
/// Optional env vars:
///   SI_TOKEN           - $SI GovToken address (default: 0x0)
///   INITIAL_VERIFIER   - Initial authorized Mainnet PoUI relay/verifier (default: msg.sender)
///   EPOCH_BUDGET_WEI   - Max $AI wei settled per epoch (default: 100_000 ether)
///   EPOCH_DURATION     - Epoch duration in seconds (default: 86400 = 1 day)
///   INITIAL_FUND_WEI   - Optional native $AI funding sent at deploy (default: 0)
contract DeployPouiSettlement is Script {
    function run() external returns (PouiSettlement settlement) {
        address siToken = vm.envOr("SI_TOKEN", address(0));
        address governor = vm.envAddress("GOVERNOR");
        address initialVerifier = vm.envOr("INITIAL_VERIFIER", msg.sender);
        uint256 epochBudgetWei = vm.envOr("EPOCH_BUDGET_WEI", uint256(100_000 ether));
        uint64 epochDuration = uint64(vm.envOr("EPOCH_DURATION", uint256(1 days)));
        uint256 initialFundWei = vm.envOr("INITIAL_FUND_WEI", uint256(0));

        vm.startBroadcast();
        settlement = new PouiSettlement(siToken, governor, initialVerifier, epochBudgetWei, epochDuration);
        if (initialFundWei > 0) {
            settlement.fundTreasury{value: initialFundWei}();
        }
        vm.stopBroadcast();

        console2.log("PouiSettlement deployed:", address(settlement));
        console2.log("  chainId:", block.chainid);
        console2.log("  siToken:", siToken);
        console2.log("  governor:", governor);
        console2.log("  initialVerifier:", initialVerifier);
        console2.log("  epochBudgetWei:", epochBudgetWei);
        console2.log("  epochDuration:", epochDuration);
        console2.log("  initialFundWei:", initialFundWei);
    }
}
