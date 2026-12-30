// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {PoAIMerkleDistributorV1} from "../src/poai/PoAIMerkleDistributorV1.sol";

/// @title DeployPoAIMerkleDistributorV1
/// @notice Dry-run deployment script for `PoAIMerkleDistributorV1` on Hanzo Mainnet (`36963`).
/// @dev Reads all deployment parameters from environment variables (zero hardcoded private keys):
///      Required:
///        - `GOVERNANCE_TIMELOCK` : Hanzo DAO Timelock address
///        - `PROPOSER`            : Authorized PoAI verifier quorum / relayer address
///        - `GUARDIAN`            : Emergency guardian address (pause + dispute challenger)
///        - `MAX_EPOCH_EMISSION`  : Per-epoch emission ceiling in wei
///      Optional:
///        - `EXPECTED_CHAIN_ID`   : Target chain ID guard (default `36963` for Hanzo Mainnet)
///        - `DISPUTE_WINDOW`      : Dispute window in seconds (`[3600, 604800]`, default `86400`)
///        - `REWARD_TOKEN`        : `address(0)` (default, native `$AI` coin) or ERC-20 (`WAI`)
///        - `TOTAL_POOL_CAP`      : Cumulative pool cap in wei (default `900_000_000_000 ether`;
///                                  may be set to `450_000_000_000 ether` for Era 0 isolation)
///
///      Dry-run usage (NO `--broadcast`):
///      ```bash
///      GOVERNANCE_TIMELOCK=0x... \
///      PROPOSER=0x... \
///      GUARDIAN=0x... \
///      MAX_EPOCH_EMISSION=308000000000000000000000000 \
///      DISPUTE_WINDOW=86400 \
///      forge script script/DeployPoAIMerkleDistributorV1.s.sol:DeployPoAIMerkleDistributorV1
///      ```
contract DeployPoAIMerkleDistributorV1 is Script {
    struct DeployConfig {
        uint256 expectedChainId;
        address rewardToken;
        address governanceTimelock;
        address proposer;
        address guardian;
        uint256 totalPoolCap;
        uint256 maxEpochEmission;
        uint64 disputeWindow;
    }

    function loadConfig() public view returns (DeployConfig memory cfg) {
        cfg.expectedChainId = vm.envOr("EXPECTED_CHAIN_ID", uint256(36_963));
        require(block.chainid == cfg.expectedChainId, "unexpected chainId");

        cfg.rewardToken = vm.envOr("REWARD_TOKEN", address(0));
        cfg.governanceTimelock = vm.envAddress("GOVERNANCE_TIMELOCK");
        cfg.proposer = vm.envAddress("PROPOSER");
        cfg.guardian = vm.envAddress("GUARDIAN");
        require(
            cfg.governanceTimelock != cfg.proposer && cfg.proposer != cfg.guardian
                && cfg.governanceTimelock != cfg.guardian,
            "roles must be distinct"
        );

        cfg.totalPoolCap = vm.envOr("TOTAL_POOL_CAP", uint256(900_000_000_000 ether));
        cfg.maxEpochEmission = vm.envUint("MAX_EPOCH_EMISSION");

        cfg.disputeWindow = SafeCast.toUint64(vm.envOr("DISPUTE_WINDOW", uint256(86_400)));
    }

    function run() external returns (PoAIMerkleDistributorV1 settlement) {
        DeployConfig memory cfg = loadConfig();

        console2.log("=== PoAIMerkleDistributorV1 Deployment Plan ===");
        console2.log("Chain ID:            ", block.chainid);
        console2.log("Reward Token:        ", cfg.rewardToken);
        console2.log("Governance Timelock: ", cfg.governanceTimelock);
        console2.log("Proposer:            ", cfg.proposer);
        console2.log("Guardian:            ", cfg.guardian);
        console2.log("Total Pool Cap (wei):", cfg.totalPoolCap);
        console2.log("Max Epoch Emission:  ", cfg.maxEpochEmission);
        console2.log("Dispute Window (s):  ", uint256(cfg.disputeWindow));

        vm.startBroadcast();
        settlement = new PoAIMerkleDistributorV1(
            cfg.rewardToken,
            cfg.governanceTimelock,
            cfg.proposer,
            cfg.guardian,
            cfg.totalPoolCap,
            cfg.maxEpochEmission,
            cfg.disputeWindow
        );
        vm.stopBroadcast();

        require(settlement.governance() == cfg.governanceTimelock, "governance mismatch");
        require(settlement.proposer() == cfg.proposer, "proposer mismatch");
        require(settlement.guardian() == cfg.guardian, "guardian mismatch");
        require(settlement.TOTAL_POOL_CAP() == cfg.totalPoolCap, "pool cap mismatch");
        require(settlement.maxEpochEmission() == cfg.maxEpochEmission, "max emission mismatch");
        require(settlement.disputeWindow() == cfg.disputeWindow, "dispute window mismatch");

        console2.log("PoAIMerkleDistributorV1 deployed at:", address(settlement));
    }
}
