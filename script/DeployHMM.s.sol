// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";

import {HMMFactory} from "../src/hmm/HMMFactory.sol";

/// @title DeployHMM
/// @notice Deploys the HIP-0008 Hamiltonian Market Maker (`HMMFactory` + optional initial pools)
///         on Hanzo L1 (chainID 36963, RPC https://api.hanzo.ai/v1/chain/hanzo/rpc).
/// @dev Uses external broadcast signers (`--account`, hardware wallet, or PQ EIP-2718 0x50 KMS
///      signer) with ZERO hardcoded or plaintext private keys. Canonical Hanzo L1 `$SI` genesis
///      addresses (HIP-1480) are wired as defaults and remain env-overridable.
///
///      Usage:
///        forge script script/DeployHMM.s.sol:DeployHMM \
///          --rpc-url https://api.hanzo.ai/v1/chain/hanzo/rpc --broadcast
contract DeployHMM is Script {
    /// @notice Canonical Hanzo L1 (`36963`, HIP-1480) genesis addresses.
    uint256 public constant HANZO_MAINNET_CHAIN_ID = 36_963;
    address public constant DEFAULT_WAI = 0x0167D15BA5fAfB7138047963aE17baDA3B4A0a06;
    address public constant DEFAULT_SI = 0xEeC3Aa8Ab4656E06E1bd0824C2E2D33929973709;
    address public constant DEFAULT_TIMELOCK = 0x940fDFaEF5707529f868C777352917850A5F7339;
    address public constant DEFAULT_GOVERNOR = 0x97a6462572afbe1EfB95E1Ba45475b7417301621;
    address public constant DEFAULT_VE_SI = 0xDbcb89907934670b3f88EFC815Bc51ae0A132E1b;
    address public constant DEFAULT_X_SI = 0x2fF919BeF0B21DB5F727c8B3689b3ef4a1B9a7A3;

    struct DeployConfig {
        address governor;
        address treasury;
        address siToken;
        address waiToken;
        address computeGpuHrToken;
        address hmemCreditsToken;
        bool permissionlessCreation;
        bool createInitialPools;
    }

    struct DeployResult {
        HMMFactory factory;
        address aiSiPool;
        address computePool;
        address hmemPool;
    }

    function run() external returns (DeployResult memory result) {
        DeployConfig memory cfg = _loadConfig();

        vm.startBroadcast();
        result = deploy(cfg);
        vm.stopBroadcast();

        _writeManifest(cfg, result);

        console2.log("chainId", block.chainid);
        console2.log("HMMFactory", address(result.factory));
        console2.log("governor (Timelock)", cfg.governor);
        console2.log("treasury (xSI)", cfg.treasury);
        if (result.aiSiPool != address(0)) console2.log("pool token:ai-si", result.aiSiPool);
        if (result.computePool != address(0)) console2.log("pool compute:gpu-hr", result.computePool);
        if (result.hmemPool != address(0)) console2.log("pool hmem:call-credits", result.hmemPool);
    }

    function deploy(DeployConfig memory cfg) public returns (DeployResult memory result) {
        result.factory = new HMMFactory(cfg.governor, cfg.treasury, cfg.permissionlessCreation);

        if (cfg.createInitialPools) {
            if (cfg.waiToken != address(0) && cfg.siToken != address(0)) {
                result.aiSiPool = result.factory.createPool(cfg.waiToken, cfg.siToken, "token:ai-si");
            }
            if (cfg.waiToken != address(0) && cfg.computeGpuHrToken != address(0)) {
                result.computePool = result.factory.createPool(cfg.waiToken, cfg.computeGpuHrToken, "compute:gpu-hr");
            }
            if (cfg.waiToken != address(0) && cfg.hmemCreditsToken != address(0)) {
                result.hmemPool = result.factory.createPool(cfg.waiToken, cfg.hmemCreditsToken, "hmem:call-credits");
            }
        }
    }

    function _loadConfig() internal view returns (DeployConfig memory cfg) {
        cfg = DeployConfig({
            governor: vm.envOr("HMM_GOVERNOR", DEFAULT_TIMELOCK),
            treasury: vm.envOr("HMM_TREASURY", DEFAULT_X_SI),
            siToken: vm.envOr("SI", DEFAULT_SI),
            waiToken: vm.envOr("WAI", DEFAULT_WAI),
            computeGpuHrToken: vm.envOr("COMPUTE_GPU_HR_TOKEN", address(0)),
            hmemCreditsToken: vm.envOr("HMEM_CREDITS_TOKEN", address(0)),
            permissionlessCreation: vm.envOr("HMM_PERMISSIONLESS", true),
            createInitialPools: vm.envOr("HMM_CREATE_INITIAL_POOLS", false)
        });
    }

    function _writeManifest(DeployConfig memory cfg, DeployResult memory result) internal {
        string memory key = "hmm";
        vm.serializeUint(key, "chainId", block.chainid);
        vm.serializeAddress(key, "HMMFactory", address(result.factory));
        vm.serializeAddress(key, "Timelock", cfg.governor);
        vm.serializeAddress(key, "Governor", DEFAULT_GOVERNOR);
        vm.serializeAddress(key, "SI", cfg.siToken);
        vm.serializeAddress(key, "veSI", DEFAULT_VE_SI);
        vm.serializeAddress(key, "xSI", cfg.treasury);
        vm.serializeAddress(key, "WAI", cfg.waiToken);
        vm.serializeBool(key, "permissionlessCreation", cfg.permissionlessCreation);
        vm.serializeAddress(key, "poolAiSi", result.aiSiPool);
        vm.serializeAddress(key, "poolComputeGpuHr", result.computePool);
        string memory json = vm.serializeAddress(key, "poolHmemCallCredits", result.hmemPool);

        string memory path = string.concat("deployments/hmm-", vm.toString(block.chainid), ".json");
        vm.writeJson(json, path);
    }
}
