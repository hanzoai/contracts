// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {EvoEpochRegistry} from "../src/EvoEpochRegistry.sol";

/// @notice Deploy EvoEpochRegistry on Hanzo L1 (mainnet 36963, testnet 36962, devnet 36964).
///
/// Required env vars:
///   GOVERNOR              - $SI Timelock / Governor / DAO Safe authority
/// Optional env vars:
///   POUI_SETTLEMENT       - Canonical PouiSettlement address (default: MAINNET_POUI_SETTLEMENT)
///   SI_TOKEN              - $SI GovToken address (default: MAINNET_SI_TOKEN)
///   INITIAL_VERIFIER      - Initial authorized Evo verifier/aggregator (default: msg.sender)
///   BASE_BACKBONE_SHA256  - Frozen 16.875 GiB routed-expert backbone SHA-256 (default: bytes32(0), anchored via Timelock)
///   TENSOR_BASIS_SHA256   - Canonical 57-tensor L24..35 dense subspace SHA-256 (default: bytes32(0), anchored via Timelock)
///   MAX_L2_NORM_MICRO     - Max contribution L2 norm in micro-units (default: 1_000_000 = 1.0)
///   MIN_COSINE_TRUST_BPS  - Min signed cosine trust in bps (default: 500 = +0.05)
contract DeployEvoEpochRegistry is Script {
    /// @notice Canonical EIP-2470 / Safe Singleton Factory deployed at genesis on Hanzo L1 (36963).
    address public constant SAFE_SINGLETON_FACTORY = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;

    /// @notice Deterministic CREATE2 salt for Hanzo Mainnet EvoEpochRegistry v1.
    bytes32 public constant MAINNET_SALT = keccak256("hanzo.evo.epoch-registry.v1");

    /// @notice Canonical Hanzo Mainnet (36963) contract addresses.
    address public constant MAINNET_POUI_SETTLEMENT = 0xc591B82e48bFeCC1c649925FCD11ae90018fd66F;
    address public constant MAINNET_SI_TOKEN = 0xEeC3Aa8Ab4656E06E1bd0824C2E2D33929973709;
    address public constant MAINNET_TIMELOCK = 0x940fDFaEF5707529f868C777352917850A5F7339;
    address public constant MAINNET_SAFE = 0xf20a4A55C634F793CB69173768Dd948B15A65915;

    /// @notice Fail-closed genesis defaults: backbone/tensor anchors default to zero until pinned by Timelock.
    bytes32 public constant DEFAULT_BASE_BACKBONE_SHA256 = bytes32(0);
    bytes32 public constant DEFAULT_TENSOR_BASIS_SHA256 = bytes32(0);
    uint32 public constant DEFAULT_MAX_L2_NORM_MICRO = 1_000_000;
    int16 public constant DEFAULT_MIN_COSINE_TRUST_BPS = 500;

    function run() external returns (EvoEpochRegistry registry) {
        address pouiSettlement = vm.envOr("POUI_SETTLEMENT", MAINNET_POUI_SETTLEMENT);
        address siToken = vm.envOr("SI_TOKEN", MAINNET_SI_TOKEN);
        address governor = vm.envAddress("GOVERNOR");
        address initialVerifier = vm.envOr("INITIAL_VERIFIER", msg.sender);
        bytes32 baseBackboneSha256 = vm.envOr("BASE_BACKBONE_SHA256", DEFAULT_BASE_BACKBONE_SHA256);
        bytes32 tensorBasisSha256 = vm.envOr("TENSOR_BASIS_SHA256", DEFAULT_TENSOR_BASIS_SHA256);
        uint32 maxL2NormMicro = uint32(vm.envOr("MAX_L2_NORM_MICRO", uint256(DEFAULT_MAX_L2_NORM_MICRO)));
        int16 minCosineTrustBps = int16(vm.envOr("MIN_COSINE_TRUST_BPS", int256(DEFAULT_MIN_COSINE_TRUST_BPS)));

        vm.startBroadcast();
        registry = new EvoEpochRegistry(
            pouiSettlement,
            siToken,
            governor,
            initialVerifier,
            baseBackboneSha256,
            tensorBasisSha256,
            maxL2NormMicro,
            minCosineTrustBps
        );
        vm.stopBroadcast();

        console2.log("EvoEpochRegistry deployed:", address(registry));
        console2.log("  chainId:", block.chainid);
        console2.log("  pouiSettlement:", pouiSettlement);
        console2.log("  siToken:", siToken);
        console2.log("  governor:", governor);
        console2.log("  initialVerifier:", initialVerifier);
        console2.logBytes32(baseBackboneSha256);
        console2.logBytes32(tensorBasisSha256);
        console2.log("  maxL2NormMicro:", maxL2NormMicro);
        console2.logInt(minCosineTrustBps);
    }

    /// @notice Build deterministic SafeSingletonFactory CREATE2 calldata and predicted address
    ///         for Hanzo Mainnet (36963). Works identically from Treasury Safe `execTransaction`
    ///         (operation = 0 CALL) or any Pure-PQ `0x50` EOA calling `SAFE_SINGLETON_FACTORY`.
    function buildCreate2Call(
        address pouiSettlement,
        address siToken,
        address governor,
        address initialVerifier,
        bytes32 baseBackboneSha256,
        bytes32 tensorBasisSha256,
        uint32 maxL2NormMicro,
        int16 minCosineTrustBps,
        bytes32 salt
    )
        public
        pure
        returns (address predicted, bytes memory initCode, bytes memory factoryCalldata)
    {
        initCode = abi.encodePacked(
            type(EvoEpochRegistry).creationCode,
            abi.encode(
                pouiSettlement,
                siToken,
                governor,
                initialVerifier,
                baseBackboneSha256,
                tensorBasisSha256,
                maxL2NormMicro,
                minCosineTrustBps
            )
        );
        factoryCalldata = abi.encodePacked(salt, initCode);
        predicted = address(
            uint160(
                uint256(keccak256(abi.encodePacked(bytes1(0xff), SAFE_SINGLETON_FACTORY, salt, keccak256(initCode))))
            )
        );
    }

    /// @notice Emit the verified Hanzo Mainnet (36963) CREATE2 deployment artifact JSON without broadcasting.
    function writeMainnetCreate2Plan() external returns (address predicted) {
        bytes memory initCode;
        bytes memory factoryCalldata;
        (predicted, initCode, factoryCalldata) = buildCreate2Call(
            MAINNET_POUI_SETTLEMENT,
            MAINNET_SI_TOKEN,
            MAINNET_TIMELOCK,
            MAINNET_SAFE,
            DEFAULT_BASE_BACKBONE_SHA256,
            DEFAULT_TENSOR_BASIS_SHA256,
            DEFAULT_MAX_L2_NORM_MICRO,
            DEFAULT_MIN_COSINE_TRUST_BPS,
            MAINNET_SALT
        );

        string memory k = "evo";
        vm.serializeUint(k, "chainId", uint256(36_963));
        vm.serializeString(k, "contract", "EvoEpochRegistry");
        vm.serializeAddress(k, "factory", SAFE_SINGLETON_FACTORY);
        vm.serializeAddress(k, "safe", MAINNET_SAFE);
        vm.serializeUint(k, "safeOperation", uint256(0));
        vm.serializeUint(k, "value", uint256(0));
        vm.serializeBytes32(k, "salt", MAINNET_SALT);
        vm.serializeAddress(k, "predictedAddress", predicted);
        vm.serializeAddress(k, "pouiSettlement", MAINNET_POUI_SETTLEMENT);
        vm.serializeAddress(k, "siToken", MAINNET_SI_TOKEN);
        vm.serializeAddress(k, "governor", MAINNET_TIMELOCK);
        vm.serializeAddress(k, "initialVerifier", MAINNET_SAFE);
        vm.serializeBytes32(k, "baseBackboneSha256", DEFAULT_BASE_BACKBONE_SHA256);
        vm.serializeBytes32(k, "tensorBasisSha256", DEFAULT_TENSOR_BASIS_SHA256);
        vm.serializeUint(k, "maxL2NormMicro", uint256(DEFAULT_MAX_L2_NORM_MICRO));
        vm.serializeInt(k, "minCosineTrustBps", int256(DEFAULT_MIN_COSINE_TRUST_BPS));
        vm.serializeBytes32(k, "initCodeKeccak256", keccak256(initCode));
        vm.serializeBytes32(k, "initCodeSha256", sha256(initCode));
        vm.serializeUint(k, "initCodeLength", initCode.length);
        string memory json = vm.serializeBytes(k, "factoryCalldata", factoryCalldata);

        vm.writeJson(json, "deployments/mainnet/evo-epoch-registry-create2.json");
        console2.log("Wrote deployments/mainnet/evo-epoch-registry-create2.json");
        console2.log("  predictedAddress:", predicted);
        console2.logBytes32(keccak256(initCode));
    }
}
