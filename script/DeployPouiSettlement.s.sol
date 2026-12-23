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
    /// @notice Canonical EIP-2470 / Safe Singleton Factory deployed at genesis on Hanzo L1 (36963).
    address public constant SAFE_SINGLETON_FACTORY = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;

    /// @notice Deterministic CREATE2 salt for Hanzo Mainnet PouiSettlement v1.
    bytes32 public constant MAINNET_SALT = keccak256("hanzo.poui.settlement.v1");

    /// @notice Canonical Hanzo Mainnet (36963) genesis contract addresses.
    address public constant MAINNET_SI_TOKEN = 0xEeC3Aa8Ab4656E06E1bd0824C2E2D33929973709;
    address public constant MAINNET_TIMELOCK = 0x940fDFaEF5707529f868C777352917850A5F7339;
    address public constant MAINNET_SAFE = 0xf20a4A55C634F793CB69173768Dd948B15A65915;
    uint256 public constant DEFAULT_EPOCH_BUDGET_WEI = 100_000 ether;
    uint64 public constant DEFAULT_EPOCH_DURATION = 1 days;

    function run() external returns (PouiSettlement settlement) {
        address siToken = vm.envOr("SI_TOKEN", address(0));
        address governor = vm.envAddress("GOVERNOR");
        address initialVerifier = vm.envOr("INITIAL_VERIFIER", msg.sender);
        uint256 epochBudgetWei = vm.envOr("EPOCH_BUDGET_WEI", DEFAULT_EPOCH_BUDGET_WEI);
        uint64 epochDuration = uint64(vm.envOr("EPOCH_DURATION", uint256(DEFAULT_EPOCH_DURATION)));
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

    /// @notice Build deterministic SafeSingletonFactory CREATE2 calldata and predicted address
    ///         for Hanzo Mainnet (36963). Works identically from Treasury Safe `execTransaction`
    ///         (operation = 0 CALL) or any Pure-PQ `0x50` EOA calling `SAFE_SINGLETON_FACTORY`.
    function buildCreate2Call(
        address siToken,
        address governor,
        address initialVerifier,
        uint256 epochBudgetWei,
        uint64 epochDuration,
        bytes32 salt
    )
        public
        pure
        returns (address predicted, bytes memory initCode, bytes memory factoryCalldata)
    {
        initCode = abi.encodePacked(
            type(PouiSettlement).creationCode,
            abi.encode(siToken, governor, initialVerifier, epochBudgetWei, epochDuration)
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
            MAINNET_SI_TOKEN,
            MAINNET_TIMELOCK,
            MAINNET_SAFE,
            DEFAULT_EPOCH_BUDGET_WEI,
            DEFAULT_EPOCH_DURATION,
            MAINNET_SALT
        );

        string memory k = "poui";
        vm.serializeUint(k, "chainId", uint256(36_963));
        vm.serializeString(k, "contract", "PouiSettlement");
        vm.serializeAddress(k, "factory", SAFE_SINGLETON_FACTORY);
        vm.serializeAddress(k, "safe", MAINNET_SAFE);
        vm.serializeUint(k, "safeOperation", uint256(0));
        vm.serializeUint(k, "value", uint256(0));
        vm.serializeBytes32(k, "salt", MAINNET_SALT);
        vm.serializeAddress(k, "predictedAddress", predicted);
        vm.serializeAddress(k, "siToken", MAINNET_SI_TOKEN);
        vm.serializeAddress(k, "governor", MAINNET_TIMELOCK);
        vm.serializeAddress(k, "initialVerifier", MAINNET_SAFE);
        vm.serializeUint(k, "epochBudgetWei", DEFAULT_EPOCH_BUDGET_WEI);
        vm.serializeUint(k, "epochDuration", uint256(DEFAULT_EPOCH_DURATION));
        vm.serializeBytes32(k, "initCodeKeccak256", keccak256(initCode));
        vm.serializeBytes32(k, "initCodeSha256", sha256(initCode));
        vm.serializeUint(k, "initCodeLength", initCode.length);
        string memory json = vm.serializeBytes(k, "factoryCalldata", factoryCalldata);

        vm.writeJson(json, "deployments/mainnet/poui-settlement-create2.json");
        console2.log("Wrote deployments/mainnet/poui-settlement-create2.json");
        console2.log("  predictedAddress:", predicted);
        console2.logBytes32(keccak256(initCode));
    }
}
