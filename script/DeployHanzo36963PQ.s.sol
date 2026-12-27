// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {AutoVeLockFactory} from "../src/governance/AutoVeLockFactory.sol";
import {HanzoTokenomics2T, LinearVestingVaultV1} from "../src/governance/LinearVestingVaultV1.sol";
import {NetworkParamsPresets, NetworkParamsV1} from "../src/governance/NetworkParamsV1.sol";
import {PoAISettlementV1} from "../src/poai/PoAISettlementV1.sol";
import {FaultProofSlasherV1} from "../src/poai/FaultProofSlasherV1.sol";

interface ISafeProxyFactoryView {
    function createProxyWithNonce(
        address singleton,
        bytes calldata initializer,
        uint256 saltNonce
    )
        external
        returns (address proxy);

    function proxyCreationCode() external pure returns (bytes memory);
}

/// @title DeployHanzo36963PQ
/// @notice Deterministic Epoch-0 / Wave-0 CREATE2 planner for Hanzo Mainnet (`chainId 36963`,
///         `pqOnlyTimestamp: 0`, `disableEcrecover: false`, EIP-2470 `0x914d7Fec...` pre-deployed).
/// @dev Purely predicts exact deterministic CREATE2 addresses and stages exact calldata for
///      EIP-2718 `0x50` ML-DSA-65 signed transactions. Never broadcasts directly.
///
///      Run (read-only plan generation):
///        forge script script/DeployHanzo36963PQ.s.sol --sig 'writePlan()'
contract DeployHanzo36963PQ is Script {
    // -------------------------------------------------------------------------
    // Live Block-0 Verified Hanzo Mainnet (36963) Genesis Constants
    // -------------------------------------------------------------------------

    uint64 public constant CHAIN_ID = 36_963;
    bytes32 public constant GENESIS_BLOCK_HASH = 0x1ca1d0b12bba5894a57a6cbaf20f774e0659bafed4c2f2d1ddd6f1eed8ac3c9c;
    uint64 public constant GENESIS_TIMESTAMP = 1_797_120_000;

    /// @notice Aligned with LUX (96369) and ZOO (200200) 2T vesting start (2026-12-27T00:00:00Z).
    uint64 public constant VESTING_START = 1_798_329_600;

    /// @notice Canonical EIP-2470 SafeSingletonFactory (69 bytes, live at Block 0 on 36963).
    address public constant SAFE_SINGLETON_FACTORY = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;

    /// @notice Canonical Safe v1.5.0 predeploys (live at Block 0 on 36963).
    address public constant SAFE_L2_SINGLETON = 0xEdd160fEBBD92E350D4D398fb636302fccd67C7e;
    address public constant SAFE_PROXY_FACTORY = 0x14F2982D601c9458F93bd70B218933A6f8165e7b;
    address public constant SAFE_FALLBACK_HANDLER = 0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4;

    /// @notice Bootstrap 1/1 Safe owner across lux.network, zoo.network, and hanzo.network.
    address public constant SAFE_OWNER = HanzoTokenomics2T.BOOTSTRAP_SAFE_OWNER;

    /// @notice Existing Block-0 Company Safe (`hanzo.safe.v1`, 1/1 `0x9011`, `81,314 AI`).
    address public constant HANZO_COMPANY_SAFE = HanzoTokenomics2T.HANZO_CORP_SAFE;

    /// @notice Live Block-0 HanzoGenesis governance & token contracts on 36963.
    address public constant TIMELOCK = 0x940fDFaEF5707529f868C777352917850A5F7339;
    address public constant WAI = 0x0167D15BA5fAfB7138047963aE17baDA3B4A0a06;
    address public constant SI = 0xEeC3Aa8Ab4656E06E1bd0824C2E2D33929973709;
    address public constant XSI = 0x2fF919BeF0B21DB5F727c8B3689b3ef4a1B9a7A3;
    address public constant VESI = 0xDbcb89907934670b3f88EFC815Bc51ae0A132E1b;
    address public constant GOVERNOR = 0x97a6462572afbe1EfB95E1Ba45475b7417301621;
    address public constant POAI_PARAMS = 0xeAF28177c267b0C989E41C07794Def7A6d8b62FC;
    address public constant GOV_MINTER = 0x65ab6AB13aA15cF5F6bE54C8659ae458B00FC82F;
    address public constant GUARDIAN = 0xA9936CB5a71838a2F1f4291434Be2d088E7aBD02;

    // -------------------------------------------------------------------------
    // Deterministic Salts & Constructor Parameters
    // -------------------------------------------------------------------------

    bytes32 public constant SALT_COMPANY_SAFE = keccak256("hanzo.safe.v1");
    bytes32 public constant SALT_DAO_SAFE = keccak256("hanzo.dao.safe.v1");
    bytes32 public constant SALT_NETWORK_PARAMS = keccak256("hanzo.network-params.v1");
    bytes32 public constant SALT_DAO_VESTING_100Y = keccak256("hanzo.vesting.dao-100y.v1");
    bytes32 public constant SALT_COMPANY_VESTING_4Y = keccak256("hanzo.vesting.company-4y.v1");
    bytes32 public constant SALT_AUTO_VE_LOCK_FACTORY = keccak256("hanzo.governance.auto-ve-lock-factory.v1");
    bytes32 public constant SALT_POAI_SETTLEMENT = keccak256("hanzo.poai.settlement.v1");
    bytes32 public constant SALT_FAULT_PROOF_SLASHER = keccak256("hanzo.poai.fault-proof-slasher.v1");

    /// @notice FaultProofSlasherV1 constructor defaults aligned with `NetworkParamsPresets.hanzoMainnet()`.
    uint256 public constant SLASHER_MIN_BOND_WEI = 1000 ether;
    uint64 public constant SLASHER_UNBOND_DELAY = 7 days;

    // -------------------------------------------------------------------------
    // SafeProxy v1.5.0 Creation Code (verified against live SafeProxyFactory.proxyCreationCode())
    // -------------------------------------------------------------------------

    /// @dev Exact creation bytecode returned by SafeProxyFactory v1.5.0 (`0x14F2982D...`)
    ///      `proxyCreationCode()`. Cross-checked in tests against the real Block-0 factory.
    bytes public constant SAFE_PROXY_CREATION_CODE =
        hex"608060405234801561001057600080fd5b506040516101b63803806101b68339818101604052602081101561003357600080fd5b8101908080519060200190929190505050600073ffffffffffffffffffffffffffffffffffffffff168173ffffffffffffffffffffffffffffffffffffffff1614156100ca576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004018080602001828103825260228152602001806101946022913960400191505060405180910390fd5b806000806101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff16021790555050607b806101196000396000f3fe608060405260005463a619486e60003560e01c14156024578060601b606c5260206060f35b3660008037600080366000845af43d6000803e806040573d6000fd5b3d6000f3fea2646970667358221220e61834ebd2d8cd909d362bf67c47ef58fd665df38e6dd036ce65611101d072e964736f6c63430007060033496e76616c69642073696e676c65746f6e20616464726573732070726f7669646564";

    struct Step {
        string name;
        string contractName;
        address target;
        bytes32 salt;
        address predicted;
        uint64 gasLimit;
        bytes32 initCodeKeccak256;
        uint256 initCodeLength;
        bytes calldataBytes;
    }

    struct WavePlan {
        Step daoSafe;
        Step networkParams;
        Step daoVestingVault;
        Step companyVestingVault;
        Step autoVeLockFactory;
        Step poaiSettlement;
        Step faultProofSlasher;
        address predictedVeLockerImpl;
        address predictedCompanySafeLocker;
        address predictedDaoSafeLocker;
    }

    // -------------------------------------------------------------------------
    // Safe Proxy Helpers
    // -------------------------------------------------------------------------

    function safeInitializer(address owner, address fallbackHandler) public pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        owners[0] = owner;
        return abi.encodeWithSignature(
            "setup(address[],uint256,address,bytes,address,address,uint256,address)",
            owners,
            1,
            address(0),
            bytes(""),
            fallbackHandler,
            address(0),
            0,
            address(0)
        );
    }

    function predictSafeProxy(bytes32 saltNonce) public pure returns (address predicted, bytes memory initCode) {
        bytes memory initializer = safeInitializer(SAFE_OWNER, SAFE_FALLBACK_HANDLER);
        bytes32 effectiveSalt = keccak256(abi.encodePacked(keccak256(initializer), uint256(saltNonce)));
        initCode = abi.encodePacked(SAFE_PROXY_CREATION_CODE, uint256(uint160(SAFE_L2_SINGLETON)));
        predicted = _computeCreate2(SAFE_PROXY_FACTORY, effectiveSalt, keccak256(initCode));
    }

    // -------------------------------------------------------------------------
    // Full Wave-0 Plan Builder (Pure / Deterministic)
    // -------------------------------------------------------------------------

    function buildWavePlan() public pure returns (WavePlan memory p) {
        // Sanity check: live hanzo.safe.v1 MUST match our SafeProxyFactory CREATE2 formula.
        (address checkCompanySafe,) = predictSafeProxy(SALT_COMPANY_SAFE);
        require(checkCompanySafe == HANZO_COMPANY_SAFE, "hanzo.safe.v1 prediction mismatch");

        // 0. hanzo.dao.safe.v1 (1/1 0x9011, Zoo Labs Foundation Inc) via Block-0 SafeProxyFactory
        {
            bytes memory init = safeInitializer(SAFE_OWNER, SAFE_FALLBACK_HANDLER);
            (address daoSafeAddr, bytes memory proxyInitCode) = predictSafeProxy(SALT_DAO_SAFE);
            p.daoSafe = Step({
                name: "hanzo.dao.safe.v1",
                contractName: "SafeProxy (v1.5.0)",
                target: SAFE_PROXY_FACTORY,
                salt: SALT_DAO_SAFE,
                predicted: daoSafeAddr,
                gasLimit: 500_000,
                initCodeKeccak256: keccak256(proxyInitCode),
                initCodeLength: proxyInitCode.length,
                calldataBytes: abi.encodeWithSelector(
                    ISafeProxyFactoryView.createProxyWithNonce.selector, SAFE_L2_SINGLETON, init, uint256(SALT_DAO_SAFE)
                )
            });
        }

        // 1. NetworkParamsV1 (36963, timelock = Block-0 Timelock, guardian = hanzo.dao.safe.v1)
        {
            bytes memory initCode = abi.encodePacked(
                type(NetworkParamsV1).creationCode,
                abi.encode(CHAIN_ID, TIMELOCK, p.daoSafe.predicted, NetworkParamsPresets.hanzoMainnet())
            );
            p.networkParams =
                _eip2470Step("networkParamsV1", "NetworkParamsV1", SALT_NETWORK_PARAMS, initCode, 3_500_000);
        }

        // 2. LinearVestingVaultV1 — DAO 1T (VEST_100Y, HALVING_4Y_ANNUAL_STEP, beneficiary = hanzo.dao.safe.v1)
        {
            bytes memory initCode = abi.encodePacked(
                type(LinearVestingVaultV1).creationCode,
                abi.encode(
                    p.daoSafe.predicted,
                    VESTING_START,
                    HanzoTokenomics2T.VEST_100Y,
                    uint64(0),
                    LinearVestingVaultV1.Curve.HALVING_4Y_ANNUAL_STEP
                )
            );
            p.daoVestingVault =
                _eip2470Step("daoVestingVault100y", "LinearVestingVaultV1", SALT_DAO_VESTING_100Y, initCode, 2_500_000);
        }

        // 3. LinearVestingVaultV1 — Company 100B (VEST_4Y, LINEAR, beneficiary = hanzo.safe.v1)
        {
            bytes memory initCode = abi.encodePacked(
                type(LinearVestingVaultV1).creationCode,
                abi.encode(
                    HANZO_COMPANY_SAFE,
                    VESTING_START,
                    HanzoTokenomics2T.VEST_4Y,
                    uint64(0),
                    LinearVestingVaultV1.Curve.LINEAR
                )
            );
            p.companyVestingVault = _eip2470Step(
                "companyVestingVault4y", "LinearVestingVaultV1", SALT_COMPANY_VESTING_4Y, initCode, 2_500_000
            );
        }

        // 4. AutoVeLockFactory wired to live Block-0 WAI, GovMinter, SI, xSI, veSI
        {
            bytes memory initCode =
                abi.encodePacked(type(AutoVeLockFactory).creationCode, abi.encode(WAI, GOV_MINTER, SI, XSI, VESI));
            p.autoVeLockFactory =
                _eip2470Step("autoVeLockFactory", "AutoVeLockFactory", SALT_AUTO_VE_LOCK_FACTORY, initCode, 3_500_000);
            p.predictedVeLockerImpl = _computeCreateNonce1(p.autoVeLockFactory.predicted);
            p.predictedCompanySafeLocker =
                _predictErc1167Clone(p.predictedVeLockerImpl, HANZO_COMPANY_SAFE, p.autoVeLockFactory.predicted);
            p.predictedDaoSafeLocker =
                _predictErc1167Clone(p.predictedVeLockerImpl, p.daoSafe.predicted, p.autoVeLockFactory.predicted);
        }

        // 5. PoAISettlementV1 (governor = Timelock, initialRelayer = hanzo.dao.safe.v1, default appId; payoutsEnabled = false)
        {
            bytes memory initCode = abi.encodePacked(
                type(PoAISettlementV1).creationCode, abi.encode(TIMELOCK, p.daoSafe.predicted, bytes32(0))
            );
            p.poaiSettlement =
                _eip2470Step("poaiSettlementV1", "PoAISettlementV1", SALT_POAI_SETTLEMENT, initCode, 4_500_000);
        }

        // 6. FaultProofSlasherV1 (governor = Timelock, minBond = 1000 AI, unbondDelay = 7d; slashingEnabled = false)
        {
            bytes memory initCode = abi.encodePacked(
                type(FaultProofSlasherV1).creationCode, abi.encode(TIMELOCK, SLASHER_MIN_BOND_WEI, SLASHER_UNBOND_DELAY)
            );
            p.faultProofSlasher = _eip2470Step(
                "faultProofSlasherV1", "FaultProofSlasherV1", SALT_FAULT_PROOF_SLASHER, initCode, 4_500_000
            );
        }
    }

    /// @notice Writes `deployments/mainnet/hanzo-36963-plan.json` (read-only / dry-run, never broadcasts).
    function writePlan() external returns (WavePlan memory p) {
        p = buildWavePlan();

        // Serialize safes
        string memory daoSafeObj = "safe_dao";
        vm.serializeString(daoSafeObj, "entity", "Zoo Labs Foundation Inc");
        vm.serializeString(daoSafeObj, "saltLabel", "hanzo.dao.safe.v1");
        vm.serializeBytes32(daoSafeObj, "salt", SALT_DAO_SAFE);
        vm.serializeAddress(daoSafeObj, "owner", SAFE_OWNER);
        vm.serializeUint(daoSafeObj, "threshold", 1);
        vm.serializeString(daoSafeObj, "status", "planned-wave0");
        string memory daoSafeJson = vm.serializeAddress(daoSafeObj, "address", p.daoSafe.predicted);

        string memory compSafeObj = "safe_company";
        vm.serializeString(compSafeObj, "entity", "Hanzo Industries, Inc.");
        vm.serializeString(compSafeObj, "saltLabel", "hanzo.safe.v1");
        vm.serializeBytes32(compSafeObj, "salt", SALT_COMPANY_SAFE);
        vm.serializeAddress(compSafeObj, "owner", SAFE_OWNER);
        vm.serializeUint(compSafeObj, "threshold", 1);
        vm.serializeString(compSafeObj, "balanceAI", "81314");
        vm.serializeString(compSafeObj, "status", "live-block0");
        string memory compSafeJson = vm.serializeAddress(compSafeObj, "address", HANZO_COMPANY_SAFE);

        string memory safesObj = "safes";
        vm.serializeString(safesObj, "dao", daoSafeJson);
        string memory safesJson = vm.serializeString(safesObj, "company", compSafeJson);

        // Serialize live Block-0 contracts
        string memory b0 = "block0";
        vm.serializeAddress(b0, "safeSingletonFactory", SAFE_SINGLETON_FACTORY);
        vm.serializeAddress(b0, "safeL2Singleton", SAFE_L2_SINGLETON);
        vm.serializeAddress(b0, "safeProxyFactory", SAFE_PROXY_FACTORY);
        vm.serializeAddress(b0, "safeFallbackHandler", SAFE_FALLBACK_HANDLER);
        vm.serializeAddress(b0, "hanzoSafeV1", HANZO_COMPANY_SAFE);
        vm.serializeAddress(b0, "timelock", TIMELOCK);
        vm.serializeAddress(b0, "wai", WAI);
        vm.serializeAddress(b0, "si", SI);
        vm.serializeAddress(b0, "xSI", XSI);
        vm.serializeAddress(b0, "veSI", VESI);
        vm.serializeAddress(b0, "governor", GOVERNOR);
        vm.serializeAddress(b0, "poaiParams", POAI_PARAMS);
        vm.serializeAddress(b0, "govMinter", GOV_MINTER);
        string memory block0Json = vm.serializeAddress(b0, "guardian", GUARDIAN);

        // Serialize predicted wave-0 contract addresses
        string memory c = "contracts";
        vm.serializeAddress(c, "hanzoDaoSafeV1", p.daoSafe.predicted);
        vm.serializeAddress(c, "networkParamsV1", p.networkParams.predicted);
        vm.serializeAddress(c, "daoVestingVault100y", p.daoVestingVault.predicted);
        vm.serializeAddress(c, "companyVestingVault4y", p.companyVestingVault.predicted);
        vm.serializeAddress(c, "autoVeLockFactory", p.autoVeLockFactory.predicted);
        vm.serializeAddress(c, "veLockerImplementation", p.predictedVeLockerImpl);
        vm.serializeAddress(c, "predictedCompanySafeLocker", p.predictedCompanySafeLocker);
        vm.serializeAddress(c, "predictedDaoSafeLocker", p.predictedDaoSafeLocker);
        vm.serializeAddress(c, "poaiSettlementV1", p.poaiSettlement.predicted);
        string memory contractsJson = vm.serializeAddress(c, "faultProofSlasherV1", p.faultProofSlasher.predicted);

        // Serialize vesting summary (matching lux-96369.json / zoo-200200.json schema)
        string memory v = "vesting";
        vm.serializeUint(v, "start", uint256(VESTING_START));
        vm.serializeUint(v, "daoDuration", uint256(HanzoTokenomics2T.VEST_100Y));
        vm.serializeString(v, "daoCurve", "HALVING_4Y_ANNUAL_STEP");
        vm.serializeString(v, "daoAllocationAI", "1000000000000");
        vm.serializeUint(v, "companyDuration", uint256(HanzoTokenomics2T.VEST_4Y));
        vm.serializeString(v, "companyCurve", "LINEAR");
        string memory vestingJson = vm.serializeString(v, "companyAllocationAI", "100000000000");

        // Serialize PQ transaction profile
        string memory pq = "pq";
        vm.serializeString(pq, "txType", "0x50");
        vm.serializeUint(pq, "sigScheme", 1);
        vm.serializeString(pq, "sigAlgorithm", "ML-DSA-65");
        vm.serializeString(pq, "context", "lux-evm-pq-tx-v1");
        vm.serializeUint(pq, "pqOnlyTimestamp", 0);
        string memory pqJson = vm.serializeBool(pq, "disableEcrecover", false);

        // Serialize ordered transaction array
        string[] memory txJsons = new string[](7);
        txJsons[0] = _serializeStep("tx0", 0, p.daoSafe);
        txJsons[1] = _serializeStep("tx1", 1, p.networkParams);
        txJsons[2] = _serializeStep("tx2", 2, p.daoVestingVault);
        txJsons[3] = _serializeStep("tx3", 3, p.companyVestingVault);
        txJsons[4] = _serializeStep("tx4", 4, p.autoVeLockFactory);
        txJsons[5] = _serializeStep("tx5", 5, p.poaiSettlement);
        txJsons[6] = _serializeStep("tx6", 6, p.faultProofSlasher);

        // Root document
        string memory root = "plan";
        vm.serializeString(root, "network", "hanzo");
        vm.serializeUint(root, "chainId", uint256(CHAIN_ID));
        vm.serializeString(root, "evmVersion", "cancun");
        vm.serializeBytes32(root, "genesisBlockHash", GENESIS_BLOCK_HASH);
        vm.serializeUint(root, "genesisTimestamp", uint256(GENESIS_TIMESTAMP));
        vm.serializeAddress(root, "create2Factory", SAFE_SINGLETON_FACTORY);
        vm.serializeString(root, "pqConfig", pqJson);
        vm.serializeString(root, "safes", safesJson);
        vm.serializeString(root, "liveBlock0", block0Json);
        vm.serializeString(root, "contracts", contractsJson);
        vm.serializeString(root, "vesting", vestingJson);
        string memory out = vm.serializeString(root, "transactions", txJsons);

        vm.writeJson(out, "deployments/mainnet/hanzo-36963-plan.json");

        console2.log("Wrote deployments/mainnet/hanzo-36963-plan.json");
        console2.log("  hanzo.dao.safe.v1     :", p.daoSafe.predicted);
        console2.log("  NetworkParamsV1       :", p.networkParams.predicted);
        console2.log("  DAO Vesting (100y)    :", p.daoVestingVault.predicted);
        console2.log("  Company Vesting (4y)  :", p.companyVestingVault.predicted);
        console2.log("  AutoVeLockFactory     :", p.autoVeLockFactory.predicted);
        console2.log("  VeLocker impl (n=1)   :", p.predictedVeLockerImpl);
        console2.log("  PoAISettlementV1      :", p.poaiSettlement.predicted);
        console2.log("  FaultProofSlasherV1   :", p.faultProofSlasher.predicted);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _eip2470Step(
        string memory name,
        string memory contractName,
        bytes32 salt,
        bytes memory initCode,
        uint64 gasLimit
    )
        internal
        pure
        returns (Step memory)
    {
        bytes32 initHash = keccak256(initCode);
        return Step({
            name: name,
            contractName: contractName,
            target: SAFE_SINGLETON_FACTORY,
            salt: salt,
            predicted: _computeCreate2(SAFE_SINGLETON_FACTORY, salt, initHash),
            gasLimit: gasLimit,
            initCodeKeccak256: initHash,
            initCodeLength: initCode.length,
            calldataBytes: abi.encodePacked(salt, initCode)
        });
    }

    function _serializeStep(string memory key, uint256 index, Step memory s) internal returns (string memory) {
        vm.serializeUint(key, "index", index);
        vm.serializeString(key, "name", s.name);
        vm.serializeString(key, "contract", s.contractName);
        vm.serializeAddress(key, "to", s.target);
        vm.serializeUint(key, "value", 0);
        vm.serializeUint(key, "gasLimit", uint256(s.gasLimit));
        vm.serializeBytes32(key, "salt", s.salt);
        vm.serializeAddress(key, "predictedAddress", s.predicted);
        vm.serializeBytes32(key, "initCodeKeccak256", s.initCodeKeccak256);
        vm.serializeUint(key, "initCodeLength", s.initCodeLength);
        return vm.serializeBytes(key, "data", s.calldataBytes);
    }

    function _computeCreate2(address deployer, bytes32 salt, bytes32 initCodeHash) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), deployer, salt, initCodeHash)))));
    }

    /// @dev Standard Ethereum RLP CREATE address for nonce = 1: keccak256(0xd6, 0x94, deployer, 0x01)[12:32].
    function _computeCreateNonce1(address deployer) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes2(0xd694), deployer, bytes1(0x01))))));
    }

    /// @dev Exact OpenZeppelin Clones.predictDeterministicAddress for ERC-1167 minimal proxy.
    function _predictErc1167Clone(address impl, address user, address factory) internal pure returns (address) {
        bytes memory cloneInit =
            abi.encodePacked(hex"3d602d80600a3d3981f3363d3d373d3d3d363d73", impl, hex"5af43d82803e903d91602b57fd5bf3");
        bytes32 salt = bytes32(uint256(uint160(user)));
        return _computeCreate2(factory, salt, keccak256(cloneInit));
    }
}
