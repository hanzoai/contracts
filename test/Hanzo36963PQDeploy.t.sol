// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {DeployHanzo36963PQ, ISafeProxyFactoryView} from "../script/DeployHanzo36963PQ.s.sol";
import {AutoVeLockFactory} from "../src/governance/AutoVeLockFactory.sol";
import {HanzoTokenomics2T, LinearVestingVaultV1} from "../src/governance/LinearVestingVaultV1.sol";
import {NetworkParamsV1} from "../src/governance/NetworkParamsV1.sol";
import {PoAISettlementV1} from "../src/poai/PoAISettlementV1.sol";
import {FaultProofSlasherV1} from "../src/poai/FaultProofSlasherV1.sol";

interface ISafeV15View {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function VERSION() external view returns (string memory);
    function nonce() external view returns (uint256);
}

/// @title Hanzo36963PQDeployTest
/// @notice End-to-end Foundry verification of the Hanzo Mainnet (36963) Wave-0 / Epoch-0
///         0x50 PQ CREATE2 deployment plan (`script/DeployHanzo36963PQ.s.sol` and
///         `deployments/mainnet/hanzo-36963-plan.json`).
contract Hanzo36963PQDeployTest is Test {
    DeployHanzo36963PQ internal planner;

    /// @notice Golden HIP-0085 ML-DSA-65 sender address (seed = [0x11; 32], matching lux-evm pq_tx.rs).
    address internal constant PQ_DEPLOYER = 0x879d9CB8a08b5CA7fE643De117D9055DDB55DF35;

    function setUp() public {
        vm.chainId(36_963);
        vm.warp(1_798_329_600);
        planner = new DeployHanzo36963PQ();

        // Install exact Block-0 Safe v1.5.0 predeploys from deployments/safe-predeploys.json
        string memory j = vm.readFile("deployments/safe-predeploys.json");
        address singletonFactory = vm.parseJsonAddress(j, ".safeSingletonFactory.address");
        bytes memory sfRuntime = vm.parseJsonBytes(j, ".safeSingletonFactory.code");
        bytes32 sfHash = vm.parseJsonBytes32(j, ".safeSingletonFactory.codehash");
        assertEq(singletonFactory, planner.SAFE_SINGLETON_FACTORY());
        assertEq(keccak256(sfRuntime), sfHash);

        vm.etch(singletonFactory, sfRuntime);
        vm.setNonce(singletonFactory, 1);

        string[3] memory names = ["safeL2Singleton", "safeProxyFactory", "safeFallbackHandler"];
        for (uint256 i; i < 3; ++i) {
            address expected = vm.parseJsonAddress(j, string.concat(".", names[i], ".address"));
            bytes32 codehash = vm.parseJsonBytes32(j, string.concat(".", names[i], ".codehash"));
            bytes memory initcode = vm.parseJsonBytes(j, string.concat(".", names[i], ".initcode"));
            (bool ok, bytes memory ret) = singletonFactory.call(abi.encodePacked(bytes32(0), initcode));
            assertTrue(ok, "singleton factory deploy");
            assertEq(ret.length, 20);
            assertEq(address(bytes20(ret)), expected);
            assertEq(expected.codehash, codehash);
        }
    }

    function test_safeProxyCreationCodeMatchesBlock0Factory() public view {
        bytes memory liveCode = ISafeProxyFactoryView(planner.SAFE_PROXY_FACTORY()).proxyCreationCode();
        assertEq(keccak256(liveCode), keccak256(planner.SAFE_PROXY_CREATION_CODE()));
        assertEq(liveCode.length, 438);
    }

    function test_existingCompanySafePredictionMatchesLiveBlock0() public {
        (address predicted,) = planner.predictSafeProxy(planner.SALT_COMPANY_SAFE());
        assertEq(predicted, planner.HANZO_COMPANY_SAFE());
        assertEq(predicted, 0xf20a4A55C634F793CB69173768Dd948B15A65915);

        bytes memory init = planner.safeInitializer(planner.SAFE_OWNER(), planner.SAFE_FALLBACK_HANDLER());
        address deployed = ISafeProxyFactoryView(planner.SAFE_PROXY_FACTORY())
            .createProxyWithNonce(planner.SAFE_L2_SINGLETON(), init, uint256(planner.SALT_COMPANY_SAFE()));
        assertEq(deployed, 0xf20a4A55C634F793CB69173768Dd948B15A65915);
    }

    function test_wave0_allSevenStagedTransactionsDeployAtExactPredictedAddresses() public {
        DeployHanzo36963PQ.WavePlan memory p = planner.buildWavePlan();

        // Execute every staged tx from the simulated HIP-0085 ML-DSA-65 0x50 EOA.
        vm.startPrank(PQ_DEPLOYER);

        // 0. hanzo.dao.safe.v1 via Block-0 SafeProxyFactory
        {
            (bool ok, bytes memory ret) = p.daoSafe.target.call(p.daoSafe.calldataBytes);
            assertTrue(ok, "daoSafe createProxyWithNonce failed");
            address deployed = abi.decode(ret, (address));
            assertEq(deployed, p.daoSafe.predicted, "hanzo.dao.safe.v1 address mismatch");
            assertEq(deployed, 0x095461BC10B5232D808950C0Ac95BFEddEB0E293, "canonical hanzo.dao.safe.v1");
            assertTrue(deployed != planner.HANZO_COMPANY_SAFE(), "dao safe must differ from company safe");

            ISafeV15View safe = ISafeV15View(deployed);
            address[] memory owners = safe.getOwners();
            assertEq(owners.length, 1);
            assertEq(owners[0], planner.SAFE_OWNER());
            assertEq(safe.getThreshold(), 1);
            assertEq(safe.nonce(), 0);
            assertEq(safe.VERSION(), "1.5.0");
        }

        // 1. NetworkParamsV1 via EIP-2470 SafeSingletonFactory
        {
            address deployed = _execEip2470(p.networkParams);
            NetworkParamsV1 params = NetworkParamsV1(deployed);
            assertEq(params.NETWORK_ID(), 36_963);
            assertEq(params.TIMELOCK(), planner.TIMELOCK());
            assertEq(params.GUARDIAN(), p.daoSafe.predicted);
            assertEq(params.epoch(), 1);
            assertEq(params.activeFeeGas().gasLimit, 30_000_000);
            assertEq(params.activeFeeGas().minBaseFee, 25 gwei);
            assertEq(params.activePoAI().era0Cap, 450_000_000_000 ether);
            assertEq(params.activePoAI().userSplitBps, 7000);
            assertEq(params.activePoAI().providerSplitBps, 3000);
        }

        // 2. LinearVestingVaultV1 — DAO 1T (100y HALVING_4Y_ANNUAL_STEP)
        {
            address deployed = _execEip2470(p.daoVestingVault);
            LinearVestingVaultV1 vault = LinearVestingVaultV1(payable(deployed));
            assertEq(vault.beneficiary(), p.daoSafe.predicted);
            assertEq(vault.START(), planner.VESTING_START());
            assertEq(vault.DURATION(), HanzoTokenomics2T.VEST_100Y);
            assertEq(vault.CLIFF(), 0);
            assertEq(uint8(vault.CURVE()), uint8(LinearVestingVaultV1.Curve.HALVING_4Y_ANNUAL_STEP));
        }

        // 3. LinearVestingVaultV1 — Company 100B (4y LINEAR)
        {
            address deployed = _execEip2470(p.companyVestingVault);
            LinearVestingVaultV1 vault = LinearVestingVaultV1(payable(deployed));
            assertEq(vault.beneficiary(), planner.HANZO_COMPANY_SAFE());
            assertEq(vault.START(), planner.VESTING_START());
            assertEq(vault.DURATION(), HanzoTokenomics2T.VEST_4Y);
            assertEq(vault.CLIFF(), 0);
            assertEq(uint8(vault.CURVE()), uint8(LinearVestingVaultV1.Curve.LINEAR));
        }

        // 4. AutoVeLockFactory wired to live Block-0 WAI, GovMinter, SI, xSI, veSI
        {
            address deployed = _execEip2470(p.autoVeLockFactory);
            AutoVeLockFactory factory = AutoVeLockFactory(deployed);
            assertEq(factory.wai(), planner.WAI());
            assertEq(factory.govMinter(), planner.GOV_MINTER());
            assertEq(factory.si(), planner.SI());
            assertEq(factory.xSI(), planner.XSI());
            assertEq(factory.veSI(), planner.VESI());
            assertEq(factory.implementation(), p.predictedVeLockerImpl);
            assertEq(factory.predictLocker(planner.HANZO_COMPANY_SAFE()), p.predictedCompanySafeLocker);
            assertEq(factory.predictLocker(p.daoSafe.predicted), p.predictedDaoSafeLocker);
        }

        // 5. PoAISettlementV1 (HIP-1482: payoutsEnabled = false by default)
        {
            address deployed = _execEip2470(p.poaiSettlement);
            PoAISettlementV1 settlement = PoAISettlementV1(payable(deployed));
            assertEq(settlement.governor(), planner.TIMELOCK());
            assertTrue(settlement.authorizedRelayers(p.daoSafe.predicted));
            assertEq(settlement.appId(), settlement.DEFAULT_APP_ID());
            assertFalse(settlement.payoutsEnabled(), "HIP-1482: payoutsEnabled MUST default to false");
        }

        // 6. FaultProofSlasherV1 (HIP-1482: slashingEnabled = false by default)
        {
            address deployed = _execEip2470(p.faultProofSlasher);
            FaultProofSlasherV1 slasher = FaultProofSlasherV1(payable(deployed));
            assertEq(slasher.governor(), planner.TIMELOCK());
            assertEq(slasher.minBondWei(), planner.SLASHER_MIN_BOND_WEI());
            assertEq(slasher.unbondDelay(), planner.SLASHER_UNBOND_DELAY());
            assertFalse(slasher.slashingEnabled(), "HIP-1482: slashingEnabled MUST default to false");
        }

        vm.stopPrank();
    }

    function test_committedPlanJsonMatchesComputedAddressesAndCalldata() public view {
        string memory path = "deployments/mainnet/hanzo-36963-plan.json";
        if (!vm.exists(path)) return;

        string memory j = vm.readFile(path);
        DeployHanzo36963PQ.WavePlan memory p = planner.buildWavePlan();

        assertEq(vm.parseJsonUint(j, ".chainId"), 36_963);
        assertEq(vm.parseJsonAddress(j, ".create2Factory"), planner.SAFE_SINGLETON_FACTORY());
        assertEq(vm.parseJsonAddress(j, ".safes.dao.address"), p.daoSafe.predicted);
        assertEq(vm.parseJsonAddress(j, ".safes.company.address"), planner.HANZO_COMPANY_SAFE());
        assertEq(vm.parseJsonAddress(j, ".contracts.hanzoDaoSafeV1"), p.daoSafe.predicted);
        assertEq(vm.parseJsonAddress(j, ".contracts.networkParamsV1"), p.networkParams.predicted);
        assertEq(vm.parseJsonAddress(j, ".contracts.daoVestingVault100y"), p.daoVestingVault.predicted);
        assertEq(vm.parseJsonAddress(j, ".contracts.companyVestingVault4y"), p.companyVestingVault.predicted);
        assertEq(vm.parseJsonAddress(j, ".contracts.autoVeLockFactory"), p.autoVeLockFactory.predicted);
        assertEq(vm.parseJsonAddress(j, ".contracts.veLockerImplementation"), p.predictedVeLockerImpl);
        assertEq(vm.parseJsonAddress(j, ".contracts.poaiSettlementV1"), p.poaiSettlement.predicted);
        assertEq(vm.parseJsonAddress(j, ".contracts.faultProofSlasherV1"), p.faultProofSlasher.predicted);

        assertEq(keccak256(vm.parseJsonBytes(j, ".transactions[0].data")), keccak256(p.daoSafe.calldataBytes));
        assertEq(keccak256(vm.parseJsonBytes(j, ".transactions[1].data")), keccak256(p.networkParams.calldataBytes));
        assertEq(keccak256(vm.parseJsonBytes(j, ".transactions[2].data")), keccak256(p.daoVestingVault.calldataBytes));
        assertEq(
            keccak256(vm.parseJsonBytes(j, ".transactions[3].data")), keccak256(p.companyVestingVault.calldataBytes)
        );
        assertEq(keccak256(vm.parseJsonBytes(j, ".transactions[4].data")), keccak256(p.autoVeLockFactory.calldataBytes));
        assertEq(keccak256(vm.parseJsonBytes(j, ".transactions[5].data")), keccak256(p.poaiSettlement.calldataBytes));
        assertEq(keccak256(vm.parseJsonBytes(j, ".transactions[6].data")), keccak256(p.faultProofSlasher.calldataBytes));
    }

    function _execEip2470(DeployHanzo36963PQ.Step memory s) internal returns (address deployed) {
        assertEq(s.target, planner.SAFE_SINGLETON_FACTORY());
        (bool ok, bytes memory ret) = s.target.call(s.calldataBytes);
        assertTrue(ok, string.concat("EIP-2470 deploy failed: ", s.name));
        assertEq(ret.length, 20, "EIP-2470 must return 20-byte address");
        deployed = address(bytes20(ret));
        assertEq(deployed, s.predicted, string.concat("CREATE2 prediction mismatch: ", s.name));
        assertGt(deployed.code.length, 0, string.concat("empty runtime code: ", s.name));
    }
}
