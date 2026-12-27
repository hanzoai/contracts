// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {NetworkParamsPresets, NetworkParamsV1} from "../src/governance/NetworkParamsV1.sol";
import {DeployGovernanceParamsAndVesting} from "../script/DeployGovernanceParamsAndVesting.s.sol";

contract NetworkParamsV1Test is Test {
    address internal constant TIMELOCK = address(0x1111);
    address internal constant GUARDIAN = address(0x2222);
    address internal constant STRANGER = address(0x3333);

    NetworkParamsV1 internal luxParams;
    NetworkParamsV1 internal zooParams;
    NetworkParamsV1 internal hanzoParams;

    function setUp() public {
        vm.warp(1_800_000_000);
        luxParams = new NetworkParamsV1(96_369, TIMELOCK, GUARDIAN, NetworkParamsPresets.luxMainnet());
        zooParams = new NetworkParamsV1(200_200, TIMELOCK, GUARDIAN, NetworkParamsPresets.zooMainnet());
        hanzoParams = new NetworkParamsV1(36_963, TIMELOCK, GUARDIAN, NetworkParamsPresets.hanzoMainnet());
    }

    function test_AllThreeNetworksDeployWithCanonicalPresets() public view {
        // LUX (96369)
        assertEq(luxParams.NETWORK_ID(), 96_369);
        assertEq(luxParams.epoch(), 1);
        assertEq(luxParams.activePoAI().era0Cap, 0);
        assertEq(luxParams.activeProtocolGov().feeBurnBps, 5000);

        // ZOO (200200)
        assertEq(zooParams.NETWORK_ID(), 200_200);
        assertEq(zooParams.epoch(), 1);
        assertEq(zooParams.activePoAI().era0Cap, 0);
        assertEq(zooParams.activeValidatorStaking().maxValidators, 1000);

        // HANZO (36963)
        assertEq(hanzoParams.NETWORK_ID(), 36_963);
        assertEq(hanzoParams.epoch(), 1);
        assertEq(hanzoParams.activePoAI().era0Cap, 450_000_000_000 ether);
        assertEq(hanzoParams.activeFeeGas().gasLimit, 30_000_000);
        assertEq(hanzoParams.activePoAI().userSplitBps + hanzoParams.activePoAI().providerSplitBps, 10_000);

        // Domain-separated hashes differ across networks
        assertTrue(luxParams.paramsHash() != zooParams.paramsHash());
        assertTrue(zooParams.paramsHash() != hanzoParams.paramsHash());
        assertTrue(luxParams.paramsHash() != hanzoParams.paramsHash());
    }

    function test_ScheduleDelayAndPermissionlessActivate() public {
        NetworkParamsV1.NetworkParams memory next = NetworkParamsPresets.hanzoMainnet();
        next.feeGas.minBaseFee = 50 gwei;
        next.poai.userSplitBps = 6000;
        next.poai.providerSplitBps = 4000;
        next.protocolGov.feeBurnBps = 3000;

        // Non-timelock cannot schedule
        vm.prank(STRANGER);
        vm.expectRevert(NetworkParamsV1.NotTimelock.selector);
        hanzoParams.scheduleUpdate(next);

        // Timelock schedules epoch 2
        uint64 t0 = uint64(block.timestamp);
        vm.prank(TIMELOCK);
        (uint64 nextEpoch, uint64 activeAt) = hanzoParams.scheduleUpdate(next);
        assertEq(nextEpoch, 2);
        assertEq(activeAt, t0 + 1 days);
        assertEq(hanzoParams.pendingEpoch(), 2);
        assertEq(hanzoParams.pendingActiveAt(), t0 + 1 days);

        // Cannot overwrite pending update before activation or veto
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.UpdateAlreadyPending.selector);
        hanzoParams.scheduleUpdate(next);

        // Cannot activate before 1-day delay elapses
        vm.warp(t0 + 1 days - 1);
        vm.prank(STRANGER);
        vm.expectRevert(
            abi.encodeWithSelector(NetworkParamsV1.ActivationDelayNotElapsed.selector, t0 + 1 days, t0 + 1 days - 1)
        );
        hanzoParams.activate();

        // Active params unchanged until activate()
        assertEq(hanzoParams.epoch(), 1);
        assertEq(hanzoParams.activeFeeGas().minBaseFee, 25 gwei);

        // Permissionless activation at exactly t0 + 1 days
        vm.warp(t0 + 1 days);
        vm.prank(STRANGER);
        uint64 activatedEpoch = hanzoParams.activate();
        assertEq(activatedEpoch, 2);
        assertEq(hanzoParams.epoch(), 2);
        assertEq(hanzoParams.pendingEpoch(), 0);
        assertEq(hanzoParams.pendingActiveAt(), 0);
        assertEq(hanzoParams.activeFeeGas().minBaseFee, 50 gwei);
        assertEq(hanzoParams.activePoAI().userSplitBps, 6000);
        assertEq(hanzoParams.activePoAI().providerSplitBps, 4000);
        assertEq(hanzoParams.activeProtocolGov().feeBurnBps, 3000);

        // Calling activate again reverts
        vm.expectRevert(NetworkParamsV1.NoPendingUpdate.selector);
        hanzoParams.activate();
    }

    function test_GuardianAndTimelockVeto() public {
        NetworkParamsV1.NetworkParams memory next = NetworkParamsPresets.luxMainnet();
        next.feeGas.minBaseFee = 100 gwei;

        vm.prank(TIMELOCK);
        luxParams.scheduleUpdate(next);

        // Stranger cannot veto
        vm.prank(STRANGER);
        vm.expectRevert(NetworkParamsV1.NotAuthorizedVetoer.selector);
        luxParams.veto(keccak256("UNAUTHORIZED"));

        // Guardian vetoes before activation
        vm.prank(GUARDIAN);
        luxParams.veto(keccak256("FEE_SPIKE_GUARD"));

        assertEq(luxParams.pendingEpoch(), 0);
        assertEq(luxParams.pendingActiveAt(), 0);
        assertEq(luxParams.epoch(), 1);
        assertEq(luxParams.activeFeeGas().minBaseFee, 25 gwei);

        // Activate fails after veto
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(NetworkParamsV1.NoPendingUpdate.selector);
        luxParams.activate();

        // Timelock can reschedule and also self-veto
        vm.prank(TIMELOCK);
        luxParams.scheduleUpdate(next);
        vm.prank(TIMELOCK);
        luxParams.veto(keccak256("SUPERSEDED"));
        assertEq(luxParams.pendingActiveAt(), 0);
    }

    function test_NoGuardianConfigured() public {
        NetworkParamsV1 noGuard = new NetworkParamsV1(200_200, TIMELOCK, address(0), NetworkParamsPresets.zooMainnet());
        NetworkParamsV1.NetworkParams memory next = NetworkParamsPresets.zooMainnet();
        next.validatorStaking.maxValidators = 1500;

        vm.prank(TIMELOCK);
        noGuard.scheduleUpdate(next);

        vm.prank(GUARDIAN);
        vm.expectRevert(NetworkParamsV1.NotAuthorizedVetoer.selector);
        noGuard.veto(keccak256("NO_GUARDIAN"));

        vm.warp(block.timestamp + 1 days);
        noGuard.activate();
        assertEq(noGuard.activeValidatorStaking().maxValidators, 1500);
    }

    function test_RejectsOutOfBoundsFeeGas() public {
        NetworkParamsV1.NetworkParams memory p = NetworkParamsPresets.hanzoMainnet();
        p.feeGas.minBaseFee = 0;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.FeeGasOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        p = NetworkParamsPresets.hanzoMainnet();
        p.feeGas.minBaseFee = 10_001 gwei;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.FeeGasOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        p = NetworkParamsPresets.hanzoMainnet();
        p.feeGas.baseFeeChangeDenominator = 1;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.FeeGasOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        p = NetworkParamsPresets.hanzoMainnet();
        p.feeGas.minBlockGasCost = 2_000_000;
        p.feeGas.maxBlockGasCost = 1_000_000;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.FeeGasOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        p = NetworkParamsPresets.hanzoMainnet();
        p.feeGas.blockGasCostStep = p.feeGas.maxBlockGasCost + 1;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.FeeGasOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);
    }

    function test_RejectsOutOfBoundsValidatorStaking() public {
        NetworkParamsV1.NetworkParams memory p = NetworkParamsPresets.luxMainnet();
        p.validatorStaking.minValidatorStake = 0;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.ValidatorStakingOutOfBounds.selector);
        luxParams.scheduleUpdate(p);

        p = NetworkParamsPresets.luxMainnet();
        p.validatorStaking.minDelegatorStake = p.validatorStaking.minValidatorStake + 1;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.ValidatorStakingOutOfBounds.selector);
        luxParams.scheduleUpdate(p);

        p = NetworkParamsPresets.luxMainnet();
        p.validatorStaking.unbondCooldown = 12 hours;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.ValidatorStakingOutOfBounds.selector);
        luxParams.scheduleUpdate(p);

        p = NetworkParamsPresets.luxMainnet();
        p.validatorStaking.uptimeThresholdBps = 4999;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.ValidatorStakingOutOfBounds.selector);
        luxParams.scheduleUpdate(p);
    }

    function test_RejectsOutOfBoundsPoAI() public {
        // userSplitBps + providerSplitBps != 10_000
        NetworkParamsV1.NetworkParams memory p = NetworkParamsPresets.hanzoMainnet();
        p.poai.userSplitBps = 7000;
        p.poai.providerSplitBps = 3001;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.PoAIOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        p = NetworkParamsPresets.hanzoMainnet();
        p.poai.userSplitBps = 6000;
        p.poai.providerSplitBps = 3999;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.PoAIOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        // era0Cap > 500B
        p = NetworkParamsPresets.hanzoMainnet();
        p.poai.era0Cap = 500_000_000_001 ether;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.PoAIOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        // qualityMin > 100
        p = NetworkParamsPresets.hanzoMainnet();
        p.poai.qualityMin = 101;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.PoAIOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        // perRequestCeiling == 0
        p = NetworkParamsPresets.hanzoMainnet();
        p.poai.perRequestCeiling = 0;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.PoAIOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        // teeBonusBps > 5000
        p = NetworkParamsPresets.hanzoMainnet();
        p.poai.teeBonusBps = 5001;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.PoAIOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        // claimTTL out of [1h, 30d]
        p = NetworkParamsPresets.hanzoMainnet();
        p.poai.claimTTL = 31 days;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.PoAIOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);
    }

    function test_RejectsOutOfBoundsProtocolGov() public {
        // feeBurnBps > 5000
        NetworkParamsV1.NetworkParams memory p = NetworkParamsPresets.hanzoMainnet();
        p.protocolGov.feeBurnBps = 5001;
        p.protocolGov.xSIFeeShareBps = 4000;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.ProtocolGovOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        // xSIFeeShareBps + feeBurnBps > 10_000
        p = NetworkParamsPresets.hanzoMainnet();
        p.protocolGov.xSIFeeShareBps = 6000;
        p.protocolGov.feeBurnBps = 4001;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.ProtocolGovOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        // protocolFeeBps > 2000
        p = NetworkParamsPresets.hanzoMainnet();
        p.protocolGov.protocolFeeBps = 2001;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.ProtocolGovOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        // minDailyMintSI < 1000 ether
        p = NetworkParamsPresets.hanzoMainnet();
        p.protocolGov.minDailyMintSI = 999 ether;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.ProtocolGovOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        // mintCapBps > 2000
        p = NetworkParamsPresets.hanzoMainnet();
        p.protocolGov.mintCapBps = 2001;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.ProtocolGovOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);

        // veWarmupSeconds > 180 days
        p = NetworkParamsPresets.hanzoMainnet();
        p.protocolGov.veWarmupSeconds = 181 days;
        vm.prank(TIMELOCK);
        vm.expectRevert(NetworkParamsV1.ProtocolGovOutOfBounds.selector);
        hanzoParams.scheduleUpdate(p);
    }

    function test_ConstructorValidationAndScriptHelper() public {
        vm.expectRevert(NetworkParamsV1.InvalidNetworkId.selector);
        new NetworkParamsV1(0, TIMELOCK, GUARDIAN, NetworkParamsPresets.hanzoMainnet());

        vm.expectRevert(NetworkParamsV1.ZeroAddress.selector);
        new NetworkParamsV1(36_963, address(0), GUARDIAN, NetworkParamsPresets.hanzoMainnet());

        DeployGovernanceParamsAndVesting script = new DeployGovernanceParamsAndVesting();
        NetworkParamsV1 deployedLux = script.deployNetworkParams(96_369, TIMELOCK, GUARDIAN);
        NetworkParamsV1 deployedZoo = script.deployNetworkParams(200_200, TIMELOCK, GUARDIAN);
        NetworkParamsV1 deployedHanzo = script.deployNetworkParams(36_963, TIMELOCK, GUARDIAN);
        assertEq(deployedLux.NETWORK_ID(), 96_369);
        assertEq(deployedZoo.NETWORK_ID(), 200_200);
        assertEq(deployedHanzo.NETWORK_ID(), 36_963);
    }
}
