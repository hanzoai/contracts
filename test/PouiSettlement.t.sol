// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {PouiSettlement} from "../src/PouiSettlement.sol";

contract ReentrantReceiver {
    PouiSettlement public immutable settlement;
    bool public attempted;

    constructor(PouiSettlement _settlement) {
        settlement = _settlement;
    }

    receive() external payable {
        if (!attempted) {
            attempted = true;
            settlement.withdraw();
        }
    }
}

contract PouiSettlementTest is Test {
    PouiSettlement public poui;

    address public constant SI_TOKEN = address(0x5100);
    address public constant GOVERNOR = address(0x6001);
    address public constant VERIFIER = address(0x7001);
    address public constant NODE_WALLET_1 = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
    address public constant NODE_WALLET_2 = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;
    address public constant NODE_WALLET_3 = 0x90F79bf6EB2c4f870365E785982E1f101E93b906;
    address public constant NODE_WALLET_4 = address(0x9999);

    uint256 public constant EPOCH_BUDGET = 1000 ether;
    uint64 public constant EPOCH_DURATION = 1 days;

    // Cross-language SHA-256 test vectors computed identically to
    // `hanzoai/node/daemon/src/si_at_home.rs::PouiWorkReceipt::compute_digest`.
    bytes32 public constant VEC_OPEN_INFERENCE = 0x0d7a80c2c9ca9bc98ecee564d222fd3b08c5b0d7eadaaf2cd5d9d366dc2a8b79;
    bytes32 public constant VEC_RLVR_ROLLOUT = 0x162e99975afd8d12c87382b38f6769da7aa5cdd17f2cfda71c998d7c4876d7db;
    bytes32 public constant VEC_BLIND_EVAL = 0xd382f29818c43acb3d0a39682644570e6e357ec2054e806025b46c00e9a1672a;
    bytes32 public constant VEC_NULLSPACE_DELTA = 0x1ef46c8f887d0c200af4e2d3b67aba7e9f223607923303c7b85b85297db2b0e1;

    function setUp() public {
        poui = new PouiSettlement(SI_TOKEN, GOVERNOR, VERIFIER, EPOCH_BUDGET, EPOCH_DURATION);
        vm.deal(address(this), 10_000 ether);
        poui.fundTreasury{value: 2000 ether}();
    }

    function _repeatByte(uint8 b) internal pure returns (bytes32 out) {
        bytes memory buf = new bytes(32);
        for (uint256 i = 0; i < 32; ++i) {
            buf[i] = bytes1(b);
        }
        assembly {
            out := mload(add(buf, 32))
        }
    }

    function _openInferenceReceipt() internal pure returns (PouiSettlement.PouiWorkReceipt memory) {
        return PouiSettlement.PouiWorkReceipt({
            nodeId: "bc250-home-01",
            recipient: NODE_WALLET_1,
            walletAddressStr: "",
            workClass: PouiSettlement.WorkClass.OpenInference,
            modelSha256: _repeatByte(0x11),
            inputDigest: _repeatByte(0x22),
            outputDigest: _repeatByte(0x33),
            verifiedTokens: 12_500,
            verifiedRolloutsPassed: 0,
            spotCheckSeed: _repeatByte(0x44),
            spotCheckPassed: true,
            pqAttestationHash: keccak256("pulsar65-tx-1")
        });
    }

    function test_crossLanguageDigestVectorsMatchRust1to1() public view {
        // 1. OpenInference (default lowercase EVM wallet derived from recipient)
        PouiSettlement.PouiWorkReceipt memory r1 = _openInferenceReceipt();
        assertEq(poui.computeReceiptDigest(r1), VEC_OPEN_INFERENCE);
        assertEq(poui.computeRewardMicroUnits(r1), 25_000); // 12_500 * 2

        // 2. RlvrRolloutVerify (explicit lowercase EVM wallet string)
        PouiSettlement.PouiWorkReceipt memory r2 = PouiSettlement.PouiWorkReceipt({
            nodeId: "xbox-sx-dev-01",
            recipient: NODE_WALLET_2,
            walletAddressStr: "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
            workClass: PouiSettlement.WorkClass.RlvrRolloutVerify,
            modelSha256: _repeatByte(0xaa),
            inputDigest: _repeatByte(0xbb),
            outputDigest: _repeatByte(0xcc),
            verifiedTokens: 4000,
            verifiedRolloutsPassed: 12,
            spotCheckSeed: _repeatByte(0xdd),
            spotCheckPassed: true,
            pqAttestationHash: keccak256("pulsar65-tx-2")
        });
        assertEq(poui.computeReceiptDigest(r2), VEC_RLVR_ROLLOUT);
        assertEq(poui.computeRewardMicroUnits(r2), 64_000); // 4_000 + 12 * 5_000

        // 3. BlindEval
        PouiSettlement.PouiWorkReceipt memory r3 = PouiSettlement.PouiWorkReceipt({
            nodeId: "rog-ally-x-07",
            recipient: NODE_WALLET_3,
            walletAddressStr: "",
            workClass: PouiSettlement.WorkClass.BlindEval,
            modelSha256: _repeatByte(0x01),
            inputDigest: _repeatByte(0x02),
            outputDigest: _repeatByte(0x03),
            verifiedTokens: 1000,
            verifiedRolloutsPassed: 4,
            spotCheckSeed: bytes32(0),
            spotCheckPassed: true,
            pqAttestationHash: keccak256("pulsar65-tx-3")
        });
        assertEq(poui.computeReceiptDigest(r3), VEC_BLIND_EVAL);
        assertEq(poui.computeRewardMicroUnits(r3), 13_000); // 1_000*3 + 4*2_500

        // 4. NullspaceDeltaStep with Bech32 hanzo1... wallet string
        PouiSettlement.PouiWorkReceipt memory r4 = PouiSettlement.PouiWorkReceipt({
            nodeId: "mac-m4-max-99",
            recipient: NODE_WALLET_4,
            walletAddressStr: "hanzo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9a8b7c",
            workClass: PouiSettlement.WorkClass.NullspaceDeltaStep,
            modelSha256: _repeatByte(0xfe),
            inputDigest: _repeatByte(0xdc),
            outputDigest: _repeatByte(0xba),
            verifiedTokens: 50_000,
            verifiedRolloutsPassed: 8,
            spotCheckSeed: _repeatByte(0x98),
            spotCheckPassed: true,
            pqAttestationHash: keccak256("pulsar65-tx-4")
        });
        assertEq(poui.computeReceiptDigest(r4), VEC_NULLSPACE_DELTA);
        assertEq(poui.computeRewardMicroUnits(r4), 280_000); // 50_000*4 + 8*10_000
    }

    function test_settleReceiptAndWithdraw() public {
        PouiSettlement.PouiWorkReceipt memory r = _openInferenceReceipt();

        vm.prank(VERIFIER);
        (bytes32 digest, uint256 rewardWei) = poui.settleReceipt(r, VEC_OPEN_INFERENCE);

        assertEq(digest, VEC_OPEN_INFERENCE);
        assertEq(rewardWei, 25_000 * poui.WEI_PER_MICRO_UNIT()); // 0.025 AI
        assertTrue(poui.spentReceipts(digest));
        assertEq(poui.receiptAttestations(digest), r.pqAttestationHash);
        assertEq(poui.claimable(NODE_WALLET_1), rewardWei);
        assertEq(poui.totalClaimable(), rewardWei);
        assertEq(poui.totalReceiptsSettled(), 1);

        uint256 balBefore = NODE_WALLET_1.balance;
        vm.prank(NODE_WALLET_1);
        uint256 paid = poui.withdraw();
        assertEq(paid, rewardWei);
        assertEq(NODE_WALLET_1.balance, balBefore + rewardWei);
        assertEq(poui.claimable(NODE_WALLET_1), 0);
        assertEq(poui.totalClaimable(), 0);
    }

    function test_replayRejected() public {
        PouiSettlement.PouiWorkReceipt memory r = _openInferenceReceipt();
        vm.startPrank(VERIFIER);
        poui.settleReceipt(r, VEC_OPEN_INFERENCE);
        vm.expectRevert(abi.encodeWithSelector(PouiSettlement.ReceiptAlreadySpent.selector, VEC_OPEN_INFERENCE));
        poui.settleReceipt(r, VEC_OPEN_INFERENCE);
        vm.stopPrank();
    }

    function test_spotCheckFailedAndZeroWorkFailClosed() public {
        PouiSettlement.PouiWorkReceipt memory r = _openInferenceReceipt();
        r.spotCheckPassed = false;
        assertEq(poui.computeRewardMicroUnits(r), 0);

        vm.prank(VERIFIER);
        vm.expectRevert(PouiSettlement.SpotCheckFailed.selector);
        poui.settleReceipt(r, bytes32(0));

        // RLVR with 0 rollouts passed fails closed even with non-zero tokens
        PouiSettlement.PouiWorkReceipt memory rlvr = _openInferenceReceipt();
        rlvr.workClass = PouiSettlement.WorkClass.RlvrRolloutVerify;
        rlvr.verifiedRolloutsPassed = 0;
        assertEq(poui.computeRewardMicroUnits(rlvr), 0);

        vm.prank(VERIFIER);
        vm.expectRevert(PouiSettlement.ZeroReward.selector);
        poui.settleReceipt(rlvr, bytes32(0));
    }

    function test_rewardCappedAt100AiPerReceipt() public {
        PouiSettlement.PouiWorkReceipt memory r = _openInferenceReceipt();
        r.verifiedTokens = 1_000_000_000; // would be 2B micro-units uncapped
        assertEq(poui.computeRewardMicroUnits(r), poui.MAX_RECEIPT_REWARD_MICRO_UNITS());

        vm.prank(VERIFIER);
        (, uint256 rewardWei) = poui.settleReceipt(r, bytes32(0));
        assertEq(rewardWei, 100 ether);
    }

    function test_qrWalletBindingAndBech32Safety() public {
        PouiSettlement.PouiWorkReceipt memory r4 = PouiSettlement.PouiWorkReceipt({
            nodeId: "mac-m4-max-99",
            recipient: NODE_WALLET_4,
            walletAddressStr: "hanzo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9a8b7c",
            workClass: PouiSettlement.WorkClass.NullspaceDeltaStep,
            modelSha256: _repeatByte(0xfe),
            inputDigest: _repeatByte(0xdc),
            outputDigest: _repeatByte(0xba),
            verifiedTokens: 50_000,
            verifiedRolloutsPassed: 8,
            spotCheckSeed: _repeatByte(0x98),
            spotCheckPassed: true,
            pqAttestationHash: keccak256("pulsar65-tx-4")
        });

        // Unbound Bech32 receipt MUST revert (fail-closed against redirection)
        bytes32 h = keccak256(bytes(r4.nodeId));
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(PouiSettlement.NodeNotBoundToRecipient.selector, h, NODE_WALLET_4));
        poui.settleReceipt(r4, VEC_NULLSPACE_DELTA);

        // Bind via QR wallet pairing and settle cleanly
        vm.prank(VERIFIER);
        poui.bindNodeWallet("mac-m4-max-99", NODE_WALLET_4);

        vm.prank(VERIFIER);
        (bytes32 digest, uint256 rewardWei) = poui.settleReceipt(r4, VEC_NULLSPACE_DELTA);
        assertEq(digest, VEC_NULLSPACE_DELTA);
        assertEq(rewardWei, 280_000 * poui.WEI_PER_MICRO_UNIT());

        // Attempting to settle a bound node to a different recipient reverts
        r4.recipient = NODE_WALLET_1;
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(PouiSettlement.WalletMismatch.selector, NODE_WALLET_4, NODE_WALLET_1));
        poui.settleReceipt(r4, bytes32(0));
    }

    function test_zooMugenSlashingBlocksSettlementAndAllowsGovernorUnslash() public {
        PouiSettlement.PouiWorkReceipt memory r = _openInferenceReceipt();
        bytes32 nodeHash = keccak256(bytes(r.nodeId));

        vm.prank(VERIFIER);
        poui.slashNode(r.nodeId, keccak256("zoo-mugen-ogp-poisoning-alert"));

        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(PouiSettlement.NodeIsSlashed.selector, nodeHash));
        poui.settleReceipt(r, bytes32(0));

        // Only governor can unslash
        vm.prank(VERIFIER);
        vm.expectRevert(PouiSettlement.Unauthorized.selector);
        poui.unslashNode(r.nodeId);

        vm.prank(GOVERNOR);
        poui.unslashNode(r.nodeId);

        vm.prank(VERIFIER);
        poui.settleReceipt(r, VEC_OPEN_INFERENCE);
    }

    function test_epochBudgetAndPauseNeverBlockWithdraw() public {
        // Set tight epoch budget of 0.05 AI
        vm.prank(GOVERNOR);
        poui.setEpochBudget(0.05 ether, 1 days);

        PouiSettlement.PouiWorkReceipt memory r1 = _openInferenceReceipt(); // 0.025 AI
        PouiSettlement.PouiWorkReceipt memory r2 = _openInferenceReceipt();
        r2.inputDigest = _repeatByte(0x23); // 0.025 AI (hits 0.05 AI cap)
        PouiSettlement.PouiWorkReceipt memory r3 = _openInferenceReceipt();
        r3.inputDigest = _repeatByte(0x24); // exceeds cap

        vm.startPrank(VERIFIER);
        poui.settleReceipt(r1, bytes32(0));
        poui.settleReceipt(r2, bytes32(0));
        vm.expectRevert(
            abi.encodeWithSelector(PouiSettlement.EpochBudgetExceeded.selector, poui.currentEpoch(), 0.025 ether, 0)
        );
        poui.settleReceipt(r3, bytes32(0));
        vm.stopPrank();

        // Advance to next epoch -> succeeds
        vm.warp(block.timestamp + 1 days);
        vm.prank(VERIFIER);
        poui.settleReceipt(r3, bytes32(0));

        // Pause settlement -> new settlements revert, but earned withdraw still works
        vm.prank(GOVERNOR);
        poui.setPaused(true);

        PouiSettlement.PouiWorkReceipt memory r4 = _openInferenceReceipt();
        r4.inputDigest = _repeatByte(0x25);
        vm.prank(VERIFIER);
        vm.expectRevert(PouiSettlement.ContractPaused.selector);
        poui.settleReceipt(r4, bytes32(0));

        vm.prank(NODE_WALLET_1);
        uint256 paid = poui.withdraw();
        assertEq(paid, 0.075 ether);
    }

    function test_batchSettlementAndSurplusProtection() public {
        PouiSettlement.PouiWorkReceipt[] memory batch = new PouiSettlement.PouiWorkReceipt[](2);
        bytes32[] memory expected = new bytes32[](2);
        batch[0] = _openInferenceReceipt();
        expected[0] = VEC_OPEN_INFERENCE;
        batch[1] = PouiSettlement.PouiWorkReceipt({
            nodeId: "rog-ally-x-07",
            recipient: NODE_WALLET_3,
            walletAddressStr: "",
            workClass: PouiSettlement.WorkClass.BlindEval,
            modelSha256: _repeatByte(0x01),
            inputDigest: _repeatByte(0x02),
            outputDigest: _repeatByte(0x03),
            verifiedTokens: 1000,
            verifiedRolloutsPassed: 4,
            spotCheckSeed: bytes32(0),
            spotCheckPassed: true,
            pqAttestationHash: keccak256("pulsar65-batch")
        });
        expected[1] = VEC_BLIND_EVAL;

        vm.prank(VERIFIER);
        uint256 total = poui.settleBatch(batch, expected);
        assertEq(total, 38_000 * poui.WEI_PER_MICRO_UNIT());

        // Governor cannot sweep user-owed claimable funds
        uint256 surplus = poui.availableTreasury();
        vm.prank(GOVERNOR);
        vm.expectRevert(abi.encodeWithSelector(PouiSettlement.InsufficientSurplus.selector, surplus + 1, surplus));
        poui.sweepSurplus(GOVERNOR, surplus + 1);

        vm.prank(GOVERNOR);
        poui.sweepSurplus(GOVERNOR, surplus);
        assertEq(address(poui).balance, total);
    }

    function test_reentrancyBlockedOnWithdraw() public {
        ReentrantReceiver attacker = new ReentrantReceiver(poui);
        PouiSettlement.PouiWorkReceipt memory r = _openInferenceReceipt();
        r.recipient = address(attacker);

        vm.prank(VERIFIER);
        poui.settleReceipt(r, bytes32(0));

        vm.prank(address(attacker));
        vm.expectRevert(PouiSettlement.TransferFailed.selector);
        poui.withdraw();
    }

    function test_fuzzRewardNeverExceedsCap(uint8 classRaw, uint64 tokens, uint32 rollouts, bool passed) public view {
        PouiSettlement.PouiWorkReceipt memory r = _openInferenceReceipt();
        r.workClass = PouiSettlement.WorkClass(classRaw % 4);
        r.verifiedTokens = tokens;
        r.verifiedRolloutsPassed = rollouts;
        r.spotCheckPassed = passed;

        uint64 reward = poui.computeRewardMicroUnits(r);
        assertLe(reward, poui.MAX_RECEIPT_REWARD_MICRO_UNITS());
        if (!passed) {
            assertEq(reward, 0);
        }
    }

    function test_safeSingletonFactoryCreate2MainnetDeployment() public {
        address factory = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;
        bytes memory factoryCode =
            hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
        vm.etch(factory, factoryCode);

        address mainnetSi = 0xEeC3Aa8Ab4656E06E1bd0824C2E2D33929973709;
        address mainnetTimelock = 0x940fDFaEF5707529f868C777352917850A5F7339;
        address mainnetSafe = 0xf20a4A55C634F793CB69173768Dd948B15A65915;
        bytes32 salt = keccak256("hanzo.poui.settlement.v1");

        bytes memory initCode = abi.encodePacked(
            type(PouiSettlement).creationCode,
            abi.encode(mainnetSi, mainnetTimelock, mainnetSafe, uint256(100_000 ether), uint64(1 days))
        );
        address predicted =
            address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), factory, salt, keccak256(initCode))))));

        (bool ok, bytes memory ret) = factory.call(abi.encodePacked(salt, initCode));
        assertTrue(ok);
        assertEq(ret.length, 20);
        address deployed = address(bytes20(ret));
        assertEq(deployed, predicted);

        PouiSettlement live = PouiSettlement(payable(deployed));
        assertEq(live.siToken(), mainnetSi);
        assertEq(live.governor(), mainnetTimelock);
        assertTrue(live.authorizedVerifiers(mainnetSafe));
        assertEq(live.epochBudgetWei(), 100_000 ether);
        assertEq(live.epochDuration(), 1 days);
    }
}
