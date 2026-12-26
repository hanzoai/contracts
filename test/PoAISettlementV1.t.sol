// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {AIMiningPrecompileLib, IAnchorPrecompile} from "../src/poai/IPoAIPrecompiles.sol";
import {PoAISettlementV1} from "../src/poai/PoAISettlementV1.sol";
import {FaultProofSlasherV1} from "../src/poai/FaultProofSlasherV1.sol";
import {MockAIMiningPrecompile, MockAnchorPrecompile, MockPoAICryptoHelpers} from "./mocks/MockPoAIPrecompiles.sol";

contract ReentrantClaimer {
    PoAISettlementV1 public immutable settlement;
    bool public reentered;

    constructor(PoAISettlementV1 _settlement) {
        settlement = _settlement;
    }

    receive() external payable {
        if (!reentered) {
            reentered = true;
            settlement.withdraw();
        }
    }
}

contract PoAISettlementV1Test is Test {
    PoAISettlementV1 public settlement;
    FaultProofSlasherV1 public slasher;

    address public constant GOVERNOR = address(0x6001);
    address public constant RELAYER = address(0x7001);
    address public constant OPEN_WALLET = address(0xA001);
    address public constant TEE_WALLET = address(0xA002);
    address public constant INLINE_TEE_WALLET = address(0xA003);
    address public constant CHALLENGER = address(0xC001);

    bytes internal openPubkey;
    bytes internal teePubkey;
    bytes internal inlineTeePubkey;
    bytes8 internal openNodeId;
    bytes8 internal teeNodeId;
    bytes8 internal inlineTeeNodeId;

    function setUp() public {
        // Hanzo Network Mainnet chainId = 36963.
        vm.chainId(36_963);

        // Etch exact-wire-format mock precompiles at 0x0300...00 and 0x0700...10.
        MockAIMiningPrecompile aiMock = new MockAIMiningPrecompile();
        MockAnchorPrecompile anchorMock = new MockAnchorPrecompile();
        vm.etch(AIMiningPrecompileLib.AI_MINING_PRECOMPILE, address(aiMock).code);
        vm.etch(AIMiningPrecompileLib.ANCHOR_PRECOMPILE, address(anchorMock).code);

        settlement = new PoAISettlementV1(GOVERNOR, RELAYER, bytes32(0));
        slasher = new FaultProofSlasherV1(GOVERNOR, 10 ether, 7 days);

        vm.prank(GOVERNOR);
        settlement.setSlasher(address(slasher));

        vm.deal(address(this), 10_000 ether);
        settlement.fundTreasury{value: 1000 ether}();

        // Prepare ML-DSA-65 mock keys and derive canonical nodeIds = sha256(pubkey)[:8].
        openPubkey = MockPoAICryptoHelpers.mockPubkey("hanzo-open-community-node-01");
        teePubkey = MockPoAICryptoHelpers.mockPubkey("hanzo-nvtrust-h100-node-01");
        inlineTeePubkey = MockPoAICryptoHelpers.mockPubkey("hanzo-nvtrust-h100-inline-02");

        openNodeId = AIMiningPrecompileLib.deriveNodeId(openPubkey);
        teeNodeId = AIMiningPrecompileLib.deriveNodeId(teePubkey);
        inlineTeeNodeId = AIMiningPrecompileLib.deriveNodeId(inlineTeePubkey);

        assertEq(openNodeId, bytes8(sha256(openPubkey)));
        assertEq(teeNodeId, bytes8(sha256(teePubkey)));

        // Register open consumer/community node and TEE node on equal footing.
        _registerOperator(openPubkey, OPEN_WALLET);
        _registerOperator(teePubkey, TEE_WALLET);
        _registerOperator(inlineTeePubkey, INLINE_TEE_WALLET);

        // Attest TEE node via 0x0300.verifyTEE.
        (bytes memory teeReceipt, bytes memory teeSig) =
            MockPoAICryptoHelpers.mockTEEReceiptAndSig(sha256(teePubkey), uint64(block.timestamp), 1);
        settlement.attestOperatorTEE(teeNodeId, teeReceipt, teeSig);
    }

    function _registerOperator(bytes memory pubkey, address wallet) internal {
        bytes memory regMsg = abi.encodePacked("hanzo-operator-v1:", uint64(block.chainid), wallet);
        bytes memory sig = MockPoAICryptoHelpers.mockSignMLDSA65(pubkey, regMsg);
        settlement.registerOperator(pubkey, sig, wallet);
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a <= b ? sha256(abi.encodePacked(uint8(0x01), a, b)) : sha256(abi.encodePacked(uint8(0x01), b, a));
    }

    function _anchorTwoLeafEpoch(
        uint64 epoch,
        bytes8 nodeA,
        PoAISettlementV1.ReceiptClaim memory claimA,
        bytes8 nodeB,
        PoAISettlementV1.ReceiptClaim memory claimB,
        uint256 budgetCapWei
    )
        internal
        returns (bytes32 root, bytes32[] memory proofA, bytes32[] memory proofB)
    {
        bytes32 leafA = settlement.computeClaimLeaf(nodeA, claimA);
        bytes32 leafB = settlement.computeClaimLeaf(nodeB, claimB);
        root = _hashPair(leafA, leafB);

        proofA = new bytes32[](1);
        proofA[0] = leafB;
        proofB = new bytes32[](1);
        proofB[0] = leafA;

        vm.prank(RELAYER);
        settlement.anchorEpoch(epoch, root, budgetCapWei, 2);
    }

    // ============ 1. HIP-1482 Launch Gate (payoutsEnabled = false by default) ============

    function test_hip1482_payoutsDisabledByDefault_anchorAndVerifyWork_claimHeld() public {
        assertFalse(settlement.payoutsEnabled(), "HIP-1482: payoutsEnabled MUST default to false");

        PoAISettlementV1.ReceiptClaim memory claimOpen = PoAISettlementV1.ReceiptClaim({
            epoch: 1,
            payloadSha256: sha256("work-payload-open-ep1"),
            baseRewardWei: 10 ether,
            epochUptimeSeconds: 24 hours,
            recipient: OPEN_WALLET
        });
        PoAISettlementV1.ReceiptClaim memory claimTee = PoAISettlementV1.ReceiptClaim({
            epoch: 1,
            payloadSha256: sha256("work-payload-tee-ep1"),
            baseRewardWei: 10 ether,
            epochUptimeSeconds: 24 hours,
            recipient: TEE_WALLET
        });

        // Anchoring works while payouts are held.
        (bytes32 root, bytes32[] memory proofOpen,) =
            _anchorTwoLeafEpoch(1, openNodeId, claimOpen, teeNodeId, claimTee, 100 ether);
        assertEq(settlement.getAnchoredRoot(1), root);
        assertEq(settlement.getLatestAnchoredEpoch(), 1);
        assertEq(IAnchorPrecompile(AIMiningPrecompileLib.ANCHOR_PRECOMPILE).get(settlement.appId(), 1), root);

        // Canonical v1 ML-DSA-65 signature over "hanzo-receipt-v1:" || payloadSha256Hex.
        bytes memory sigOpen = MockPoAICryptoHelpers.mockSignMLDSA65(
            openPubkey, AIMiningPrecompileLib.receiptSigningMessage(claimOpen.payloadSha256)
        );

        // Receipt verification works while payouts are held.
        (
            bool valid,
            bytes8 derivedId,
            bytes32 receiptId,
            uint256 effectiveReward,
            bool teeQualified,
            uint64 effectiveUptime
        ) = settlement.verifyReceipt(claimOpen, openPubkey, sigOpen, proofOpen, "", "");

        assertTrue(valid);
        assertEq(derivedId, openNodeId);
        assertEq(effectiveReward, 10 ether);
        assertFalse(teeQualified);
        assertEq(effectiveUptime, 24 hours);
        assertFalse(settlement.claimedReceipts(receiptId));

        // Claiming reverts with PayoutsDisabled() and does NOT burn receiptId.
        vm.expectRevert(PoAISettlementV1.PayoutsDisabled.selector);
        settlement.claimReceipt(claimOpen, openPubkey, sigOpen, proofOpen, "", "");
        assertFalse(settlement.claimedReceipts(receiptId));

        // Non-governor cannot enable payouts.
        vm.prank(OPEN_WALLET);
        vm.expectRevert(PoAISettlementV1.Unauthorized.selector);
        settlement.setPayoutsEnabled(true);

        // Governor enables payouts after E2E finality sign-off -> same receipt now claims cleanly.
        vm.prank(GOVERNOR);
        settlement.setPayoutsEnabled(true);
        assertTrue(settlement.payoutsEnabled());

        (bytes32 claimedId, uint256 rewardWei) =
            settlement.claimReceipt(claimOpen, openPubkey, sigOpen, proofOpen, "", "");
        assertEq(claimedId, receiptId);
        assertEq(rewardWei, 10 ether);
        assertTrue(settlement.claimedReceipts(receiptId));
        assertEq(settlement.claimable(OPEN_WALLET), 10 ether);

        // Pull-payment withdrawal transfers $AI cleanly.
        uint256 beforeBal = OPEN_WALLET.balance;
        vm.prank(OPEN_WALLET);
        uint256 paid = settlement.withdraw();
        assertEq(paid, 10 ether);
        assertEq(OPEN_WALLET.balance, beforeBal + 10 ether);
        assertEq(settlement.claimable(OPEN_WALLET), 0);
    }

    // ============ 2. Valid ML-DSA-65 Claim, Replay Rejection, ChainID Binding ============

    function test_validClaim_replayRejected_and_chainIdBound() public {
        vm.prank(GOVERNOR);
        settlement.setPayoutsEnabled(true);

        PoAISettlementV1.ReceiptClaim memory claim = PoAISettlementV1.ReceiptClaim({
            epoch: 1,
            payloadSha256: sha256("receipt-replay-test"),
            baseRewardWei: 8 ether,
            epochUptimeSeconds: 24 hours,
            recipient: OPEN_WALLET
        });
        bytes32 leaf = settlement.computeClaimLeaf(openNodeId, claim);
        vm.prank(RELAYER);
        settlement.anchorEpoch(1, leaf, 100 ether, 1);

        bytes32[] memory emptyProof = new bytes32[](0);
        bytes memory sig = MockPoAICryptoHelpers.mockSignMLDSA65(
            openPubkey, AIMiningPrecompileLib.receiptSigningMessage(claim.payloadSha256)
        );

        bytes32 receiptId36963 = settlement.computeReceiptId(1, openNodeId, claim.payloadSha256);

        // First claim succeeds.
        (bytes32 claimedId, uint256 rewardWei) = settlement.claimReceipt(claim, openPubkey, sig, emptyProof, "", "");
        assertEq(claimedId, receiptId36963);
        assertEq(rewardWei, 8 ether);
        assertTrue(settlement.claimedReceipts(receiptId36963));

        // Second claim with exact same receipt reverts with ReceiptAlreadyClaimed.
        vm.expectRevert(abi.encodeWithSelector(PoAISettlementV1.ReceiptAlreadyClaimed.selector, receiptId36963));
        settlement.claimReceipt(claim, openPubkey, sig, emptyProof, "", "");

        // Chain ID binding: switching chainId produces a distinct receiptId (prevents cross-chain replay).
        vm.chainId(36_962);
        bytes32 receiptId36962 = settlement.computeReceiptId(1, openNodeId, claim.payloadSha256);
        assertNotEq(receiptId36963, receiptId36962);
    }

    // ============ 3. Tampered Signature & Invalid Payload Rejection ============

    function test_tamperedSignature_and_tamperedPayload_rejected() public {
        vm.prank(GOVERNOR);
        settlement.setPayoutsEnabled(true);

        PoAISettlementV1.ReceiptClaim memory claim = PoAISettlementV1.ReceiptClaim({
            epoch: 1,
            payloadSha256: sha256("honest-payload"),
            baseRewardWei: 5 ether,
            epochUptimeSeconds: 24 hours,
            recipient: OPEN_WALLET
        });
        bytes32 leaf = settlement.computeClaimLeaf(openNodeId, claim);
        vm.prank(RELAYER);
        settlement.anchorEpoch(1, leaf, 100 ether, 1);

        bytes32[] memory emptyProof = new bytes32[](0);
        bytes memory validSig = MockPoAICryptoHelpers.mockSignMLDSA65(
            openPubkey, AIMiningPrecompileLib.receiptSigningMessage(claim.payloadSha256)
        );

        // 1. Flip one byte in ML-DSA-65 signature.
        bytes memory tamperedSig = bytes.concat(validSig);
        tamperedSig[0] ^= 0xff;
        vm.expectRevert(PoAISettlementV1.InvalidMLDSASignature.selector);
        settlement.claimReceipt(claim, openPubkey, tamperedSig, emptyProof, "", "");

        // 2. Wrong signature length (ML-DSA-44 downgrade attempt).
        bytes memory shortSig = new bytes(2420);
        vm.expectRevert(PoAISettlementV1.InvalidMLDSASignature.selector);
        settlement.claimReceipt(claim, openPubkey, shortSig, emptyProof, "", "");

        // 3. Valid signature for a DIFFERENT payloadSha256.
        bytes memory otherPayloadSig = MockPoAICryptoHelpers.mockSignMLDSA65(
            openPubkey, AIMiningPrecompileLib.receiptSigningMessage(sha256("other-payload"))
        );
        vm.expectRevert(PoAISettlementV1.InvalidMLDSASignature.selector);
        settlement.claimReceipt(claim, openPubkey, otherPayloadSig, emptyProof, "", "");

        // 4. Valid signature by a DIFFERENT key (teePubkey signing openNode's claim).
        bytes memory wrongKeySig = MockPoAICryptoHelpers.mockSignMLDSA65(
            teePubkey, AIMiningPrecompileLib.receiptSigningMessage(claim.payloadSha256)
        );
        vm.expectRevert(
            abi.encodeWithSelector(PoAISettlementV1.OperatorWalletMismatch.selector, TEE_WALLET, OPEN_WALLET)
        );
        settlement.claimReceipt(claim, teePubkey, wrongKeySig, emptyProof, "", "");
    }

    // ============ 4. TEE Bonus vs Open Consumer/Community Node & 24h/48h Availability ============

    function test_teeBonus_vs_openNode_and_24h48hAvailabilityQualification() public {
        vm.prank(GOVERNOR);
        settlement.setPayoutsEnabled(true);

        // 4a. Sub-24h availability is rejected equally for BOTH open and TEE nodes.
        PoAISettlementV1.ReceiptClaim memory under24hOpen = PoAISettlementV1.ReceiptClaim({
            epoch: 1,
            payloadSha256: sha256("under-24h-open"),
            baseRewardWei: 10 ether,
            epochUptimeSeconds: 23 hours,
            recipient: OPEN_WALLET
        });
        PoAISettlementV1.ReceiptClaim memory under24hTee = PoAISettlementV1.ReceiptClaim({
            epoch: 1,
            payloadSha256: sha256("under-24h-tee"),
            baseRewardWei: 10 ether,
            epochUptimeSeconds: 23 hours,
            recipient: TEE_WALLET
        });
        (, bytes32[] memory proof1Open, bytes32[] memory proof1Tee) =
            _anchorTwoLeafEpoch(1, openNodeId, under24hOpen, teeNodeId, under24hTee, 200 ether);

        bytes memory sig1Open = MockPoAICryptoHelpers.mockSignMLDSA65(
            openPubkey, AIMiningPrecompileLib.receiptSigningMessage(under24hOpen.payloadSha256)
        );
        bytes memory sig1Tee = MockPoAICryptoHelpers.mockSignMLDSA65(
            teePubkey, AIMiningPrecompileLib.receiptSigningMessage(under24hTee.payloadSha256)
        );

        vm.expectRevert(abi.encodeWithSelector(PoAISettlementV1.InsufficientAvailability.selector, 23 hours, 24 hours));
        settlement.claimReceipt(under24hOpen, openPubkey, sig1Open, proof1Open, "", "");

        vm.expectRevert(abi.encodeWithSelector(PoAISettlementV1.InsufficientAvailability.selector, 23 hours, 24 hours));
        settlement.claimReceipt(under24hTee, teePubkey, sig1Tee, proof1Tee, "", "");

        // 4b. Epoch 2: 24h qualified -> Open node gets 1.00x (10 AI), TEE node gets 1.25x (12.5 AI).
        PoAISettlementV1.ReceiptClaim memory ep2Open = PoAISettlementV1.ReceiptClaim({
            epoch: 2,
            payloadSha256: sha256("ep2-24h-open"),
            baseRewardWei: 10 ether,
            epochUptimeSeconds: 24 hours,
            recipient: OPEN_WALLET
        });
        PoAISettlementV1.ReceiptClaim memory ep2Tee = PoAISettlementV1.ReceiptClaim({
            epoch: 2,
            payloadSha256: sha256("ep2-24h-tee"),
            baseRewardWei: 10 ether,
            epochUptimeSeconds: 24 hours,
            recipient: TEE_WALLET
        });
        (, bytes32[] memory proof2Open, bytes32[] memory proof2Tee) =
            _anchorTwoLeafEpoch(2, openNodeId, ep2Open, teeNodeId, ep2Tee, 200 ether);

        (, uint256 openReward24h) = settlement.claimReceipt(
            ep2Open,
            openPubkey,
            MockPoAICryptoHelpers.mockSignMLDSA65(
                openPubkey, AIMiningPrecompileLib.receiptSigningMessage(ep2Open.payloadSha256)
            ),
            proof2Open,
            "",
            ""
        );
        (, uint256 teeReward24h) = settlement.claimReceipt(
            ep2Tee,
            teePubkey,
            MockPoAICryptoHelpers.mockSignMLDSA65(
                teePubkey, AIMiningPrecompileLib.receiptSigningMessage(ep2Tee.payloadSha256)
            ),
            proof2Tee,
            "",
            ""
        );
        assertEq(openReward24h, 10 ether, "Open node 24h = 1.00x");
        assertEq(teeReward24h, 12.5 ether, "TEE node 24h = 1.25x (+25% NVTrust bonus)");

        // 4c. Record 24h registry availability -> Epoch 3 with +24h reaches 48h sustained tier!
        // Open node 48h = 1.10x (11 AI), TEE node 48h = 1.35x (13.5 AI).
        vm.startPrank(RELAYER);
        settlement.recordAvailability(openNodeId, 2, 24 hours);
        settlement.recordAvailability(teeNodeId, 2, 24 hours);
        vm.stopPrank();

        PoAISettlementV1.ReceiptClaim memory ep3Open = PoAISettlementV1.ReceiptClaim({
            epoch: 3,
            payloadSha256: sha256("ep3-48h-open"),
            baseRewardWei: 10 ether,
            epochUptimeSeconds: 24 hours,
            recipient: OPEN_WALLET
        });
        PoAISettlementV1.ReceiptClaim memory ep3Tee = PoAISettlementV1.ReceiptClaim({
            epoch: 3,
            payloadSha256: sha256("ep3-48h-tee"),
            baseRewardWei: 10 ether,
            epochUptimeSeconds: 24 hours,
            recipient: TEE_WALLET
        });
        (, bytes32[] memory proof3Open, bytes32[] memory proof3Tee) =
            _anchorTwoLeafEpoch(3, openNodeId, ep3Open, teeNodeId, ep3Tee, 200 ether);

        (, uint256 openReward48h) = settlement.claimReceipt(
            ep3Open,
            openPubkey,
            MockPoAICryptoHelpers.mockSignMLDSA65(
                openPubkey, AIMiningPrecompileLib.receiptSigningMessage(ep3Open.payloadSha256)
            ),
            proof3Open,
            "",
            ""
        );
        (, uint256 teeReward48h) = settlement.claimReceipt(
            ep3Tee,
            teePubkey,
            MockPoAICryptoHelpers.mockSignMLDSA65(
                teePubkey, AIMiningPrecompileLib.receiptSigningMessage(ep3Tee.payloadSha256)
            ),
            proof3Tee,
            "",
            ""
        );
        assertEq(openReward48h, 11 ether, "Open node 48h = 1.10x");
        assertEq(teeReward48h, 13.5 ether, "TEE node 48h = 1.35x");

        // 4d. Inline NVTrust TEE verification via 0x0300.verifyTEE (for an operator not pre-attested).
        PoAISettlementV1.ReceiptClaim memory ep4Inline = PoAISettlementV1.ReceiptClaim({
            epoch: 4,
            payloadSha256: sha256("ep4-inline-tee"),
            baseRewardWei: 10 ether,
            epochUptimeSeconds: 24 hours,
            recipient: INLINE_TEE_WALLET
        });
        bytes32 leaf4 = settlement.computeClaimLeaf(inlineTeeNodeId, ep4Inline);
        vm.prank(RELAYER);
        settlement.anchorEpoch(4, leaf4, 100 ether, 1);

        bytes32[] memory emptyProof = new bytes32[](0);
        bytes memory inlineSig = MockPoAICryptoHelpers.mockSignMLDSA65(
            inlineTeePubkey, AIMiningPrecompileLib.receiptSigningMessage(ep4Inline.payloadSha256)
        );
        (bytes memory inlineReceipt, bytes memory inlineTeeSig) =
            MockPoAICryptoHelpers.mockTEEReceiptAndSig(sha256(inlineTeePubkey), uint64(block.timestamp), 9);

        // Tampered TEE sig reverts InvalidTEEAttestation.
        bytes memory badTeeSig = bytes.concat(inlineTeeSig);
        badTeeSig[0] ^= 0x01;
        vm.expectRevert(PoAISettlementV1.InvalidTEEAttestation.selector);
        settlement.claimReceipt(ep4Inline, inlineTeePubkey, inlineSig, emptyProof, inlineReceipt, badTeeSig);

        // Valid inline TEE sig grants +25% bonus (12.5 AI).
        (, uint256 inlineReward) =
            settlement.claimReceipt(ep4Inline, inlineTeePubkey, inlineSig, emptyProof, inlineReceipt, inlineTeeSig);
        assertEq(inlineReward, 12.5 ether);
    }

    // ============ 5. Epoch Anchor Monotonicity via 0x0700...10 ============

    function test_epochAnchorMonotonicityEnforcedByAnchorPrecompile() public {
        bytes32 r1 = sha256("epoch-1-root");
        bytes32 r2 = sha256("epoch-2-root");
        bytes32 r5 = sha256("epoch-5-root");

        vm.startPrank(RELAYER);
        assertEq(settlement.anchorEpoch(1, r1, 100 ether, 10), 1);
        assertEq(settlement.anchorEpoch(2, r2, 100 ether, 20), 2);
        assertEq(settlement.anchorEpoch(5, r5, 100 ether, 50), 5);

        // Re-anchoring same epoch (5) reverts at 0x0700...10.
        bytes32 dup5 = sha256("duplicate-5");
        vm.expectRevert(bytes("anchor: height must exceed latest"));
        settlement.anchorEpoch(5, dup5, 100 ether, 1);

        // Regressing to older epoch (3 < 5) reverts at 0x0700...10.
        bytes32 reg3 = sha256("regressed-3");
        vm.expectRevert(bytes("anchor: height must exceed latest"));
        settlement.anchorEpoch(3, reg3, 100 ether, 1);
        vm.stopPrank();

        assertEq(settlement.getLatestAnchoredEpoch(), 5);
        assertEq(settlement.getAnchoredRoot(1), r1);
        assertEq(settlement.getAnchoredRoot(2), r2);
        assertEq(settlement.getAnchoredRoot(5), r5);
    }

    // ============ 6. Slashed Operator Blocked From Claiming Settlement ============

    function test_slashedOperatorBlockedFromClaiming() public {
        vm.startPrank(GOVERNOR);
        settlement.setPayoutsEnabled(true);
        slasher.setSlashingEnabled(true);
        vm.stopPrank();

        // Bond openNodeId on FaultProofSlasherV1.
        bytes memory bondMsg = abi.encodePacked("hanzo-bond-v1:", uint64(block.chainid), OPEN_WALLET);
        bytes memory bondSig = MockPoAICryptoHelpers.mockSignMLDSA65(openPubkey, bondMsg);
        vm.deal(OPEN_WALLET, 50 ether);
        vm.prank(OPEN_WALLET);
        slasher.registerAndBond{value: 20 ether}(openPubkey, bondSig);

        // Slash openNodeId for equivocation.
        bytes32 dA = sha256("block-A");
        bytes32 dB = sha256("block-B");
        bytes memory sA = MockPoAICryptoHelpers.mockSignMLDSA65(openPubkey, slasher.consensusMessage(1, 100, dA));
        bytes memory sB = MockPoAICryptoHelpers.mockSignMLDSA65(openPubkey, slasher.consensusMessage(1, 100, dB));
        vm.prank(CHALLENGER);
        slasher.slashEquivocation(openPubkey, 1, 100, dA, sA, dB, sB);
        assertTrue(slasher.isSlashed(openNodeId));

        // Attempt to claim a PoAI receipt for the slashed node reverts OperatorIsSlashed.
        PoAISettlementV1.ReceiptClaim memory claim = PoAISettlementV1.ReceiptClaim({
            epoch: 1,
            payloadSha256: sha256("slashed-node-receipt"),
            baseRewardWei: 5 ether,
            epochUptimeSeconds: 24 hours,
            recipient: OPEN_WALLET
        });
        bytes32 leaf = settlement.computeClaimLeaf(openNodeId, claim);
        vm.prank(RELAYER);
        settlement.anchorEpoch(1, leaf, 100 ether, 1);

        bytes memory sig = MockPoAICryptoHelpers.mockSignMLDSA65(
            openPubkey, AIMiningPrecompileLib.receiptSigningMessage(claim.payloadSha256)
        );
        vm.expectRevert(abi.encodeWithSelector(PoAISettlementV1.OperatorIsSlashed.selector, openNodeId));
        settlement.claimReceipt(claim, openPubkey, sig, new bytes32[](0), "", "");
    }

    // ============ 7. Reentrancy Protection on Pull-Payment Withdraw ============

    function test_withdrawReentrancyBlocked() public {
        vm.prank(GOVERNOR);
        settlement.setPayoutsEnabled(true);

        ReentrantClaimer attacker = new ReentrantClaimer(settlement);
        bytes memory attackerPk = MockPoAICryptoHelpers.mockPubkey("reentrant-node");
        bytes8 attackerNodeId = AIMiningPrecompileLib.deriveNodeId(attackerPk);
        _registerOperator(attackerPk, address(attacker));

        PoAISettlementV1.ReceiptClaim memory claim = PoAISettlementV1.ReceiptClaim({
            epoch: 1,
            payloadSha256: sha256("reentrant-payload"),
            baseRewardWei: 5 ether,
            epochUptimeSeconds: 24 hours,
            recipient: address(attacker)
        });
        bytes32 leaf = settlement.computeClaimLeaf(attackerNodeId, claim);
        vm.prank(RELAYER);
        settlement.anchorEpoch(1, leaf, 100 ether, 1);

        bytes memory sig = MockPoAICryptoHelpers.mockSignMLDSA65(
            attackerPk, AIMiningPrecompileLib.receiptSigningMessage(claim.payloadSha256)
        );
        settlement.claimReceipt(claim, attackerPk, sig, new bytes32[](0), "", "");

        vm.prank(address(attacker));
        vm.expectRevert(PoAISettlementV1.TransferFailed.selector);
        settlement.withdraw();
    }
}
