// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {AIMiningPrecompileLib} from "../src/poai/IPoAIPrecompiles.sol";
import {FaultProofSlasherV1} from "../src/poai/FaultProofSlasherV1.sol";
import {MockAIMiningPrecompile, MockPoAICryptoHelpers} from "./mocks/MockPoAIPrecompiles.sol";

contract FaultProofSlasherV1Test is Test {
    FaultProofSlasherV1 public slasher;

    address public constant GOVERNOR = address(0x6001);
    address public constant OPERATOR_OWNER = address(0xB001);
    address public constant CHALLENGER = address(0xC001);
    address public constant RANDOM_CALLER = address(0xD001);

    uint256 public constant MIN_BOND = 10 ether;
    uint64 public constant UNBOND_DELAY = 7 days;

    bytes internal opPubkey;
    bytes8 internal opNodeId;

    bytes internal verifierPk1;
    bytes internal verifierPk2;
    bytes internal verifierPk3;

    function setUp() public {
        vm.chainId(36_963);

        MockAIMiningPrecompile aiMock = new MockAIMiningPrecompile();
        vm.etch(AIMiningPrecompileLib.AI_MINING_PRECOMPILE, address(aiMock).code);

        slasher = new FaultProofSlasherV1(GOVERNOR, MIN_BOND, UNBOND_DELAY);

        opPubkey = MockPoAICryptoHelpers.mockPubkey("hanzo-operator-slasher-01");
        opNodeId = AIMiningPrecompileLib.deriveNodeId(opPubkey);

        // Generate 3 verifier ML-DSA-65 keys and sort them by sha256(pubkey) for quorum calls.
        bytes memory raw1 = MockPoAICryptoHelpers.mockPubkey("hanzo-verifier-alpha");
        bytes memory raw2 = MockPoAICryptoHelpers.mockPubkey("hanzo-verifier-beta");
        bytes memory raw3 = MockPoAICryptoHelpers.mockPubkey("hanzo-verifier-gamma");
        (verifierPk1, verifierPk2, verifierPk3) = _sortThreePubkeys(raw1, raw2, raw3);

        vm.startPrank(GOVERNOR);
        slasher.setVerifierKey(sha256(verifierPk1), true);
        slasher.setVerifierKey(sha256(verifierPk2), true);
        slasher.setVerifierKey(sha256(verifierPk3), true);
        vm.stopPrank();

        // Stake 100 $AI operator bond.
        vm.deal(OPERATOR_OWNER, 500 ether);
        bytes memory bondMsg = abi.encodePacked("hanzo-bond-v1:", uint64(block.chainid), OPERATOR_OWNER);
        bytes memory bondSig = MockPoAICryptoHelpers.mockSignMLDSA65(opPubkey, bondMsg);
        vm.prank(OPERATOR_OWNER);
        bytes8 registeredId = slasher.registerAndBond{value: 100 ether}(opPubkey, bondSig);
        assertEq(registeredId, opNodeId);
    }

    function _sortThreePubkeys(
        bytes memory a,
        bytes memory b,
        bytes memory c
    )
        internal
        pure
        returns (bytes memory p1, bytes memory p2, bytes memory p3)
    {
        p1 = a;
        p2 = b;
        p3 = c;
        if (sha256(p1) > sha256(p2)) (p1, p2) = (p2, p1);
        if (sha256(p2) > sha256(p3)) (p2, p3) = (p3, p2);
        if (sha256(p1) > sha256(p2)) (p1, p2) = (p2, p1);
    }

    // ============ 1. HIP-1482 Launch Gate (slashingEnabled = false by default) ============

    function test_hip1482_slashingDisabledByDefault_dryRunVerifyWorks_slashReverts() public {
        assertFalse(slasher.slashingEnabled(), "HIP-1482: slashingEnabled MUST default to false");

        bytes32 digestA = sha256("state-root-fork-A");
        bytes32 digestB = sha256("state-root-fork-B");
        bytes memory sigA = MockPoAICryptoHelpers.mockSignMLDSA65(opPubkey, slasher.consensusMessage(7, 420, digestA));
        bytes memory sigB = MockPoAICryptoHelpers.mockSignMLDSA65(opPubkey, slasher.consensusMessage(7, 420, digestB));

        // Dry-run cryptographic verification works while slashing is held.
        (bool valid, bytes8 nodeId, bytes32 proofId) =
            slasher.verifyEquivocationProof(opPubkey, 7, 420, digestA, sigA, digestB, sigB);
        assertTrue(valid);
        assertEq(nodeId, opNodeId);
        assertFalse(slasher.processedProofs(proofId));

        // State-mutating slash reverts SlashingDisabled() without marking proof processed.
        vm.prank(CHALLENGER);
        vm.expectRevert(FaultProofSlasherV1.SlashingDisabled.selector);
        slasher.slashEquivocation(opPubkey, 7, 420, digestA, sigA, digestB, sigB);
        assertFalse(slasher.processedProofs(proofId));
        assertFalse(slasher.isSlashed(opNodeId));

        // Non-governor cannot enable slashing.
        vm.prank(RANDOM_CALLER);
        vm.expectRevert(FaultProofSlasherV1.Unauthorized.selector);
        slasher.setSlashingEnabled(true);

        // Governor enables slashing -> exact same proof now executes cleanly.
        vm.prank(GOVERNOR);
        slasher.setSlashingEnabled(true);
        assertTrue(slasher.slashingEnabled());

        vm.prank(CHALLENGER);
        (bytes32 execProofId, uint256 slashedWei) =
            slasher.slashEquivocation(opPubkey, 7, 420, digestA, sigA, digestB, sigB);
        assertEq(execProofId, proofId);
        assertEq(slashedWei, 50 ether); // 50% of 100 ether bond
        assertTrue(slasher.isSlashed(opNodeId));
    }

    // ============ 2. Equivocation Slash & Double-Slash Rejection (Exact & Swapped Order) ============

    function test_equivocationSlash_and_doubleSlashRejectedIncludingSwappedOrder() public {
        vm.prank(GOVERNOR);
        slasher.setSlashingEnabled(true);

        bytes32 digestA = sha256("header-hash-A");
        bytes32 digestB = sha256("header-hash-B");
        bytes memory sigA = MockPoAICryptoHelpers.mockSignMLDSA65(opPubkey, slasher.consensusMessage(3, 99, digestA));
        bytes memory sigB = MockPoAICryptoHelpers.mockSignMLDSA65(opPubkey, slasher.consensusMessage(3, 99, digestB));

        uint256 burnBefore = slasher.BURN_ADDRESS().balance;

        vm.prank(CHALLENGER);
        (bytes32 proofId, uint256 slashedWei) = slasher.slashEquivocation(opPubkey, 3, 99, digestA, sigA, digestB, sigB);

        // 50% of 100 AI = 50 AI slashed; 20% = 10 AI challenger bounty; 80% = 40 AI burned.
        assertEq(slashedWei, 50 ether);
        assertEq(slasher.claimableBounty(CHALLENGER), 10 ether);
        assertEq(slasher.totalBurnedWei(), 40 ether);
        assertEq(slasher.BURN_ADDRESS().balance, burnBefore + 40 ether);
        assertTrue(slasher.processedProofs(proofId));

        (,, uint256 remainingBond,,, uint256 totalSlashed, uint32 faultCount, bool isSlashedFlag,) =
            slasher.bonds(opNodeId);
        assertEq(remainingBond, 50 ether);
        assertEq(totalSlashed, 50 ether);
        assertEq(faultCount, 1);
        assertTrue(isSlashedFlag);

        // Exact replay rejected (idempotent by proofId).
        vm.prank(CHALLENGER);
        vm.expectRevert(abi.encodeWithSelector(FaultProofSlasherV1.ProofAlreadyProcessed.selector, proofId));
        slasher.slashEquivocation(opPubkey, 3, 99, digestA, sigA, digestB, sigB);

        // Swapped-order (B, A) replay maps to the EXACT same canonical proofId and is rejected!
        bytes32 swappedProofId = slasher.computeEquivocationProofId(opNodeId, 3, 99, digestB, digestA);
        assertEq(swappedProofId, proofId);
        vm.prank(RANDOM_CALLER);
        vm.expectRevert(abi.encodeWithSelector(FaultProofSlasherV1.ProofAlreadyProcessed.selector, proofId));
        slasher.slashEquivocation(opPubkey, 3, 99, digestB, sigB, digestA, sigA);

        // Challenger withdraws pull-payment bounty.
        uint256 chBefore = CHALLENGER.balance;
        vm.prank(CHALLENGER);
        uint256 bountyPaid = slasher.withdrawBounty();
        assertEq(bountyPaid, 10 ether);
        assertEq(CHALLENGER.balance, chBefore + 10 ether);
    }

    // ============ 3. Invalid Computation Quorum-Refuted Slash ============

    function test_invalidComputationSlash_quorumRefutation_and_antiCheatChecks() public {
        vm.prank(GOVERNOR);
        slasher.setSlashingEnabled(true);

        uint64 epoch = 12;
        bytes32 claimedPayload = sha256("forged-inference-output");
        bytes32 expectedOutput = sha256("deterministic-correct-output");

        bytes memory opSig = MockPoAICryptoHelpers.mockSignMLDSA65(
            opPubkey, AIMiningPrecompileLib.receiptSigningMessage(claimedPayload)
        );
        bytes memory refuteMsg = slasher.refutationMessage(epoch, opNodeId, claimedPayload, expectedOutput);

        bytes[] memory pks = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        pks[0] = verifierPk1;
        pks[1] = verifierPk2;
        sigs[0] = MockPoAICryptoHelpers.mockSignMLDSA65(verifierPk1, refuteMsg);
        sigs[1] = MockPoAICryptoHelpers.mockSignMLDSA65(verifierPk2, refuteMsg);

        // Rejects quorum < 2.
        bytes[] memory onePk = new bytes[](1);
        bytes[] memory oneSig = new bytes[](1);
        onePk[0] = verifierPk1;
        oneSig[0] = sigs[0];
        vm.expectRevert(abi.encodeWithSelector(FaultProofSlasherV1.InsufficientQuorum.selector, 1, 2));
        slasher.slashInvalidComputation(opPubkey, epoch, claimedPayload, opSig, expectedOutput, onePk, oneSig);

        // Rejects duplicate verifier key (trying to pass 1 verifier twice).
        bytes[] memory dupPks = new bytes[](2);
        bytes[] memory dupSigs = new bytes[](2);
        dupPks[0] = verifierPk1;
        dupPks[1] = verifierPk1;
        dupSigs[0] = sigs[0];
        dupSigs[1] = sigs[0];
        vm.expectRevert(FaultProofSlasherV1.VerifiersNotStrictlySorted.selector);
        slasher.slashInvalidComputation(opPubkey, epoch, claimedPayload, opSig, expectedOutput, dupPks, dupSigs);

        // Rejects unauthorized verifier key.
        bytes memory roguePk = MockPoAICryptoHelpers.mockPubkey("rogue-verifier-zzzz");
        bytes[] memory roguePks = new bytes[](2);
        bytes[] memory rogueSigs = new bytes[](2);
        if (sha256(verifierPk1) < sha256(roguePk)) {
            roguePks[0] = verifierPk1;
            roguePks[1] = roguePk;
            rogueSigs[0] = sigs[0];
            rogueSigs[1] = MockPoAICryptoHelpers.mockSignMLDSA65(roguePk, refuteMsg);
        } else {
            roguePks[0] = roguePk;
            roguePks[1] = verifierPk1;
            rogueSigs[0] = MockPoAICryptoHelpers.mockSignMLDSA65(roguePk, refuteMsg);
            rogueSigs[1] = sigs[0];
        }
        vm.expectRevert(abi.encodeWithSelector(FaultProofSlasherV1.UnauthorizedVerifier.selector, sha256(roguePk)));
        slasher.slashInvalidComputation(opPubkey, epoch, claimedPayload, opSig, expectedOutput, roguePks, rogueSigs);

        // Valid 2-of-3 quorum refutation slashes 25% of 100 AI = 25 AI.
        vm.prank(CHALLENGER);
        (bytes32 proofId, uint256 slashedWei) =
            slasher.slashInvalidComputation(opPubkey, epoch, claimedPayload, opSig, expectedOutput, pks, sigs);
        assertEq(slashedWei, 25 ether);
        assertEq(slasher.claimableBounty(CHALLENGER), 5 ether); // 20% of 25 AI
        assertEq(slasher.totalBurnedWei(), 20 ether); // 80% of 25 AI
        assertTrue(slasher.processedProofs(proofId));

        // Double-slash with a DIFFERENT verifier subset (pk2 + pk3) for the same fault is rejected!
        bytes[] memory pks23 = new bytes[](2);
        bytes[] memory sigs23 = new bytes[](2);
        pks23[0] = verifierPk2;
        pks23[1] = verifierPk3;
        sigs23[0] = MockPoAICryptoHelpers.mockSignMLDSA65(verifierPk2, refuteMsg);
        sigs23[1] = MockPoAICryptoHelpers.mockSignMLDSA65(verifierPk3, refuteMsg);

        vm.expectRevert(abi.encodeWithSelector(FaultProofSlasherV1.ProofAlreadyProcessed.selector, proofId));
        slasher.slashInvalidComputation(opPubkey, epoch, claimedPayload, opSig, expectedOutput, pks23, sigs23);
    }

    // ============ 4. Partition / Timeout / Missed Heartbeat Impossibility ============

    function test_partitionTimeoutMissedHeartbeat_structurallyImpossibleToSlash() public {
        vm.prank(GOVERNOR);
        slasher.setSlashingEnabled(true);

        // 4a. Even after 365 days of complete silence (partition / offline / missed heartbeats),
        // operator bond is 100% intact and unslashable.
        vm.warp(block.timestamp + 365 days);
        (,, uint256 bondedWei,,,,, bool slashedFlag,) = slasher.bonds(opNodeId);
        assertEq(bondedWei, 100 ether);
        assertFalse(slashedFlag);

        // 4b. Submitting identical messages (e.g., rebroadcast after partition) is NOT equivocation.
        bytes32 sameDigest = sha256("honest-rebroadcast-after-partition");
        bytes memory sig = MockPoAICryptoHelpers.mockSignMLDSA65(opPubkey, slasher.consensusMessage(1, 50, sameDigest));
        vm.expectRevert(FaultProofSlasherV1.NotConflictingMessages.selector);
        slasher.slashEquivocation(opPubkey, 1, 50, sameDigest, sig, sameDigest, sig);

        // 4c. Submitting valid signatures from DIFFERENT heights (height 50 vs height 51) fails ML-DSA verification
        // because equivocation strictly binds both messages to the exact same (epoch, height).
        bytes32 d50 = sha256("block-50");
        bytes32 d51 = sha256("block-51");
        bytes memory sig50 = MockPoAICryptoHelpers.mockSignMLDSA65(opPubkey, slasher.consensusMessage(1, 50, d50));
        bytes memory sig51 = MockPoAICryptoHelpers.mockSignMLDSA65(opPubkey, slasher.consensusMessage(1, 51, d51));
        vm.expectRevert(FaultProofSlasherV1.InvalidMLDSASignature.selector);
        slasher.slashEquivocation(opPubkey, 1, 50, d50, sig50, d51, sig51);

        // 4d. Attempting to call hypothetical non-existent liveness/admin slash selectors fails unconditionally.
        (bool okTimeout,) = address(slasher).call(abi.encodeWithSignature("slashTimeout(bytes8)", opNodeId));
        (bool okHeartbeat,) = address(slasher).call(abi.encodeWithSignature("slashMissedHeartbeat(bytes8)", opNodeId));
        (bool okPartition,) = address(slasher).call(abi.encodeWithSignature("slashPartition(bytes8)", opNodeId));
        (bool okAdminSlash,) =
            address(slasher).call(abi.encodeWithSignature("adminSlash(bytes8,uint256)", opNodeId, 50 ether));
        assertFalse(okTimeout);
        assertFalse(okHeartbeat);
        assertFalse(okPartition);
        assertFalse(okAdminSlash);

        // 4e. Operator can cleanly unbond and withdraw 100% of stake after cooldown.
        vm.prank(OPERATOR_OWNER);
        slasher.requestUnbond(opNodeId, 100 ether);

        // Blocked before cooldown completes.
        vm.prank(OPERATOR_OWNER);
        vm.expectRevert();
        slasher.withdrawUnbonded(opNodeId);

        vm.warp(block.timestamp + UNBOND_DELAY);
        uint256 beforeBal = OPERATOR_OWNER.balance;
        vm.prank(OPERATOR_OWNER);
        uint256 withdrawn = slasher.withdrawUnbonded(opNodeId);
        assertEq(withdrawn, 100 ether);
        assertEq(OPERATOR_OWNER.balance, beforeBal + 100 ether);
    }

    // ============ 5. Slash During Unbond Cooldown Caps Withdrawal Safely ============

    function test_slashDuringUnbondCooldownCapsWithdrawal() public {
        vm.prank(GOVERNOR);
        slasher.setSlashingEnabled(true);

        // Operator attempts to flee by requesting 100% unbond.
        vm.prank(OPERATOR_OWNER);
        slasher.requestUnbond(opNodeId, 100 ether);

        // Before cooldown ends, challenger submits valid equivocation proof -> 50% slashed!
        vm.warp(block.timestamp + 2 days);
        bytes32 dA = sha256("flee-fork-A");
        bytes32 dB = sha256("flee-fork-B");
        bytes memory sA = MockPoAICryptoHelpers.mockSignMLDSA65(opPubkey, slasher.consensusMessage(9, 10, dA));
        bytes memory sB = MockPoAICryptoHelpers.mockSignMLDSA65(opPubkey, slasher.consensusMessage(9, 10, dB));
        vm.prank(CHALLENGER);
        slasher.slashEquivocation(opPubkey, 9, 10, dA, sA, dB, sB);

        // After cooldown elapses, operator can withdraw only the remaining 50 AI (not 100 AI).
        vm.warp(block.timestamp + UNBOND_DELAY);
        vm.prank(OPERATOR_OWNER);
        uint256 withdrawn = slasher.withdrawUnbonded(opNodeId);
        assertEq(withdrawn, 50 ether);
    }
}
