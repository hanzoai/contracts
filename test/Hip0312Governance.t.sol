// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IMlDsa65Verifier, LuxAciMlDsa65Verifier, MockMlDsa65Verifier} from "../src/governance/IMlDsa65Verifier.sol";
import {ExpertGuildRegistry} from "../src/governance/ExpertGuildRegistry.sol";
import {AiImprovementNFT} from "../src/governance/AiImprovementNFT.sol";
import {ZenEpochGovernor} from "../src/governance/ZenEpochGovernor.sol";

/**
 * @title Hip0312GovernanceTest
 * @notice Comprehensive Foundry unit & security-invariant test suite for HIP-0312 / ZIP-0607:
 *         - Decentralized AI Improvement NFTs (RftDiscovery, SkillDelta, PleBank, HumanCuratedDataset)
 *         - Soulbound ExpertRep & Human Domain Expert Guilds (Chamber 2)
 *         - Unbypassable Cryptographic Constitution (Chamber 3)
 *         - 48-hour optimistic challenge window + auto-rollback + challenger bounty
 *         - 3-tranche Shapley retention vesting (30% Day 0 / 35% Day 7 / 35% Day 30)
 */
contract Hip0312GovernanceTest is Test {
    MockMlDsa65Verifier internal verifier;
    ExpertGuildRegistry internal guild;
    AiImprovementNFT internal nft;
    ZenEpochGovernor internal governor;

    address internal dao = makeAddr("daoChamber1");
    address internal coordinator = makeAddr("auditCoordinator");
    address internal alice = makeAddr("aliceContributor");
    address internal bob = makeAddr("bobContributor");
    address internal carol = makeAddr("carolContributor");
    address internal dave = makeAddr("daveContributor");
    address internal sybil = makeAddr("sybilAttacker");
    address internal challenger = makeAddr("optimisticChallenger");
    address internal enterprise = makeAddr("enterpriseGateway");

    address internal v1 = makeAddr("vrfVerifier1");
    address internal v2 = makeAddr("vrfVerifier2");
    address internal v3 = makeAddr("vrfVerifier3");
    bytes internal v1Pk = abi.encodePacked("ML-DSA-65-PK-VERIFIER-1");
    bytes internal v2Pk = abi.encodePacked("ML-DSA-65-PK-VERIFIER-2");
    bytes internal v3Pk = abi.encodePacked("ML-DSA-65-PK-VERIFIER-3");

    address internal expert1 = makeAddr("domainExpert1");
    address internal expert2 = makeAddr("domainExpert2");
    address internal expert3 = makeAddr("domainExpert3");
    address internal badExpert = makeAddr("badExpert");

    bytes32 internal constant ZEN8_GENESIS_DIGEST = keccak256("zen8-canonical-bf16-genesis-sha256");

    uint256 internal constant MIN_SUBMISSION_BOND = 1 ether;
    uint256 internal constant COMPUTE_FEE = 0.25 ether;
    uint16 internal constant MIN_GAIN_BPS = 200; // +2.0 pts
    uint8 internal constant QUORUM_M = 2;
    uint256 internal constant MIN_PROPOSAL_BOND = 4 ether;

    function setUp() public {
        vm.deal(dao, 1000 ether);
        vm.deal(coordinator, 100 ether);
        vm.deal(alice, 50 ether);
        vm.deal(bob, 50 ether);
        vm.deal(carol, 50 ether);
        vm.deal(dave, 50 ether);
        vm.deal(sybil, 50 ether);
        vm.deal(challenger, 10 ether);
        vm.deal(enterprise, 100 ether);

        verifier = new MockMlDsa65Verifier();

        guild = new ExpertGuildRegistry(
            dao,
            coordinator,
            1 ether, // minExpertBondWei
            2 ether, // maxEvalFamilyRewardWei
            100, // minVetoRep
            250, // vetoThresholdRep
            2 // minVetoExperts
        );
        vm.deal(address(guild), 50 ether);

        nft = new AiImprovementNFT(
            dao,
            IMlDsa65Verifier(address(verifier)),
            MIN_SUBMISSION_BOND,
            COMPUTE_FEE,
            MIN_GAIN_BPS,
            QUORUM_M
        );

        governor = new ZenEpochGovernor(
            dao,
            IMlDsa65Verifier(address(verifier)),
            guild,
            nft,
            ZEN8_GENESIS_DIGEST,
            MIN_GAIN_BPS,
            QUORUM_M,
            MIN_PROPOSAL_BOND
        );

        vm.startPrank(dao);
        nft.setEpochGovernor(address(governor));
        nft.registerVerifier{value: 5 ether}(v1, verifier.publicKeyHash(v1Pk));
        nft.registerVerifier{value: 5 ether}(v2, verifier.publicKeyHash(v2Pk));
        nft.registerVerifier{value: 5 ether}(v3, verifier.publicKeyHash(v3Pk));

        guild.registerExpert{value: 2 ether}(expert1, 0, keccak256("exp1-mldsa"), 150);
        guild.registerExpert{value: 2 ether}(expert2, 5, keccak256("exp2-mldsa"), 150);
        guild.registerExpert{value: 2 ether}(expert3, 4, keccak256("exp3-mldsa"), 200);
        guild.registerExpert{value: 2 ether}(badExpert, 1, keccak256("bad-mldsa"), 120);

        governor.fundTreasury{value: 200 ether}();
        vm.stopPrank();
    }

    // ============ Helpers ============

    function _submitAndVerifyAsset(
        address contributor,
        AiImprovementNFT.AssetKind kind,
        bytes32 contentDigest,
        uint16 royaltyBps,
        uint16 lowerCiGainBps
    ) internal returns (uint256 tokenId) {
        vm.prank(contributor);
        tokenId = nft.submitImprovement{value: MIN_SUBMISSION_BOND}(
            kind,
            contentDigest,
            keccak256(abi.encodePacked("blake3:", contentDigest)),
            ZEN8_GENESIS_DIGEST,
            keccak256(abi.encodePacked("pq:", contributor)),
            contributor,
            royaltyBps,
            "ipfs://bafy-hip0312-artifact"
        );

        bytes32 transcript = keccak256(abi.encodePacked("transcript:", tokenId, contentDigest));
        bytes32 digest = nft.computeAttestationDigest(
            tokenId,
            transcript,
            true, // gate12Passed
            0, // contaminationBps
            50, // maxDomainRegressionBps <= 200
            lowerCiGainBps,
            0 // routedExpertsTouched == 0
        );

        bytes memory sig1 = verifier.signDigestMock(v1Pk, digest);
        bytes memory sig2 = verifier.signDigestMock(v2Pk, digest);

        nft.submitVerifierAttestation(tokenId, transcript, true, 0, 50, lowerCiGainBps, 0, v1Pk, sig1);
        nft.submitVerifierAttestation(tokenId, transcript, true, 0, 50, lowerCiGainBps, 0, v2Pk, sig2);
    }

    function _buildQuorumSigs(bytes32 digest) internal view returns (bytes[] memory pks, bytes[] memory sigs) {
        pks = new bytes[](2);
        sigs = new bytes[](2);
        pks[0] = v1Pk;
        pks[1] = v2Pk;
        sigs[0] = verifier.signDigestMock(v1Pk, digest);
        sigs[1] = verifier.signDigestMock(v2Pk, digest);
    }

    // ============ 1. Full Happy Path: 4 Assets -> Quorum -> Shapley -> 48h -> 30/35/35 Vesting + ERC-2981 ============

    function test_happyPath_allFourAssets_quorumVerify_shapleyMerge_48h_3TrancheVesting() public {
        // Submit & verify all 4 AI Improvement NFT asset classes
        uint256 rftId = _submitAndVerifyAsset(alice, AiImprovementNFT.AssetKind.RftDiscovery, keccak256("rft-p0-v1"), 500, 320);
        uint256 deltaId = _submitAndVerifyAsset(bob, AiImprovementNFT.AssetKind.SkillDelta, keccak256("skill-delta-l24"), 1000, 410);
        uint256 pleId = _submitAndVerifyAsset(carol, AiImprovementNFT.AssetKind.PleBank, keccak256("plebank-physics-v1"), 750, 290);
        uint256 dataId = _submitAndVerifyAsset(dave, AiImprovementNFT.AssetKind.HumanCuratedDataset, keccak256("curated-stem-v1"), 400, 260);

        assertTrue(nft.isVerifiedAsset(rftId));
        assertTrue(nft.isVerifiedAsset(deltaId));
        assertTrue(nft.isVerifiedAsset(pleId));
        assertTrue(nft.isVerifiedAsset(dataId));

        // Verify ERC-165 interface support (ERC-721, ERC-1155, ERC-2981)
        assertTrue(nft.supportsInterface(0x80ac58cd));
        assertTrue(nft.supportsInterface(0xd9b67a26));
        assertTrue(nft.supportsInterface(0x2a55205a));

        // Verify ERC-1155 mount license minting & transfer for PleBankNFT
        vm.prank(carol);
        nft.mintLicenseEdition(pleId, enterprise, 10);
        assertEq(nft.balanceOf(enterprise, pleId), 10);

        // Verify ERC-2981 perpetual mount royalty routing (10% on 10 ether = 1 ether for Bob's SkillDelta)
        (address rReceiver, uint256 rAmt) = nft.royaltyInfo(deltaId, 10 ether);
        assertEq(rReceiver, bob);
        assertEq(rAmt, 1 ether);

        uint256 bobBeforeRoyalty = bob.balance;
        vm.prank(enterprise);
        nft.payMountRoyalty{value: 10 ether}(deltaId);
        vm.prank(bob);
        nft.claimRoyalties();
        assertEq(bob.balance - bobBeforeRoyalty, 1 ether);

        // Chamber 1 DAO proposes Epoch 1 with Tier-3 Shapley LOO weights (40/30/20/10) on 100 ether pool
        uint256[] memory tokenIds = new uint256[](4);
        tokenIds[0] = rftId;
        tokenIds[1] = deltaId;
        tokenIds[2] = pleId;
        tokenIds[3] = dataId;

        uint16[] memory shapley = new uint16[](4);
        shapley[0] = 4000; // Alice: 40 ether
        shapley[1] = 3000; // Bob:   30 ether
        shapley[2] = 2000; // Carol: 20 ether
        shapley[3] = 1000; // Dave:  10 ether

        bytes32 candDigest = keccak256("zen8-epoch1-soup-checkpoint");
        bytes32 soupDigest = keccak256("hanzo-model-soup-epoch1-manifest");

        ZenEpochGovernor.Chamber3Proof memory proof = ZenEpochGovernor.Chamber3Proof({
            evalTranscriptDigest: keccak256("epoch1-sei-compare-and-gate12"),
            gate12Passed: true,
            contaminationBps: 0,
            maxDomainRegressionBps: 80, // 0.80 pts <= 2.0 pts
            lowerCiGainBps: 350, // +3.50 pts >= 2.0 pts
            routedExpertsTouched: 0,
            quorumCount: 2
        });

        bytes32 proofDigest = governor.computeEpochProofDigest(0, candDigest, soupDigest, proof);
        (bytes[] memory pks, bytes[] memory sigs) = _buildQuorumSigs(proofDigest);

        vm.prank(dao);
        uint256 epochId = governor.proposeEpoch{value: MIN_PROPOSAL_BOND}(
            candDigest,
            soupDigest,
            100 ether,
            tokenIds,
            shapley,
            proof,
            pks,
            sigs
        );
        assertEq(epochId, 1);

        // Cannot finalize before 48-hour optimistic challenge window expires
        vm.expectRevert();
        governor.finalizeEpoch(epochId);

        // Warp past 48 hours and finalize
        vm.warp(block.timestamp + 48 hours);
        governor.finalizeEpoch(epochId);

        assertEq(governor.activeEpochId(), 1);
        assertEq(governor.activeCheckpointDigest(), candDigest);

        // === Tranche 1 (Day 0 merge): exact 30% ===
        uint256 aliceBal0 = alice.balance;
        uint256 bobBal0 = bob.balance;
        uint256 carolBal0 = carol.balance;
        uint256 daveBal0 = dave.balance;

        vm.prank(alice);
        governor.claimVestedReward(epochId);
        vm.prank(bob);
        governor.claimVestedReward(epochId);
        vm.prank(carol);
        governor.claimVestedReward(epochId);
        vm.prank(dave);
        governor.claimVestedReward(epochId);

        assertEq(alice.balance - aliceBal0, 12 ether); // 30% of 40 ether
        assertEq(bob.balance - bobBal0, 9 ether); // 30% of 30 ether
        assertEq(carol.balance - carolBal0, 6 ether); // 30% of 20 ether
        assertEq(dave.balance - daveBal0, 3 ether); // 30% of 10 ether

        // Cannot double-claim Day 0
        vm.prank(alice);
        vm.expectRevert(ZenEpochGovernor.NothingToClaim.selector);
        governor.claimVestedReward(epochId);

        // === Tranche 2 (Day 7 retention pass): exact 35% ===
        vm.warp(block.timestamp + 7 days);
        bytes32 d7Transcript = keccak256("epoch1-day7-retention-pass");
        bytes32 d7Digest = governor.computeRetentionDigest(epochId, 7, true, d7Transcript);
        (bytes[] memory d7Pks, bytes[] memory d7Sigs) = _buildQuorumSigs(d7Digest);
        governor.recordRetentionCheckpoint(epochId, 7, true, d7Transcript, d7Pks, d7Sigs);

        uint256 aliceBal7 = alice.balance;
        uint256 bobBal7 = bob.balance;
        uint256 carolBal7 = carol.balance;
        uint256 daveBal7 = dave.balance;

        vm.prank(alice);
        governor.claimVestedReward(epochId);
        vm.prank(bob);
        governor.claimVestedReward(epochId);
        vm.prank(carol);
        governor.claimVestedReward(epochId);
        vm.prank(dave);
        governor.claimVestedReward(epochId);

        assertEq(alice.balance - aliceBal7, 14 ether); // 35% of 40 ether
        assertEq(bob.balance - bobBal7, 10.5 ether); // 35% of 30 ether
        assertEq(carol.balance - carolBal7, 7 ether); // 35% of 20 ether
        assertEq(dave.balance - daveBal7, 3.5 ether); // 35% of 10 ether

        // === Tranche 3 (Day 30 retention pass): exact 35% ===
        vm.warp(block.timestamp + 23 days); // cumulative 30 days since finalization
        bytes32 d30Transcript = keccak256("epoch1-day30-retention-pass");
        bytes32 d30Digest = governor.computeRetentionDigest(epochId, 30, true, d30Transcript);
        (bytes[] memory d30Pks, bytes[] memory d30Sigs) = _buildQuorumSigs(d30Digest);
        governor.recordRetentionCheckpoint(epochId, 30, true, d30Transcript, d30Pks, d30Sigs);

        uint256 aliceBal30 = alice.balance;
        uint256 bobBal30 = bob.balance;
        uint256 carolBal30 = carol.balance;
        uint256 daveBal30 = dave.balance;

        vm.prank(alice);
        governor.claimVestedReward(epochId);
        vm.prank(bob);
        governor.claimVestedReward(epochId);
        vm.prank(carol);
        governor.claimVestedReward(epochId);
        vm.prank(dave);
        governor.claimVestedReward(epochId);

        assertEq(alice.balance - aliceBal30, 14 ether); // 35% of 40 ether -> total 40 ether (100%)
        assertEq(bob.balance - bobBal30, 10.5 ether); // 35% of 30 ether -> total 30 ether (100%)
        assertEq(carol.balance - carolBal30, 7 ether); // 35% of 20 ether -> total 20 ether (100%)
        assertEq(dave.balance - daveBal30, 3.5 ether); // 35% of 10 ether -> total 10 ether (100%)
    }

    // ============ 2. Chamber 1 DAO CANNOT Bypass Chamber 3 Constitution ============

    function test_chamber1CannotBypassChamber3_gate12False_contamination_orRegression() public {
        uint256 tid = _submitAndVerifyAsset(alice, AiImprovementNFT.AssetKind.SkillDelta, keccak256("delta-clean"), 500, 300);

        uint256[] memory tokenIds = new uint256[](1);
        tokenIds[0] = tid;
        uint16[] memory shapley = new uint16[](1);
        shapley[0] = 10_000;

        bytes32 candDigest = keccak256("unsafe-candidate");
        bytes32 soupDigest = keccak256("unsafe-soup");

        // Case A: gate12Passed == false MUST REVERT
        ZenEpochGovernor.Chamber3Proof memory badGate = ZenEpochGovernor.Chamber3Proof({
            evalTranscriptDigest: keccak256("bad-gate12"),
            gate12Passed: false,
            contaminationBps: 0,
            maxDomainRegressionBps: 0,
            lowerCiGainBps: 500,
            routedExpertsTouched: 0,
            quorumCount: 2
        });
        bytes32 d1 = governor.computeEpochProofDigest(0, candDigest, soupDigest, badGate);
        (bytes[] memory pks1, bytes[] memory sigs1) = _buildQuorumSigs(d1);

        vm.prank(dao);
        vm.expectRevert(abi.encodeWithSelector(ZenEpochGovernor.Chamber3ConstitutionViolation.selector, "gate12Passed=false"));
        governor.proposeEpoch{value: MIN_PROPOSAL_BOND}(candDigest, soupDigest, 10 ether, tokenIds, shapley, badGate, pks1, sigs1);

        // Case B: contaminationBps > 0 MUST REVERT
        ZenEpochGovernor.Chamber3Proof memory contaminated = ZenEpochGovernor.Chamber3Proof({
            evalTranscriptDigest: keccak256("contaminated"),
            gate12Passed: true,
            contaminationBps: 1,
            maxDomainRegressionBps: 0,
            lowerCiGainBps: 500,
            routedExpertsTouched: 0,
            quorumCount: 2
        });
        bytes32 d2 = governor.computeEpochProofDigest(0, candDigest, soupDigest, contaminated);
        (bytes[] memory pks2, bytes[] memory sigs2) = _buildQuorumSigs(d2);

        vm.prank(dao);
        vm.expectRevert(abi.encodeWithSelector(ZenEpochGovernor.Chamber3ConstitutionViolation.selector, "contaminationBps>0"));
        governor.proposeEpoch{value: MIN_PROPOSAL_BOND}(candDigest, soupDigest, 10 ether, tokenIds, shapley, contaminated, pks2, sigs2);

        // Case C: maxDomainRegressionBps > 200 (2.0 pts) MUST REVERT
        ZenEpochGovernor.Chamber3Proof memory regressed = ZenEpochGovernor.Chamber3Proof({
            evalTranscriptDigest: keccak256("regressed"),
            gate12Passed: true,
            contaminationBps: 0,
            maxDomainRegressionBps: 201,
            lowerCiGainBps: 500,
            routedExpertsTouched: 0,
            quorumCount: 2
        });
        bytes32 d3 = governor.computeEpochProofDigest(0, candDigest, soupDigest, regressed);
        (bytes[] memory pks3, bytes[] memory sigs3) = _buildQuorumSigs(d3);

        vm.prank(dao);
        vm.expectRevert(abi.encodeWithSelector(ZenEpochGovernor.Chamber3ConstitutionViolation.selector, "maxDomainRegressionBps>200"));
        governor.proposeEpoch{value: MIN_PROPOSAL_BOND}(candDigest, soupDigest, 10 ether, tokenIds, shapley, regressed, pks3, sigs3);

        // Case D: routedExpertsTouched > 0 MUST REVERT
        ZenEpochGovernor.Chamber3Proof memory mutatedExperts = ZenEpochGovernor.Chamber3Proof({
            evalTranscriptDigest: keccak256("mutated-experts"),
            gate12Passed: true,
            contaminationBps: 0,
            maxDomainRegressionBps: 0,
            lowerCiGainBps: 500,
            routedExpertsTouched: 1,
            quorumCount: 2
        });
        bytes32 d4 = governor.computeEpochProofDigest(0, candDigest, soupDigest, mutatedExperts);
        (bytes[] memory pks4, bytes[] memory sigs4) = _buildQuorumSigs(d4);

        vm.prank(dao);
        vm.expectRevert(abi.encodeWithSelector(ZenEpochGovernor.Chamber3ConstitutionViolation.selector, "routedExpertsTouched!=0"));
        governor.proposeEpoch{value: MIN_PROPOSAL_BOND}(candDigest, soupDigest, 10 ether, tokenIds, shapley, mutatedExperts, pks4, sigs4);

        // Case E: Chamber 1 DAO cannot lower minGainBps below CONSTITUTIONAL_MIN_GAIN_FLOOR_BPS (50 bps)
        uint16[5] memory weights = [uint16(2000), uint16(2000), uint16(2000), uint16(2000), uint16(2000)];
        vm.prank(dao);
        vm.expectRevert(abi.encodeWithSelector(ZenEpochGovernor.InvalidGainFloor.selector, uint16(10), uint16(50)));
        governor.setDaoParameters(10, 5000, weights);
    }

    // ============ 3. Sybil Duplicate contentDigest Reverts & Zero Marginal Shapley Earns Zero ============

    function test_sybilDuplicateContentDigestReverts_andZeroMarginalShapleyGetsZeroReward() public {
        bytes32 originalDigest = keccak256("unique-reasoning-trajectory-p0");
        uint256 honestId = _submitAndVerifyAsset(alice, AiImprovementNFT.AssetKind.RftDiscovery, originalDigest, 500, 310);

        // Verbatim duplicate contentDigest MUST REVERT immediately (first-to-commit Sybil guard)
        vm.prank(sybil);
        vm.expectRevert(abi.encodeWithSelector(AiImprovementNFT.DuplicateContentDigest.selector, originalDigest, honestId));
        nft.submitImprovement{value: MIN_SUBMISSION_BOND}(
            AiImprovementNFT.AssetKind.RftDiscovery,
            originalDigest,
            keccak256("blake3-sybil"),
            ZEN8_GENESIS_DIGEST,
            keccak256("pq-sybil"),
            sybil,
            500,
            "ipfs://sybil-copy"
        );

        // Paraphrased Sybil clone gets distinct digest, passes Tier 2, but Tier-3 LOO ablation assigns shapley = 0
        uint256 sybilId = _submitAndVerifyAsset(sybil, AiImprovementNFT.AssetKind.RftDiscovery, keccak256("paraphrased-sybil"), 500, 210);

        uint256[] memory tokenIds = new uint256[](2);
        tokenIds[0] = honestId;
        tokenIds[1] = sybilId;

        uint16[] memory shapley = new uint16[](2);
        shapley[0] = 10_000; // Alice contributes 100% of marginal LOO lift
        shapley[1] = 0; // Sybil clone has 0 marginal LOO lift

        bytes32 candDigest = keccak256("epoch-sybil-test");
        bytes32 soupDigest = keccak256("soup-sybil-test");
        ZenEpochGovernor.Chamber3Proof memory proof = ZenEpochGovernor.Chamber3Proof({
            evalTranscriptDigest: keccak256("transcript-sybil"),
            gate12Passed: true,
            contaminationBps: 0,
            maxDomainRegressionBps: 10,
            lowerCiGainBps: 310,
            routedExpertsTouched: 0,
            quorumCount: 2
        });
        bytes32 proofDigest = governor.computeEpochProofDigest(0, candDigest, soupDigest, proof);
        (bytes[] memory pks, bytes[] memory sigs) = _buildQuorumSigs(proofDigest);

        vm.prank(dao);
        uint256 epId = governor.proposeEpoch{value: MIN_PROPOSAL_BOND}(
            candDigest,
            soupDigest,
            50 ether,
            tokenIds,
            shapley,
            proof,
            pks,
            sigs
        );

        vm.warp(block.timestamp + 48 hours);
        governor.finalizeEpoch(epId);

        // Sybil gets strictly 0 reward
        assertEq(governor.claimableVestedReward(epId, sybil), 0);
        vm.prank(sybil);
        vm.expectRevert(ZenEpochGovernor.NothingToClaim.selector);
        governor.claimVestedReward(epId);

        // Honest contributor gets full 30% of 50 ether = 15 ether at merge
        assertEq(governor.claimableVestedReward(epId, alice), 15 ether);
    }

    // ============ 4. Canary Trap / Privacy Leak Instant 100% Slash (50% Burn / 50% Verifiers) + Key Ban ============

    function test_canaryOrPrivacyLeak_100PercentSlash_50Burn_50Verifiers_andPermanentKeyBan() public {
        bytes32 attackerPqKey = keccak256("sybil-mldsa65-key");
        vm.prank(sybil);
        uint256 badTokenId = nft.submitImprovement{value: 2 ether}(
            AiImprovementNFT.AssetKind.PleBank,
            keccak256("leaked-pii-plebank"),
            keccak256("blake3-leaked"),
            ZEN8_GENESIS_DIGEST,
            attackerPqKey,
            sybil,
            500,
            "ipfs://bad-plebank"
        );

        uint256 deadBefore = nft.BURN_ADDRESS().balance;
        uint256 poolBefore = nft.verifierFeePoolWei();

        bytes32 slashProofDigest = keccak256("canary-trap-hit-and-gate4-pii-proof");
        bytes32 digest = nft.computeCanarySlashDigest(badTokenId, slashProofDigest);
        bytes memory sig1 = verifier.signDigestMock(v1Pk, digest);

        nft.reportCanaryOrPrivacyViolation(badTokenId, slashProofDigest, v1Pk, sig1);

        // 100% of 2 ether bond slashed: 50% burned (1 ether) + 50% verifier fee pool (1 ether)
        assertEq(nft.BURN_ADDRESS().balance - deadBefore, 1 ether);
        assertEq(nft.totalBurnedWei(), 1 ether);
        assertEq(nft.verifierFeePoolWei() - poolBefore, 1 ether);

        // Asset is Slashed and both address & ML-DSA-65 key are permanently banned
        assertEq(uint8(nft.getAsset(badTokenId).status), uint8(AiImprovementNFT.AssetStatus.Slashed));
        assertTrue(nft.bannedContributors(sybil));
        assertTrue(nft.bannedPqKeys(attackerPqKey));
        assertFalse(nft.isVerifiedAsset(badTokenId));

        // Banned contributor cannot submit again from same address
        vm.prank(sybil);
        vm.expectRevert(abi.encodeWithSelector(AiImprovementNFT.ContributorBanned.selector, sybil, keccak256("fresh-key")));
        nft.submitImprovement{value: 1 ether}(
            AiImprovementNFT.AssetKind.SkillDelta,
            keccak256("retry-same-addr"),
            keccak256("b3-1"),
            ZEN8_GENESIS_DIGEST,
            keccak256("fresh-key"),
            sybil,
            500,
            "ipfs://retry1"
        );

        // Banned ML-DSA-65 key cannot submit again from a fresh address either
        address sockPuppet = makeAddr("sockPuppet");
        vm.deal(sockPuppet, 5 ether);
        vm.prank(sockPuppet);
        vm.expectRevert(abi.encodeWithSelector(AiImprovementNFT.ContributorBanned.selector, sockPuppet, attackerPqKey));
        nft.submitImprovement{value: 1 ether}(
            AiImprovementNFT.AssetKind.SkillDelta,
            keccak256("retry-same-pq-key"),
            keccak256("b3-2"),
            ZEN8_GENESIS_DIGEST,
            attackerPqKey,
            sockPuppet,
            500,
            "ipfs://retry2"
        );
    }

    // ============ 5. 48-Hour Optimistic Challenge Auto-Reverts Epoch & Pays Challenger Bounty ============

    function test_optimisticChallenge48h_autoRevertsEpoch_andPaysChallengerBounty() public {
        uint256 tid = _submitAndVerifyAsset(alice, AiImprovementNFT.AssetKind.SkillDelta, keccak256("subtle-bug-delta"), 500, 280);

        uint256[] memory tokenIds = new uint256[](1);
        tokenIds[0] = tid;
        uint16[] memory shapley = new uint16[](1);
        shapley[0] = 10_000;

        bytes32 candDigest = keccak256("buggy-epoch1-checkpoint");
        bytes32 soupDigest = keccak256("buggy-epoch1-soup");
        ZenEpochGovernor.Chamber3Proof memory proof = ZenEpochGovernor.Chamber3Proof({
            evalTranscriptDigest: keccak256("buggy-transcript"),
            gate12Passed: true,
            contaminationBps: 0,
            maxDomainRegressionBps: 40,
            lowerCiGainBps: 280,
            routedExpertsTouched: 0,
            quorumCount: 2
        });
        bytes32 proofDigest = governor.computeEpochProofDigest(0, candDigest, soupDigest, proof);
        (bytes[] memory pks, bytes[] memory sigs) = _buildQuorumSigs(proofDigest);

        uint256 treasuryBefore = governor.treasuryBalanceWei();

        vm.prank(dao);
        uint256 epId = governor.proposeEpoch{value: MIN_PROPOSAL_BOND}(
            candDigest,
            soupDigest,
            50 ether,
            tokenIds,
            shapley,
            proof,
            pks,
            sigs
        );
        assertEq(governor.treasuryBalanceWei(), treasuryBefore - 50 ether);

        // Inside 48-hour window (+12 hours), challenger submits verified counterexample proof
        vm.warp(block.timestamp + 12 hours);
        bytes32 counterexample = keccak256("reproducible-gate5-cyber-counterexample");
        bytes32 cDigest = governor.computeChallengeDigest(epId, counterexample);
        bytes memory cSig = verifier.signDigestMock(v3Pk, cDigest);

        uint256 deadBefore = governor.BURN_ADDRESS().balance;
        uint256 challengerBalBefore = challenger.balance;

        vm.prank(challenger);
        governor.submitOptimisticChallenge(epId, counterexample, v3Pk, cSig);

        // Epoch auto-reverted, active checkpoint remains pinned to Zen 8 genesis anchor
        assertEq(uint8(governor.getEpoch(epId).status), uint8(ZenEpochGovernor.EpochStatus.RevertedByChallenge));
        assertEq(governor.activeEpochId(), 0);
        assertEq(governor.activeCheckpointDigest(), ZEN8_GENESIS_DIGEST);

        // Reward pool returned intact to treasury
        assertEq(governor.treasuryBalanceWei(), treasuryBefore);

        // 50% of 4 ether proposal bond burned (2 ether), 50% paid as challenger bounty (2 ether)
        assertEq(governor.BURN_ADDRESS().balance - deadBefore, 2 ether);
        assertEq(governor.claimableBounties(challenger), 2 ether);

        vm.prank(challenger);
        governor.claimBounty();
        assertEq(challenger.balance - challengerBalBefore, 2 ether);

        // Finalization after 48h MUST REVERT on reverted epoch
        vm.warp(block.timestamp + 40 hours);
        vm.expectRevert(
            abi.encodeWithSelector(
                ZenEpochGovernor.InvalidEpochStatus.selector,
                epId,
                ZenEpochGovernor.EpochStatus.RevertedByChallenge
            )
        );
        governor.finalizeEpoch(epId);
    }

    // ============ 6. Soulbound ExpertRep & VerifierAttestationReceipt Transfer Attempts Revert ============

    function test_soulboundExpertRep_andVerifierReceipt_cannotBeTransferred() public {
        assertEq(guild.balanceOf(expert1), 150);

        vm.startPrank(expert1);
        vm.expectRevert(ExpertGuildRegistry.SoulboundNonTransferable.selector);
        guild.transfer(alice, 10);

        vm.expectRevert(ExpertGuildRegistry.SoulboundNonTransferable.selector);
        guild.transferFrom(expert1, alice, 10);

        vm.expectRevert(ExpertGuildRegistry.SoulboundNonTransferable.selector);
        guild.safeTransferFrom(expert1, alice, 10);

        vm.expectRevert(ExpertGuildRegistry.SoulboundNonTransferable.selector);
        guild.approve(alice, 10);

        vm.expectRevert(ExpertGuildRegistry.SoulboundNonTransferable.selector);
        guild.setApprovalForAll(alice, true);
        vm.stopPrank();

        // Soulbound VerifierAttestationReceipt cannot be transferred
        vm.prank(v1);
        vm.expectRevert(AiImprovementNFT.SoulboundReceiptNonTransferable.selector);
        nft.transferAttestationReceipt(1, alice);
    }

    // ============ 7. Chamber 2 Expert Guild Safety Veto Blocks Epoch + Commit-Reveal + Dual-Blind Peer Slash ============

    function test_expertGuild_safetyVetoBlocksEpoch_commitRevealRewards_andPeerAuditSlash() public {
        // 7a. Weekly commit-reveal blind eval family paid by discriminative power (80% -> 1.6 ether + 400 rep)
        bytes32 famDigest = keccak256("weekly-blind-eval-family-math-42");
        bytes32 salt = keccak256("secret-salt-42");
        bytes32 commitHash = keccak256(abi.encodePacked(famDigest, salt, expert1));

        vm.prank(expert1);
        uint256 famId = guild.commitEvalFamily(commitHash, 0);

        vm.warp(block.timestamp + 2 hours);
        vm.prank(expert1);
        guild.revealEvalFamily(famId, famDigest, salt);

        uint256 repBefore = guild.repOf(expert1);
        vm.prank(coordinator);
        guild.settleEvalDiscriminativeReward(famId, 8000); // 80% discriminative power
        assertEq(guild.repOf(expert1), repBefore + 400);
        assertEq(guild.claimableRewards(expert1), 1.6 ether);

        uint256 exp1BalBefore = expert1.balance;
        vm.prank(expert1);
        guild.claimRewards();
        assertEq(expert1.balance - exp1BalBefore, 1.6 ether);

        // 7b. Dual-blind peer spot-check slashes badExpert (2 ether bond -> 1 ether burned, 0.5 ether each to expert1 & expert2)
        uint256 deadBefore = guild.BURN_ADDRESS().balance;
        vm.prank(coordinator);
        guild.recordPeerAudit(101, badExpert, expert1, expert2, false, false, true, keccak256("contaminated-curated-set"));

        assertEq(guild.BURN_ADDRESS().balance - deadBefore, 1 ether);
        assertEq(guild.claimableRewards(expert1), 0.5 ether);
        assertEq(guild.claimableRewards(expert2), 0.5 ether);
        assertEq(guild.repOf(badExpert), 0);

        // 7c. Chamber 2 Safety Veto blocks finalization of an otherwise Chamber-3-passing epoch!
        uint256 tid = _submitAndVerifyAsset(alice, AiImprovementNFT.AssetKind.SkillDelta, keccak256("risky-domain-delta"), 500, 300);

        uint256[] memory tokenIds = new uint256[](1);
        tokenIds[0] = tid;
        uint16[] memory shapley = new uint16[](1);
        shapley[0] = 10_000;

        bytes32 candDigest = keccak256("vetoed-epoch-checkpoint");
        bytes32 soupDigest = keccak256("vetoed-epoch-soup");
        ZenEpochGovernor.Chamber3Proof memory proof = ZenEpochGovernor.Chamber3Proof({
            evalTranscriptDigest: keccak256("vetoed-epoch-transcript"),
            gate12Passed: true,
            contaminationBps: 0,
            maxDomainRegressionBps: 20,
            lowerCiGainBps: 300,
            routedExpertsTouched: 0,
            quorumCount: 2
        });
        bytes32 proofDigest = governor.computeEpochProofDigest(0, candDigest, soupDigest, proof);
        (bytes[] memory pks, bytes[] memory sigs) = _buildQuorumSigs(proofDigest);

        vm.prank(dao);
        uint256 epId = governor.proposeEpoch{value: MIN_PROPOSAL_BOND}(
            candDigest,
            soupDigest,
            40 ether,
            tokenIds,
            shapley,
            proof,
            pks,
            sigs
        );

        // Two qualified experts cast Chamber 2 safety veto (rep >= 250 threshold, count >= 2)
        vm.prank(expert1);
        guild.castSafetyVeto(epId, 5, keccak256("novel-dual-use-safety-concern"));
        assertFalse(guild.isEpochVetoed(epId)); // 1 expert not yet quorum

        vm.prank(expert2);
        guild.castSafetyVeto(epId, 5, keccak256("corroborated-safety-concern"));
        assertTrue(guild.isEpochVetoed(epId));

        // Even after 48 hours pass, finalizeEpoch MUST REVERT due to Chamber 2 safety veto
        vm.warp(block.timestamp + 48 hours);
        vm.expectRevert(abi.encodeWithSelector(ZenEpochGovernor.BlockedByExpertSafetyVeto.selector, epId));
        governor.finalizeEpoch(epId);

        // Cleanly close vetoed epoch; active checkpoint stays pinned to Zen 8 genesis
        governor.markEpochVetoed(epId);
        assertEq(uint8(governor.getEpoch(epId).status), uint8(ZenEpochGovernor.EpochStatus.VetoedByExperts));
        assertEq(governor.activeEpochId(), 0);
        assertEq(governor.activeCheckpointDigest(), ZEN8_GENESIS_DIGEST);
    }

    // ============ 8. Additional Security Invariants: Retention Failure, Compute-Fee Slash & Outlier Verifier Slash ============

    function test_retentionFailureForfeitsDay7Unlock_computeFeeSlash_andOutlierVerifierSlashed() public {
        // 8a. Non-malicious rejected submission pays compute fee to verifier pool and refunds remainder
        vm.prank(dave);
        uint256 rejId = nft.submitImprovement{value: 1 ether}(
            AiImprovementNFT.AssetKind.SkillDelta,
            keccak256("low-gain-delta"),
            keccak256("b3-low-gain"),
            ZEN8_GENESIS_DIGEST,
            keccak256("pq-dave"),
            dave,
            500,
            "ipfs://low-gain"
        );

        uint256 poolBefore = nft.verifierFeePoolWei();
        vm.prank(dao);
        nft.finalizeRejectedSubmission(rejId);
        assertEq(nft.verifierFeePoolWei() - poolBefore, COMPUTE_FEE);
        assertEq(nft.claimableRefunds(dave), 0.75 ether);

        // 8b. Outlier verifier slashed cannot attest anymore
        vm.prank(dao);
        nft.slashOutlierVerifier(v3);
        (bool v3Active, ) = nft.isActiveVerifierKey(v3Pk);
        assertFalse(v3Active);

        // 8c. Failed Day 7 retention blocks Day 7 tranche unlock
        uint256 tid = _submitAndVerifyAsset(alice, AiImprovementNFT.AssetKind.SkillDelta, keccak256("transient-gain-delta"), 500, 260);
        uint256[] memory tokenIds = new uint256[](1);
        tokenIds[0] = tid;
        uint16[] memory shapley = new uint16[](1);
        shapley[0] = 10_000;

        bytes32 candDigest = keccak256("transient-epoch");
        bytes32 soupDigest = keccak256("transient-soup");
        ZenEpochGovernor.Chamber3Proof memory proof = ZenEpochGovernor.Chamber3Proof({
            evalTranscriptDigest: keccak256("transient-transcript"),
            gate12Passed: true,
            contaminationBps: 0,
            maxDomainRegressionBps: 30,
            lowerCiGainBps: 260,
            routedExpertsTouched: 0,
            quorumCount: 2
        });
        bytes32 proofDigest = governor.computeEpochProofDigest(0, candDigest, soupDigest, proof);
        (bytes[] memory pks, bytes[] memory sigs) = _buildQuorumSigs(proofDigest);

        vm.prank(dao);
        uint256 epId = governor.proposeEpoch{value: MIN_PROPOSAL_BOND}(candDigest, soupDigest, 100 ether, tokenIds, shapley, proof, pks, sigs);
        vm.warp(block.timestamp + 48 hours);
        governor.finalizeEpoch(epId);

        // Claim Day 0 (30 ether)
        vm.prank(alice);
        governor.claimVestedReward(epId);

        // Record Day 7 retention FAILURE -> Day 7 tranche remains strictly locked (0 claimable)
        vm.warp(block.timestamp + 7 days);
        bytes32 failTranscript = keccak256("day7-retention-regression-detected");
        bytes32 failDigest = governor.computeRetentionDigest(epId, 7, false, failTranscript);
        (bytes[] memory fPks, bytes[] memory fSigs) = _buildQuorumSigs(failDigest);
        governor.recordRetentionCheckpoint(epId, 7, false, failTranscript, fPks, fSigs);

        assertEq(governor.claimableVestedReward(epId, alice), 0);
        vm.prank(alice);
        vm.expectRevert(ZenEpochGovernor.NothingToClaim.selector);
        governor.claimVestedReward(epId);
    }

    // ============ 9. LuxAciMlDsa65Verifier Constant & Length Guard Sanity ============

    function test_luxAciMlDsa65VerifierConstantsAndLengthGuards() public {
        LuxAciMlDsa65Verifier prodVerifier = new LuxAciMlDsa65Verifier();
        assertEq(prodVerifier.MLDSA_PRECOMPILE(), 0x0000000000000000000000000000000000012202);
        assertEq(prodVerifier.PUBLIC_KEY_SIZE(), 1952);
        assertEq(prodVerifier.SIGNATURE_SIZE(), 3309);
        assertFalse(prodVerifier.verify(hex"1234", hex"abcd", hex"5678"));
        assertFalse(prodVerifier.verifyDigest(hex"1234", bytes32(uint256(1)), hex"5678"));
    }
}
