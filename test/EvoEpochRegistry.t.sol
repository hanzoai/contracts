// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {EvoEpochRegistry} from "../src/EvoEpochRegistry.sol";
import {PouiSettlement} from "../src/PouiSettlement.sol";
import {DeployEvoEpochRegistry} from "../script/DeployEvoEpochRegistry.s.sol";

contract EvoEpochRegistryTest is Test {
    PouiSettlement public poui;
    EvoEpochRegistry public evo;

    address public constant SI_TOKEN = address(0x5100);
    address public constant GOVERNOR = address(0x6001);
    address public constant VERIFIER = address(0x7001);
    address public constant NODE_WALLET_1 = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
    address public constant NODE_WALLET_2 = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;

    bytes32 public constant BASE_BACKBONE = 0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 public constant TENSOR_BASIS = 0x5757575757575757575757575757575757575757575757575757575757575757;
    uint32 public constant MAX_L2_NORM_MICRO = 1_000_000;
    int16 public constant MIN_COSINE_TRUST_BPS = 500;

    // Cross-language SHA-256 test vectors verified independently against the exact
    // 241 + len(nodeId) big-endian byte layout for Rust `hanzoai/node`.
    bytes32 public constant VEC_POSITIVE = 0xd8770d6efcaa5f66b84f1e06d65b1df1528f99f852ca968e53a5feb35d1b7b94;
    bytes32 public constant VEC_NEGATIVE = 0x78d0e2dcf633c1316fa5cb16172b31e1fcbd70e5203eac6cbe1390c6378d073a;

    function setUp() public {
        poui = new PouiSettlement(SI_TOKEN, GOVERNOR, VERIFIER, 1000 ether, 1 days);
        evo = new EvoEpochRegistry(
            address(poui),
            SI_TOKEN,
            GOVERNOR,
            VERIFIER,
            BASE_BACKBONE,
            TENSOR_BASIS,
            MAX_L2_NORM_MICRO,
            MIN_COSINE_TRUST_BPS
        );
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

    function _validContribution() internal pure returns (EvoEpochRegistry.SubspaceContribution memory) {
        return EvoEpochRegistry.SubspaceContribution({
            nodeId: "bc250-home-01",
            recipient: NODE_WALLET_1,
            parentEpochId: 0,
            baseBackboneSha256: BASE_BACKBONE,
            parentDeltaSha256: bytes32(0),
            deltaSha256: _repeatByte(0x22),
            expertDiffCount: 0,
            l2NormMicro: 125_000,
            cosineTrustBps: 8420,
            orthoLeakPpm: 3,
            verifierReceiptHash: _repeatByte(0x33),
            pqAttestationHash: _repeatByte(0x44)
        });
    }

    function _validCert(
        uint64 parentEpochId,
        bytes32 parentDelta,
        bytes32 newDelta
    )
        internal
        pure
        returns (EvoEpochRegistry.EpochCertification memory)
    {
        return EvoEpochRegistry.EpochCertification({
            parentEpochId: parentEpochId,
            baseBackboneSha256: BASE_BACKBONE,
            tensorBasisSha256: TENSOR_BASIS,
            parentDeltaSha256: parentDelta,
            deltaSha256: newDelta,
            pouiReceiptRoot: keccak256(abi.encodePacked("poui-root", newDelta)),
            contributorCount: 16,
            gateScorePassed: 12,
            gateScoreTotal: 12,
            pairedPValueBps: 120, // p = 0.012 < 0.05
            maxOrthoLeakPpm: 4,
            aggregationMethod: EvoEpochRegistry.AggregationMethod.TrimmedMean,
            pqAttestationHash: keccak256(abi.encodePacked("mldsa65-epoch", newDelta))
        });
    }

    function test_crossLanguageContributionDigestDeterminism() public view {
        EvoEpochRegistry.SubspaceContribution memory c1 = _validContribution();
        assertEq(evo.computeContributionDigest(c1), VEC_POSITIVE);

        EvoEpochRegistry.SubspaceContribution memory c2 = EvoEpochRegistry.SubspaceContribution({
            nodeId: "byzantine-node-99",
            recipient: NODE_WALLET_2,
            parentEpochId: 7,
            baseBackboneSha256: BASE_BACKBONE,
            parentDeltaSha256: _repeatByte(0xaa),
            deltaSha256: _repeatByte(0xbb),
            expertDiffCount: 0,
            l2NormMicro: 250_000,
            cosineTrustBps: -3500,
            orthoLeakPpm: 10,
            verifierReceiptHash: _repeatByte(0xcc),
            pqAttestationHash: _repeatByte(0xdd)
        });
        assertEq(evo.computeContributionDigest(c2), VEC_NEGATIVE);

        // Mutating any single field changes the digest.
        c1.orthoLeakPpm = 4;
        assertTrue(evo.computeContributionDigest(c1) != VEC_POSITIVE);
    }

    function test_submitContributionSuccessAndReplayRejected() public {
        EvoEpochRegistry.SubspaceContribution memory c = _validContribution();

        // Wrong expectedDigest reverts.
        vm.prank(VERIFIER);
        vm.expectRevert(
            abi.encodeWithSelector(EvoEpochRegistry.DigestMismatch.selector, bytes32(uint256(1)), VEC_POSITIVE)
        );
        evo.submitContribution(c, bytes32(uint256(1)));

        // Exact expectedDigest succeeds.
        vm.prank(VERIFIER);
        bytes32 digest = evo.submitContribution(c, VEC_POSITIVE);
        assertEq(digest, VEC_POSITIVE);
        assertTrue(evo.recordedContributions(digest));
        assertEq(evo.totalContributions(), 1);
        assertEq(evo.epochContributionCount(0), 1);
        assertEq(evo.nodeContributionCount(keccak256(bytes(c.nodeId))), 1);

        (
            bytes32 nodeIdHash,
            address recipient,
            uint64 parentEpochId,
            bytes32 deltaSha256,
            uint32 l2NormMicro,
            int16 cosineTrustBps,
            uint32 orthoLeakPpm,
            bytes32 verifierReceiptHash,
            bytes32 pqAttestationHash,
            uint64 submittedAt
        ) = evo.contributions(digest);
        assertEq(nodeIdHash, keccak256(bytes(c.nodeId)));
        assertEq(recipient, NODE_WALLET_1);
        assertEq(parentEpochId, 0);
        assertEq(deltaSha256, c.deltaSha256);
        assertEq(l2NormMicro, 125_000);
        assertEq(cosineTrustBps, 8420);
        assertEq(orthoLeakPpm, 3);
        assertEq(verifierReceiptHash, c.verifierReceiptHash);
        assertEq(pqAttestationHash, c.pqAttestationHash);
        assertEq(submittedAt, uint64(block.timestamp));

        // Duplicate replay MUST revert.
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.ContributionAlreadyRecorded.selector, VEC_POSITIVE));
        evo.submitContribution(c, VEC_POSITIVE);
    }

    function test_byzantineRejections() public {
        EvoEpochRegistry.SubspaceContribution memory c = _validContribution();

        // 1. Unauthorized caller
        vm.expectRevert(EvoEpochRegistry.Unauthorized.selector);
        evo.submitContribution(c, bytes32(0));

        // 2. Expert weight mutation forbidden (expertDiffCount != 0)
        c = _validContribution();
        c.expertDiffCount = 1;
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.ExpertMutationForbidden.selector, uint32(1)));
        evo.submitContribution(c, bytes32(0));

        // 3. Orthogonal subspace leak > 10 ppm (private Delta_project / Delta_user leak)
        c = _validContribution();
        c.orthoLeakPpm = 11;
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.OrthoLeakExceeded.selector, uint32(11), uint32(10)));
        evo.submitContribution(c, bytes32(0));

        // 4. L2 norm zero or above cap
        c = _validContribution();
        c.l2NormMicro = 0;
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.InvalidL2Norm.selector, uint32(0), MAX_L2_NORM_MICRO));
        evo.submitContribution(c, bytes32(0));

        c = _validContribution();
        c.l2NormMicro = MAX_L2_NORM_MICRO + 1;
        vm.prank(VERIFIER);
        vm.expectRevert(
            abi.encodeWithSelector(EvoEpochRegistry.InvalidL2Norm.selector, MAX_L2_NORM_MICRO + 1, MAX_L2_NORM_MICRO)
        );
        evo.submitContribution(c, bytes32(0));

        // 5. Cosine trust below threshold (Byzantine sign-flip) and out-of-range
        c = _validContribution();
        c.cosineTrustBps = -3500;
        vm.prank(VERIFIER);
        vm.expectRevert(
            abi.encodeWithSelector(EvoEpochRegistry.CosineTrustTooLow.selector, int16(-3500), MIN_COSINE_TRUST_BPS)
        );
        evo.submitContribution(c, bytes32(0));

        c = _validContribution();
        c.cosineTrustBps = 10_001;
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.InvalidCosineTrust.selector, int16(10_001)));
        evo.submitContribution(c, bytes32(0));

        // 6. Empty or > 128 byte nodeId
        c = _validContribution();
        c.nodeId = "";
        vm.prank(VERIFIER);
        vm.expectRevert(EvoEpochRegistry.InvalidNodeId.selector);
        evo.submitContribution(c, bytes32(0));

        bytes memory longId = new bytes(129);
        for (uint256 i = 0; i < 129; ++i) {
            longId[i] = "a";
        }
        c = _validContribution();
        c.nodeId = string(longId);
        vm.prank(VERIFIER);
        vm.expectRevert(EvoEpochRegistry.InvalidNodeId.selector);
        evo.submitContribution(c, bytes32(0));

        // 7. Backbone / parentEpochId / parentDeltaSha256 mismatch
        c = _validContribution();
        c.baseBackboneSha256 = _repeatByte(0x99);
        vm.prank(VERIFIER);
        vm.expectRevert(
            abi.encodeWithSelector(EvoEpochRegistry.BackboneMismatch.selector, BASE_BACKBONE, _repeatByte(0x99))
        );
        evo.submitContribution(c, bytes32(0));

        c = _validContribution();
        c.parentEpochId = 1;
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.ParentEpochMismatch.selector, uint64(0), uint64(1)));
        evo.submitContribution(c, bytes32(0));

        c = _validContribution();
        c.parentDeltaSha256 = _repeatByte(0xee);
        vm.prank(VERIFIER);
        vm.expectRevert(
            abi.encodeWithSelector(EvoEpochRegistry.ParentDeltaMismatch.selector, bytes32(0), _repeatByte(0xee))
        );
        evo.submitContribution(c, bytes32(0));

        // 8. Paused rejects new contributions
        vm.prank(GOVERNOR);
        evo.setPaused(true);

        c = _validContribution();
        vm.prank(VERIFIER);
        vm.expectRevert(EvoEpochRegistry.ContractPaused.selector);
        evo.submitContribution(c, bytes32(0));
    }

    function test_slashedNodeOnLivePouiSettlementRejectedAndReinstated() public {
        EvoEpochRegistry.SubspaceContribution memory c = _validContribution();
        bytes32 nodeKey = keccak256(bytes(c.nodeId));

        // Slash on live PouiSettlement.
        vm.prank(VERIFIER);
        poui.slashNode(c.nodeId, keccak256("zoo-mugen-ogp-poisoning"));
        assertTrue(evo.isNodeSlashed(c.nodeId));

        // EvoEpochRegistry MUST fail closed against the slashed node.
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.NodeIsSlashed.selector, nodeKey));
        evo.submitContribution(c, VEC_POSITIVE);

        // Governor unslashes on PouiSettlement -> contribution accepted.
        vm.prank(GOVERNOR);
        poui.unslashNode(c.nodeId);
        assertFalse(evo.isNodeSlashed(c.nodeId));

        vm.prank(VERIFIER);
        bytes32 digest = evo.submitContribution(c, VEC_POSITIVE);
        assertEq(digest, VEC_POSITIVE);
    }

    function test_certifyEpochEnforces12of12GatePValueAndOrthoLeak() public {
        bytes32 delta1 = _repeatByte(0xa1);
        EvoEpochRegistry.EpochCertification memory p = _validCert(0, bytes32(0), delta1);

        // 11/11 total < 12 fails.
        p.gateScorePassed = 11;
        p.gateScoreTotal = 11;
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.GateCheckFailed.selector, uint16(11), uint16(11)));
        evo.certifyEpoch(p);

        // 11/12 fails.
        p = _validCert(0, bytes32(0), delta1);
        p.gateScorePassed = 11;
        p.gateScoreTotal = 12;
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.GateCheckFailed.selector, uint16(11), uint16(12)));
        evo.certifyEpoch(p);

        // pairedPValueBps == 500 (p = 0.05) fails; must be strictly < 500.
        p = _validCert(0, bytes32(0), delta1);
        p.pairedPValueBps = 500;
        vm.prank(VERIFIER);
        vm.expectRevert(
            abi.encodeWithSelector(EvoEpochRegistry.StatisticalSignificanceFailed.selector, uint16(500), uint16(500))
        );
        evo.certifyEpoch(p);

        // maxOrthoLeakPpm > 10 fails.
        p = _validCert(0, bytes32(0), delta1);
        p.maxOrthoLeakPpm = 11;
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.OrthoLeakExceeded.selector, uint32(11), uint32(10)));
        evo.certifyEpoch(p);

        // contributorCount == 0 fails.
        p = _validCert(0, bytes32(0), delta1);
        p.contributorCount = 0;
        vm.prank(VERIFIER);
        vm.expectRevert(EvoEpochRegistry.ZeroContributors.selector);
        evo.certifyEpoch(p);

        // Boundary passing: 12/12 gate, p = 0.0499 (499 bps), orthoLeak = 10 ppm.
        p = _validCert(0, bytes32(0), delta1);
        p.pairedPValueBps = 499;
        p.maxOrthoLeakPpm = 10;
        p.aggregationMethod = EvoEpochRegistry.AggregationMethod.Krum;

        vm.prank(VERIFIER);
        uint64 ep1 = evo.certifyEpoch(p);
        assertEq(ep1, 1);
        assertEq(evo.activeEpochId(), 1);
        assertEq(evo.latestEpochId(), 1);

        EvoEpochRegistry.GlobalEpoch memory g0 = evo.getEpoch(0);
        EvoEpochRegistry.GlobalEpoch memory g1 = evo.getActiveEpoch();
        assertFalse(g0.active);
        assertTrue(g1.active);
        assertEq(g1.epochId, 1);
        assertEq(g1.parentEpochId, 0);
        assertEq(g1.deltaSha256, delta1);
        assertEq(g1.gateScorePassed, 12);
        assertEq(g1.gateScoreTotal, 12);
        assertEq(g1.pairedPValueBps, 499);
        assertEq(g1.maxOrthoLeakPpm, 10);
        assertEq(uint8(g1.aggregationMethod), uint8(EvoEpochRegistry.AggregationMethod.Krum));

        // Contributions must now anchor against epoch 1 and delta1.
        EvoEpochRegistry.SubspaceContribution memory stale = _validContribution();
        vm.prank(VERIFIER);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.ParentEpochMismatch.selector, uint64(1), uint64(0)));
        evo.submitContribution(stale, bytes32(0));

        EvoEpochRegistry.SubspaceContribution memory fresh = _validContribution();
        fresh.parentEpochId = 1;
        fresh.parentDeltaSha256 = delta1;
        vm.prank(VERIFIER);
        evo.submitContribution(fresh, bytes32(0));
        assertEq(evo.epochContributionCount(1), 1);
    }

    function test_instantSafeRollbackPreservesAuditHistoryAndSupportsBranching() public {
        bytes32 delta1 = _repeatByte(0xb1);
        bytes32 delta2 = _repeatByte(0xb2);
        bytes32 delta3 = _repeatByte(0xb3);

        vm.startPrank(VERIFIER);
        uint64 ep1 = evo.certifyEpoch(_validCert(0, bytes32(0), delta1));
        assertEq(ep1, 1);
        uint64 ep2 = evo.certifyEpoch(_validCert(1, delta1, delta2));
        assertEq(ep2, 2);
        vm.stopPrank();

        // Only governor can roll back.
        vm.prank(VERIFIER);
        vm.expectRevert(EvoEpochRegistry.Unauthorized.selector);
        evo.rollbackEpoch(1);

        // Pause and roll back immediately to epoch 1 (rollback never blocked by pause).
        vm.startPrank(GOVERNOR);
        evo.setPaused(true);
        evo.rollbackEpoch(1);
        vm.stopPrank();

        assertEq(evo.activeEpochId(), 1);
        assertEq(evo.latestEpochId(), 2);
        assertEq(evo.totalRollbacks(), 1);
        assertTrue(evo.getEpoch(1).active);
        assertFalse(evo.getEpoch(2).active);
        // Audit history of epoch 2 is preserved immutably.
        assertEq(evo.getEpoch(2).deltaSha256, delta2);
        assertEq(evo.getEpoch(2).parentEpochId, 1);
        assertEq(evo.getEpoch(2).gateScorePassed, 12);

        // Rolling back to active epoch or non-existent epoch reverts.
        vm.startPrank(GOVERNOR);
        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.AlreadyActiveEpoch.selector, uint64(1)));
        evo.rollbackEpoch(1);

        vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.EpochNotFound.selector, uint64(3), uint64(2)));
        evo.rollbackEpoch(3);

        evo.setPaused(false);
        vm.stopPrank();

        // Certify new epoch 3 cleanly branching from rolled-back epoch 1 (TiesRobust).
        EvoEpochRegistry.EpochCertification memory cert3 = _validCert(1, delta1, delta3);
        cert3.aggregationMethod = EvoEpochRegistry.AggregationMethod.TiesRobust;
        vm.prank(VERIFIER);
        uint64 ep3 = evo.certifyEpoch(cert3);
        assertEq(ep3, 3);
        assertEq(evo.activeEpochId(), 3);
        assertEq(evo.latestEpochId(), 3);
        assertEq(evo.getEpoch(3).parentEpochId, 1);
        assertEq(evo.getEpoch(3).deltaSha256, delta3);
        assertEq(evo.getEpoch(2).deltaSha256, delta2);

        // Can roll all the way back to epoch 0 (frozen base backbone).
        vm.prank(GOVERNOR);
        evo.rollbackEpoch(0);
        assertEq(evo.activeEpochId(), 0);
        assertEq(evo.getActiveEpoch().deltaSha256, bytes32(0));
    }

    function test_governanceTwoStepTransferAndPreAnchorFailClosed() public {
        EvoEpochRegistry unanchored = new EvoEpochRegistry(
            address(0), SI_TOKEN, GOVERNOR, VERIFIER, bytes32(0), bytes32(0), MAX_L2_NORM_MICRO, MIN_COSINE_TRUST_BPS
        );

        EvoEpochRegistry.SubspaceContribution memory c = _validContribution();
        vm.prank(VERIFIER);
        vm.expectRevert(EvoEpochRegistry.BackboneNotAnchored.selector);
        unanchored.submitContribution(c, bytes32(0));

        EvoEpochRegistry.EpochCertification memory p = _validCert(0, bytes32(0), _repeatByte(0xc1));
        vm.prank(VERIFIER);
        vm.expectRevert(EvoEpochRegistry.BackboneNotAnchored.selector);
        unanchored.certifyEpoch(p);

        // 2-step governor transfer
        address newGov = address(0x6002);
        vm.prank(GOVERNOR);
        unanchored.proposeGovernor(newGov);

        vm.prank(VERIFIER);
        vm.expectRevert(EvoEpochRegistry.Unauthorized.selector);
        unanchored.acceptGovernor();

        vm.prank(newGov);
        unanchored.acceptGovernor();
        assertEq(unanchored.governor(), newGov);
        assertEq(unanchored.pendingGovernor(), address(0));

        // New governor anchors backbone + basis -> submissions and certifications now succeed.
        vm.prank(newGov);
        unanchored.setBackboneAnchors(BASE_BACKBONE, TENSOR_BASIS);
        assertEq(unanchored.activeBaseBackbone(), BASE_BACKBONE);
        assertEq(unanchored.activeTensorBasis(), TENSOR_BASIS);
        assertEq(unanchored.getEpoch(0).baseBackboneSha256, BASE_BACKBONE);

        vm.prank(VERIFIER);
        unanchored.submitContribution(c, VEC_POSITIVE);
    }

    function test_fuzzByzantineConstraints(uint32 expertDiff, uint32 orthoLeak, uint32 l2Norm, int16 cosineBps) public {
        EvoEpochRegistry.SubspaceContribution memory c = _validContribution();
        c.expertDiffCount = expertDiff;
        c.orthoLeakPpm = orthoLeak;
        c.l2NormMicro = l2Norm;
        c.cosineTrustBps = cosineBps;

        bool valid = expertDiff == 0 && orthoLeak <= evo.MAX_ORTHO_LEAK_PPM() && l2Norm > 0
            && l2Norm <= MAX_L2_NORM_MICRO && cosineBps >= MIN_COSINE_TRUST_BPS && cosineBps <= evo.MAX_COSINE_BPS();

        vm.prank(VERIFIER);
        if (!valid) {
            vm.expectRevert();
            evo.submitContribution(c, bytes32(0));
        } else {
            bytes32 d = evo.submitContribution(c, bytes32(0));
            assertTrue(evo.recordedContributions(d));
        }
    }

    function test_safeSingletonFactoryCreate2MainnetDeployment() public {
        address factory = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;
        bytes memory factoryCode =
            hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
        vm.etch(factory, factoryCode);

        DeployEvoEpochRegistry deployer = new DeployEvoEpochRegistry();
        (address predicted,, bytes memory factoryCalldata) = deployer.buildCreate2Call(
            deployer.MAINNET_POUI_SETTLEMENT(),
            deployer.MAINNET_SI_TOKEN(),
            deployer.MAINNET_TIMELOCK(),
            deployer.MAINNET_SAFE(),
            deployer.DEFAULT_BASE_BACKBONE_SHA256(),
            deployer.DEFAULT_TENSOR_BASIS_SHA256(),
            deployer.DEFAULT_MAX_L2_NORM_MICRO(),
            deployer.DEFAULT_MIN_COSINE_TRUST_BPS(),
            deployer.MAINNET_SALT()
        );

        (bool ok, bytes memory ret) = factory.call(factoryCalldata);
        assertTrue(ok);
        assertEq(ret.length, 20);
        address deployed = address(bytes20(ret));
        assertEq(deployed, predicted);

        EvoEpochRegistry live = EvoEpochRegistry(deployed);
        assertEq(live.pouiSettlement(), 0xc591B82e48bFeCC1c649925FCD11ae90018fd66F);
        assertEq(live.siToken(), 0xEeC3Aa8Ab4656E06E1bd0824C2E2D33929973709);
        assertEq(live.governor(), 0x940fDFaEF5707529f868C777352917850A5F7339);
        assertTrue(live.authorizedVerifiers(0xf20a4A55C634F793CB69173768Dd948B15A65915));
        assertEq(live.activeBaseBackbone(), bytes32(0));
        assertEq(live.activeTensorBasis(), bytes32(0));
        assertEq(live.maxL2NormMicro(), 1_000_000);
        assertEq(live.minCosineTrustBps(), 500);
        assertEq(live.activeEpochId(), 0);
        assertEq(live.latestEpochId(), 0);
        assertTrue(live.getActiveEpoch().active);
    }
}
