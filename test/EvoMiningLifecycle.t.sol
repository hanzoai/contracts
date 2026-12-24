// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {PouiSettlement} from "../src/PouiSettlement.sol";
import {EvoEpochRegistry} from "../src/EvoEpochRegistry.sol";
import {DeployPouiSettlement} from "../script/DeployPouiSettlement.s.sol";
import {DeployEvoEpochRegistry} from "../script/DeployEvoEpochRegistry.s.sol";

/// @title EvoMiningLifecycleTest
/// @notice End-to-end multi-node Federated SI @ Home + `hanzo-evo` Blockchain Mining Lifecycle
///         integration test suite and committed Mainnet (36963) CREATE2 deployment artifact verifier.
contract EvoMiningLifecycleTest is Test {
    // ============ Canonical Hanzo Mainnet (36963) Constants ============

    uint256 internal constant MAINNET_CHAIN_ID = 36_963;
    address internal constant SAFE_SINGLETON_FACTORY = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;
    address internal constant MAINNET_SI_TOKEN = 0xEeC3Aa8Ab4656E06E1bd0824C2E2D33929973709;
    address internal constant MAINNET_TIMELOCK = 0x940fDFaEF5707529f868C777352917850A5F7339;
    address internal constant MAINNET_SAFE = 0xf20a4A55C634F793CB69173768Dd948B15A65915;

    address internal constant EXPECTED_POUI_SETTLEMENT = 0xc591B82e48bFeCC1c649925FCD11ae90018fd66F;
    address internal constant EXPECTED_EVO_EPOCH_REGISTRY = 0xb5A54Dd0488906Ea8214822d2110d29bB3a348Ac;

    string internal constant SAFE_PREDEPLOYS_PATH = "deployments/safe-predeploys.json";
    string internal constant POUI_CREATE2_PATH = "deployments/mainnet/poui-settlement-create2.json";
    string internal constant EVO_CREATE2_PATH = "deployments/mainnet/evo-epoch-registry-create2.json";

    // ============ Federated SI @ Home Fleet & Model Anchors ============

    /// @dev 16.875 GiB frozen routed-expert backbone SHA-256 commitment.
    bytes32 internal baseBackboneSha256;
    /// @dev Canonical 57-tensor L24..35 dense-subspace basis SHA-256 commitment.
    bytes32 internal tensorBasisSha256;

    address internal constant WALLET_PS5 = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
    address internal constant WALLET_XBOX = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;
    address internal constant WALLET_ALLY = 0x90F79bf6EB2c4f870365E785982E1f101E93b906;
    address internal constant WALLET_PC = 0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65;
    address internal constant WALLET_ADVERSARY = 0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc;

    struct MinerSpec {
        string nodeId;
        address wallet;
        string walletAddressStr;
        uint64 day1Tokens;
        uint32 day1Rollouts;
        uint64 day3Tokens;
        uint32 day3Rollouts;
        uint32 l2NormMicro;
        int16 cosineTrustBps;
        uint32 orthoLeakPpm;
    }

    PouiSettlement public poui;
    EvoEpochRegistry public evo;

    function setUp() public {
        vm.chainId(MAINNET_CHAIN_ID);
        vm.warp(1_767_225_600); // 2026-01-01T00:00:00Z
        baseBackboneSha256 = sha256("hanzo:zen:frozen-routed-experts:16.875GiB:v1");
        tensorBasisSha256 = sha256("hanzo:evo:dense-subspace-basis:57-tensors:L24..35:v1");

        // 1. Etch canonical SafeSingletonFactory bytecode directly from committed safe-predeploys.json.
        string memory predeploysJson = vm.readFile(SAFE_PREDEPLOYS_PATH);
        address factoryAddr = vm.parseJsonAddress(predeploysJson, ".safeSingletonFactory.address");
        bytes32 expectedFactoryCodehash = vm.parseJsonBytes32(predeploysJson, ".safeSingletonFactory.codehash");
        bytes memory factoryCode = vm.parseJsonBytes(predeploysJson, ".safeSingletonFactory.code");

        assertEq(factoryAddr, SAFE_SINGLETON_FACTORY, "factory address mismatch in safe-predeploys.json");
        assertEq(keccak256(factoryCode), expectedFactoryCodehash, "factory codehash mismatch");
        vm.etch(factoryAddr, factoryCode);

        // 2. Deploy PouiSettlement using the exact committed factoryCalldata from deployments/mainnet.
        string memory pouiJson = vm.readFile(POUI_CREATE2_PATH);
        bytes memory pouiFactoryCalldata = vm.parseJsonBytes(pouiJson, ".factoryCalldata");
        address pouiDeployed = _deployViaSingletonFactory(factoryAddr, pouiFactoryCalldata);
        assertEq(pouiDeployed, EXPECTED_POUI_SETTLEMENT, "PouiSettlement CREATE2 address mismatch");

        // 3. Deploy EvoEpochRegistry using the exact committed factoryCalldata from deployments/mainnet.
        string memory evoJson = vm.readFile(EVO_CREATE2_PATH);
        bytes memory evoFactoryCalldata = vm.parseJsonBytes(evoJson, ".factoryCalldata");
        address evoDeployed = _deployViaSingletonFactory(factoryAddr, evoFactoryCalldata);
        assertEq(evoDeployed, EXPECTED_EVO_EPOCH_REGISTRY, "EvoEpochRegistry CREATE2 address mismatch");

        poui = PouiSettlement(payable(pouiDeployed));
        evo = EvoEpochRegistry(evoDeployed);
    }

    // ============ Committed CREATE2 Deployment Artifact Regression Tests ============

    /// @notice Fails immediately if `src/PouiSettlement.sol`, `src/EvoEpochRegistry.sol`, compiler settings,
    ///         or constructor parameters drift from committed `deployments/mainnet/*-create2.json`.
    function test_committedCreate2ArtifactsMatchCompiledBytecode() public {
        // --- PouiSettlement artifact verification ---
        string memory pouiJson = vm.readFile(POUI_CREATE2_PATH);
        DeployPouiSettlement pouiDeployer = new DeployPouiSettlement();
        (address pouiPredicted, bytes memory pouiCompiledInitCode, bytes memory pouiCompiledCalldata) = pouiDeployer.buildCreate2Call(
            pouiDeployer.MAINNET_SI_TOKEN(),
            pouiDeployer.MAINNET_TIMELOCK(),
            pouiDeployer.MAINNET_SAFE(),
            pouiDeployer.DEFAULT_EPOCH_BUDGET_WEI(),
            pouiDeployer.DEFAULT_EPOCH_DURATION(),
            pouiDeployer.MAINNET_SALT()
        );

        assertEq(vm.parseJsonUint(pouiJson, ".chainId"), MAINNET_CHAIN_ID);
        assertEq(vm.parseJsonString(pouiJson, ".contract"), "PouiSettlement");
        assertEq(vm.parseJsonAddress(pouiJson, ".factory"), SAFE_SINGLETON_FACTORY);
        assertEq(vm.parseJsonAddress(pouiJson, ".safe"), MAINNET_SAFE);
        assertEq(vm.parseJsonUint(pouiJson, ".safeOperation"), 0);
        assertEq(vm.parseJsonUint(pouiJson, ".value"), 0);
        assertEq(vm.parseJsonBytes32(pouiJson, ".salt"), pouiDeployer.MAINNET_SALT());
        assertEq(vm.parseJsonAddress(pouiJson, ".siToken"), MAINNET_SI_TOKEN);
        assertEq(vm.parseJsonAddress(pouiJson, ".governor"), MAINNET_TIMELOCK);
        assertEq(vm.parseJsonAddress(pouiJson, ".initialVerifier"), MAINNET_SAFE);
        assertEq(vm.parseJsonUint(pouiJson, ".epochBudgetWei"), 100_000 ether);
        assertEq(vm.parseJsonUint(pouiJson, ".epochDuration"), 1 days);
        assertEq(vm.parseJsonAddress(pouiJson, ".predictedAddress"), EXPECTED_POUI_SETTLEMENT);
        assertEq(pouiPredicted, EXPECTED_POUI_SETTLEMENT);
        assertEq(vm.parseJsonUint(pouiJson, ".initCodeLength"), pouiCompiledInitCode.length);
        assertEq(vm.parseJsonBytes32(pouiJson, ".initCodeKeccak256"), keccak256(pouiCompiledInitCode));
        assertEq(vm.parseJsonBytes32(pouiJson, ".initCodeSha256"), sha256(pouiCompiledInitCode));
        assertEq(
            vm.parseJsonBytes(pouiJson, ".factoryCalldata"),
            pouiCompiledCalldata,
            "poui-settlement-create2.json drifted from compiled PouiSettlement bytecode"
        );

        // --- EvoEpochRegistry artifact verification ---
        string memory evoJson = vm.readFile(EVO_CREATE2_PATH);
        DeployEvoEpochRegistry evoDeployer = new DeployEvoEpochRegistry();
        (address evoPredicted, bytes memory evoCompiledInitCode, bytes memory evoCompiledCalldata) = evoDeployer.buildCreate2Call(
            evoDeployer.MAINNET_POUI_SETTLEMENT(),
            evoDeployer.MAINNET_SI_TOKEN(),
            evoDeployer.MAINNET_TIMELOCK(),
            evoDeployer.MAINNET_SAFE(),
            evoDeployer.DEFAULT_BASE_BACKBONE_SHA256(),
            evoDeployer.DEFAULT_TENSOR_BASIS_SHA256(),
            evoDeployer.DEFAULT_MAX_L2_NORM_MICRO(),
            evoDeployer.DEFAULT_MIN_COSINE_TRUST_BPS(),
            evoDeployer.MAINNET_SALT()
        );

        assertEq(vm.parseJsonUint(evoJson, ".chainId"), MAINNET_CHAIN_ID);
        assertEq(vm.parseJsonString(evoJson, ".contract"), "EvoEpochRegistry");
        assertEq(vm.parseJsonAddress(evoJson, ".factory"), SAFE_SINGLETON_FACTORY);
        assertEq(vm.parseJsonAddress(evoJson, ".safe"), MAINNET_SAFE);
        assertEq(vm.parseJsonUint(evoJson, ".safeOperation"), 0);
        assertEq(vm.parseJsonUint(evoJson, ".value"), 0);
        assertEq(vm.parseJsonBytes32(evoJson, ".salt"), evoDeployer.MAINNET_SALT());
        assertEq(vm.parseJsonAddress(evoJson, ".pouiSettlement"), EXPECTED_POUI_SETTLEMENT);
        assertEq(vm.parseJsonAddress(evoJson, ".siToken"), MAINNET_SI_TOKEN);
        assertEq(vm.parseJsonAddress(evoJson, ".governor"), MAINNET_TIMELOCK);
        assertEq(vm.parseJsonAddress(evoJson, ".initialVerifier"), MAINNET_SAFE);
        assertEq(vm.parseJsonBytes32(evoJson, ".baseBackboneSha256"), bytes32(0));
        assertEq(vm.parseJsonBytes32(evoJson, ".tensorBasisSha256"), bytes32(0));
        assertEq(vm.parseJsonUint(evoJson, ".maxL2NormMicro"), 1_000_000);
        assertEq(vm.parseJsonInt(evoJson, ".minCosineTrustBps"), 500);
        assertEq(vm.parseJsonAddress(evoJson, ".predictedAddress"), EXPECTED_EVO_EPOCH_REGISTRY);
        assertEq(evoPredicted, EXPECTED_EVO_EPOCH_REGISTRY);
        assertEq(vm.parseJsonUint(evoJson, ".initCodeLength"), evoCompiledInitCode.length);
        assertEq(vm.parseJsonBytes32(evoJson, ".initCodeKeccak256"), keccak256(evoCompiledInitCode));
        assertEq(vm.parseJsonBytes32(evoJson, ".initCodeSha256"), sha256(evoCompiledInitCode));
        assertEq(
            vm.parseJsonBytes(evoJson, ".factoryCalldata"),
            evoCompiledCalldata,
            "evo-epoch-registry-create2.json drifted from compiled EvoEpochRegistry bytecode"
        );
    }

    /// @notice Verifies live on-chain wiring of the exact CREATE2-deployed Mainnet (36963) instances.
    function test_committedFactoryCalldataDeploysExactMainnetAddresses() public view {
        assertEq(address(poui), EXPECTED_POUI_SETTLEMENT);
        assertEq(address(evo), EXPECTED_EVO_EPOCH_REGISTRY);
        assertGt(address(poui).code.length, 0);
        assertGt(address(evo).code.length, 0);

        // PouiSettlement Mainnet wiring
        assertEq(poui.siToken(), MAINNET_SI_TOKEN);
        assertEq(poui.governor(), MAINNET_TIMELOCK);
        assertTrue(poui.authorizedVerifiers(MAINNET_SAFE));
        assertEq(poui.epochBudgetWei(), 100_000 ether);
        assertEq(poui.epochDuration(), 1 days);
        assertFalse(poui.paused());

        // EvoEpochRegistry Mainnet wiring -> live link into PouiSettlement
        assertEq(evo.pouiSettlement(), EXPECTED_POUI_SETTLEMENT);
        assertEq(evo.siToken(), MAINNET_SI_TOKEN);
        assertEq(evo.governor(), MAINNET_TIMELOCK);
        assertTrue(evo.authorizedVerifiers(MAINNET_SAFE));
        assertEq(evo.activeBaseBackbone(), bytes32(0));
        assertEq(evo.activeTensorBasis(), bytes32(0));
        assertEq(evo.maxL2NormMicro(), 1_000_000);
        assertEq(evo.minCosineTrustBps(), 500);
        assertEq(evo.activeEpochId(), 0);
        assertEq(evo.latestEpochId(), 0);
        assertTrue(evo.getActiveEpoch().active);
    }

    // ============ Full Multi-Day Federated SI @ Home + hanzo-evo Mining Lifecycle ============

    /// @notice Simulates a full multi-day federated SI @ Home + `hanzo-evo` mining lifecycle on the exact
    ///         Mainnet (36963) CREATE2-deployed `PouiSettlement` and `EvoEpochRegistry` instances.
    function test_fullMultiDayFederatedSiAtHomeEvoMiningLifecycle() public {
        MinerSpec[4] memory miners = _honestMiners();

        // ---------------------------------------------------------------------
        // Phase 1 (Day 0): Fail-closed pre-anchor check, Timelock anchors
        // backbone + 57-tensor basis, and funds PouiSettlement with 100,000 $AI
        // ---------------------------------------------------------------------
        {
            EvoEpochRegistry.SubspaceContribution memory preAnchor = _buildContribution(
                miners[0].nodeId,
                miners[0].wallet,
                0,
                bytes32(0),
                sha256("delta:pre-anchor"),
                0,
                miners[0].l2NormMicro,
                miners[0].cosineTrustBps,
                miners[0].orthoLeakPpm,
                sha256("receipt:pre-anchor"),
                sha256("pq:pre-anchor")
            );
            vm.prank(MAINNET_SAFE);
            vm.expectRevert(EvoEpochRegistry.BackboneNotAnchored.selector);
            evo.submitContribution(preAnchor, bytes32(0));

            vm.deal(MAINNET_TIMELOCK, 100_000 ether);
            vm.startPrank(MAINNET_TIMELOCK);
            evo.setBackboneAnchors(baseBackboneSha256, tensorBasisSha256);
            poui.fundTreasury{value: 100_000 ether}();
            vm.stopPrank();

            assertEq(evo.activeBaseBackbone(), baseBackboneSha256);
            assertEq(evo.activeTensorBasis(), tensorBasisSha256);
            assertEq(evo.getEpoch(0).baseBackboneSha256, baseBackboneSha256);
            assertEq(evo.getEpoch(0).tensorBasisSha256, tensorBasisSha256);
            assertEq(poui.availableTreasury(), 100_000 ether);
            assertEq(address(poui).balance, 100_000 ether);
        }

        // ---------------------------------------------------------------------
        // Phase 2 (Day 1): 4 diverse SI @ Home miners QR-bind payout wallets
        // ---------------------------------------------------------------------
        vm.warp(block.timestamp + 1 days);
        vm.startPrank(MAINNET_SAFE);
        for (uint256 i = 0; i < 4; ++i) {
            poui.bindNodeWallet(miners[i].nodeId, miners[i].wallet);
            assertEq(poui.boundWallet(keccak256(bytes(miners[i].nodeId))), miners[i].wallet);
        }
        vm.stopPrank();

        // ---------------------------------------------------------------------
        // Phase 3 (Day 1): Honest subspace delta contributions on EvoEpochRegistry
        // + atomic settleBatch of WorkClass.NullspaceDeltaStep receipts on PouiSettlement
        // ---------------------------------------------------------------------
        uint256[4] memory expectedEarnedWei;
        bytes32 epoch1PouiRoot;
        {
            PouiSettlement.PouiWorkReceipt[] memory day1Receipts = new PouiSettlement.PouiWorkReceipt[](4);
            bytes32[] memory day1ReceiptDigests = new bytes32[](4);
            uint256 expectedDay1TotalWei;

            for (uint256 i = 0; i < 4; ++i) {
                bytes32 deltaSha = sha256(abi.encodePacked("hanzo:evo:day1:delta:", miners[i].nodeId));
                bytes32 pqHash = sha256(abi.encodePacked("pulsar65:day1:", miners[i].nodeId));

                day1Receipts[i] = PouiSettlement.PouiWorkReceipt({
                    nodeId: miners[i].nodeId,
                    recipient: miners[i].wallet,
                    walletAddressStr: miners[i].walletAddressStr,
                    workClass: PouiSettlement.WorkClass.NullspaceDeltaStep,
                    modelSha256: baseBackboneSha256,
                    inputDigest: sha256(abi.encodePacked("hanzo:evo:day1:input:", miners[i].nodeId)),
                    outputDigest: deltaSha,
                    verifiedTokens: miners[i].day1Tokens,
                    verifiedRolloutsPassed: miners[i].day1Rollouts,
                    spotCheckSeed: sha256(abi.encodePacked("hanzo:poui:spot:day1:", i)),
                    spotCheckPassed: true,
                    pqAttestationHash: pqHash
                });
                day1ReceiptDigests[i] = poui.computeReceiptDigest(day1Receipts[i]);

                uint256 rw = uint256(poui.computeRewardMicroUnits(day1Receipts[i])) * poui.WEI_PER_MICRO_UNIT();
                assertGt(rw, 0);
                expectedEarnedWei[i] += rw;
                expectedDay1TotalWei += rw;

                EvoEpochRegistry.SubspaceContribution memory contrib = _buildContribution(
                    miners[i].nodeId,
                    miners[i].wallet,
                    0,
                    bytes32(0),
                    deltaSha,
                    0,
                    miners[i].l2NormMicro,
                    miners[i].cosineTrustBps,
                    miners[i].orthoLeakPpm,
                    day1ReceiptDigests[i],
                    pqHash
                );
                bytes32 expectedContribDigest = evo.computeContributionDigest(contrib);

                vm.prank(MAINNET_SAFE);
                bytes32 recordedDigest = evo.submitContribution(contrib, expectedContribDigest);
                assertEq(recordedDigest, expectedContribDigest);
                assertTrue(evo.recordedContributions(recordedDigest));
                assertEq(evo.nodeContributionCount(keccak256(bytes(miners[i].nodeId))), 1);
            }

            vm.prank(MAINNET_SAFE);
            uint256 settledDay1Wei = poui.settleBatch(day1Receipts, day1ReceiptDigests);
            assertEq(settledDay1Wei, expectedDay1TotalWei);
            assertEq(poui.totalReceiptsSettled(), 4);
            assertEq(poui.totalSettledWei(), expectedDay1TotalWei);
            assertEq(poui.totalClaimable(), expectedDay1TotalWei);
            assertEq(poui.availableTreasury(), 100_000 ether - expectedDay1TotalWei);
            assertEq(evo.totalContributions(), 4);
            assertEq(evo.epochContributionCount(0), 4);

            for (uint256 i = 0; i < 4; ++i) {
                assertEq(poui.claimable(miners[i].wallet), expectedEarnedWei[i]);
                assertTrue(poui.spentReceipts(day1ReceiptDigests[i]));
            }

            epoch1PouiRoot = sha256(abi.encodePacked(day1ReceiptDigests));
        }

        // ---------------------------------------------------------------------
        // Phase 4 (Day 2): 5th Byzantine adversary ("byzantine-poison-05") fails
        // closed on (a) expert mutation, (b) private leak, (c) sign-flipped delta,
        // then gets slashed on PouiSettlement -> live cross-contract rejection!
        // ---------------------------------------------------------------------
        vm.warp(block.timestamp + 1 days);
        {
            string memory advId = "byzantine-poison-05";
            bytes32 advKey = keccak256(bytes(advId));

            // (a) Expert weight mutation (expertDiffCount = 1)
            EvoEpochRegistry.SubspaceContribution memory advExpert = _buildContribution(
                advId,
                WALLET_ADVERSARY,
                0,
                bytes32(0),
                sha256("delta:adv:expert-mut"),
                1,
                200_000,
                8000,
                2,
                sha256("receipt:adv:expert-mut"),
                sha256("pq:adv:expert-mut")
            );
            vm.prank(MAINNET_SAFE);
            vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.ExpertMutationForbidden.selector, uint32(1)));
            evo.submitContribution(advExpert, bytes32(0));

            // (b) Private project/user orthogonal leak (orthoLeakPpm = 11 > 10)
            EvoEpochRegistry.SubspaceContribution memory advLeak = _buildContribution(
                advId,
                WALLET_ADVERSARY,
                0,
                bytes32(0),
                sha256("delta:adv:ortho-leak"),
                0,
                200_000,
                8000,
                11,
                sha256("receipt:adv:ortho-leak"),
                sha256("pq:adv:ortho-leak")
            );
            vm.prank(MAINNET_SAFE);
            vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.OrthoLeakExceeded.selector, uint32(11), uint32(10)));
            evo.submitContribution(advLeak, bytes32(0));

            // (c) Sign-flipped Byzantine delta (cosineTrustBps = -5000 < 500)
            EvoEpochRegistry.SubspaceContribution memory advFlip = _buildContribution(
                advId,
                WALLET_ADVERSARY,
                0,
                bytes32(0),
                sha256("delta:adv:sign-flip"),
                0,
                200_000,
                -5000,
                1,
                sha256("receipt:adv:sign-flip"),
                sha256("pq:adv:sign-flip")
            );
            vm.prank(MAINNET_SAFE);
            vm.expectRevert(
                abi.encodeWithSelector(EvoEpochRegistry.CosineTrustTooLow.selector, int16(-5000), int16(500))
            );
            evo.submitContribution(advFlip, bytes32(0));

            // Verifier slashes byzantine-poison-05 on live PouiSettlement.
            vm.prank(MAINNET_SAFE);
            poui.slashNode(advId, keccak256("zoo-mugen:expert-mut+ortho-leak+sign-flip"));
            assertTrue(poui.slashedNodes(advKey));
            assertTrue(evo.isNodeSlashed(advId));

            // Subsequent valid-looking contribution on EvoEpochRegistry MUST revert via live cross-contract check.
            EvoEpochRegistry.SubspaceContribution memory advCleanLooking = _buildContribution(
                advId,
                WALLET_ADVERSARY,
                0,
                bytes32(0),
                sha256("delta:adv:post-slash-clean"),
                0,
                150_000,
                9200,
                0,
                sha256("receipt:adv:post-slash-clean"),
                sha256("pq:adv:post-slash-clean")
            );
            vm.prank(MAINNET_SAFE);
            vm.expectRevert(abi.encodeWithSelector(EvoEpochRegistry.NodeIsSlashed.selector, advKey));
            evo.submitContribution(advCleanLooking, bytes32(0));

            // Subsequent PoUI receipt settlement for the slashed adversary also fails closed.
            PouiSettlement.PouiWorkReceipt memory advReceipt = PouiSettlement.PouiWorkReceipt({
                nodeId: advId,
                recipient: WALLET_ADVERSARY,
                walletAddressStr: "",
                workClass: PouiSettlement.WorkClass.NullspaceDeltaStep,
                modelSha256: baseBackboneSha256,
                inputDigest: sha256("input:adv:post-slash"),
                outputDigest: sha256("delta:adv:post-slash-clean"),
                verifiedTokens: 20_000,
                verifiedRolloutsPassed: 4,
                spotCheckSeed: sha256("spot:adv:post-slash"),
                spotCheckPassed: true,
                pqAttestationHash: sha256("pq:adv:post-slash-clean")
            });
            vm.prank(MAINNET_SAFE);
            vm.expectRevert(abi.encodeWithSelector(PouiSettlement.NodeIsSlashed.selector, advKey));
            poui.settleReceipt(advReceipt, bytes32(0));
            assertEq(poui.claimable(WALLET_ADVERSARY), 0);
        }

        // ---------------------------------------------------------------------
        // Phase 5 (Days 2-4): Certify Epoch 1 (12/12, p=120 bps, TrimmedMean),
        // run Day 3 honest contributions + PoUI batch, certify Epoch 2 (TiesRobust),
        // pause PouiSettlement while miners still withdraw(), and execute instant
        // rollbackEpoch(1) preserving full on-chain audit history.
        // ---------------------------------------------------------------------
        bytes32 deltaGlobalEpoch1 = sha256("hanzo:evo:delta-global:epoch-1:trimmed-mean");
        bytes32 deltaGlobalEpoch2 = sha256("hanzo:evo:delta-global:epoch-2:ties-robust");

        // Certify Epoch 1 (TrimmedMean, 12/12 hanzo-gate, pairedPValueBps = 120 < 500)
        EvoEpochRegistry.EpochCertification memory cert1 = EvoEpochRegistry.EpochCertification({
            parentEpochId: 0,
            baseBackboneSha256: baseBackboneSha256,
            tensorBasisSha256: tensorBasisSha256,
            parentDeltaSha256: bytes32(0),
            deltaSha256: deltaGlobalEpoch1,
            pouiReceiptRoot: epoch1PouiRoot,
            contributorCount: 4,
            gateScorePassed: 12,
            gateScoreTotal: 12,
            pairedPValueBps: 120,
            maxOrthoLeakPpm: 10,
            aggregationMethod: EvoEpochRegistry.AggregationMethod.TrimmedMean,
            pqAttestationHash: sha256("pulsar65:certify:epoch-1")
        });
        vm.prank(MAINNET_SAFE);
        uint64 ep1 = evo.certifyEpoch(cert1);
        assertEq(ep1, 1);
        assertEq(evo.activeEpochId(), 1);
        assertEq(evo.latestEpochId(), 1);
        assertFalse(evo.getEpoch(0).active);
        assertTrue(evo.getEpoch(1).active);
        assertEq(uint8(evo.getEpoch(1).aggregationMethod), uint8(EvoEpochRegistry.AggregationMethod.TrimmedMean));

        // Day 3: Honest fleet contributes against Epoch 1 and settles Day-3 NullspaceDeltaStep batch
        vm.warp(block.timestamp + 1 days);
        bytes32 epoch2PouiRoot;
        {
            PouiSettlement.PouiWorkReceipt[] memory day3Receipts = new PouiSettlement.PouiWorkReceipt[](4);
            bytes32[] memory day3ReceiptDigests = new bytes32[](4);
            uint256 expectedDay3TotalWei;

            for (uint256 i = 0; i < 4; ++i) {
                bytes32 deltaSha = sha256(abi.encodePacked("hanzo:evo:day3:delta:", miners[i].nodeId));
                bytes32 pqHash = sha256(abi.encodePacked("pulsar65:day3:", miners[i].nodeId));

                day3Receipts[i] = PouiSettlement.PouiWorkReceipt({
                    nodeId: miners[i].nodeId,
                    recipient: miners[i].wallet,
                    walletAddressStr: miners[i].walletAddressStr,
                    workClass: PouiSettlement.WorkClass.NullspaceDeltaStep,
                    modelSha256: baseBackboneSha256,
                    inputDigest: sha256(abi.encodePacked("hanzo:evo:day3:input:", miners[i].nodeId)),
                    outputDigest: deltaSha,
                    verifiedTokens: miners[i].day3Tokens,
                    verifiedRolloutsPassed: miners[i].day3Rollouts,
                    spotCheckSeed: sha256(abi.encodePacked("hanzo:poui:spot:day3:", i)),
                    spotCheckPassed: true,
                    pqAttestationHash: pqHash
                });
                day3ReceiptDigests[i] = poui.computeReceiptDigest(day3Receipts[i]);

                uint256 rw = uint256(poui.computeRewardMicroUnits(day3Receipts[i])) * poui.WEI_PER_MICRO_UNIT();
                expectedEarnedWei[i] += rw;
                expectedDay3TotalWei += rw;

                EvoEpochRegistry.SubspaceContribution memory contrib = _buildContribution(
                    miners[i].nodeId,
                    miners[i].wallet,
                    1,
                    deltaGlobalEpoch1,
                    deltaSha,
                    0,
                    miners[i].l2NormMicro,
                    miners[i].cosineTrustBps,
                    miners[i].orthoLeakPpm > 4 ? 4 : miners[i].orthoLeakPpm,
                    day3ReceiptDigests[i],
                    pqHash
                );
                bytes32 expectedContribDigest = evo.computeContributionDigest(contrib);

                vm.prank(MAINNET_SAFE);
                bytes32 recordedDigest = evo.submitContribution(contrib, expectedContribDigest);
                assertEq(recordedDigest, expectedContribDigest);
                assertEq(evo.nodeContributionCount(keccak256(bytes(miners[i].nodeId))), 2);
            }

            vm.prank(MAINNET_SAFE);
            uint256 settledDay3Wei = poui.settleBatch(day3Receipts, day3ReceiptDigests);
            assertEq(settledDay3Wei, expectedDay3TotalWei);
            assertEq(poui.totalReceiptsSettled(), 8);
            assertEq(evo.totalContributions(), 8);
            assertEq(evo.epochContributionCount(1), 4);

            epoch2PouiRoot = sha256(abi.encodePacked(day3ReceiptDigests));
        }

        // Certify Epoch 2 (TiesRobust, 12/12 hanzo-gate, pairedPValueBps = 85 < 500)
        EvoEpochRegistry.EpochCertification memory cert2 = EvoEpochRegistry.EpochCertification({
            parentEpochId: 1,
            baseBackboneSha256: baseBackboneSha256,
            tensorBasisSha256: tensorBasisSha256,
            parentDeltaSha256: deltaGlobalEpoch1,
            deltaSha256: deltaGlobalEpoch2,
            pouiReceiptRoot: epoch2PouiRoot,
            contributorCount: 4,
            gateScorePassed: 12,
            gateScoreTotal: 12,
            pairedPValueBps: 85,
            maxOrthoLeakPpm: 4,
            aggregationMethod: EvoEpochRegistry.AggregationMethod.TiesRobust,
            pqAttestationHash: sha256("pulsar65:certify:epoch-2")
        });
        vm.prank(MAINNET_SAFE);
        uint64 ep2 = evo.certifyEpoch(cert2);
        assertEq(ep2, 2);
        assertEq(evo.activeEpochId(), 2);
        assertEq(evo.latestEpochId(), 2);
        assertFalse(evo.getEpoch(1).active);
        assertTrue(evo.getEpoch(2).active);
        assertEq(uint8(evo.getEpoch(2).aggregationMethod), uint8(EvoEpochRegistry.AggregationMethod.TiesRobust));

        // Day 4: Timelock pauses PouiSettlement for emergency maintenance;
        // new settlements fail closed, yet all 4 honest miners STILL withdraw() earned $AI.
        vm.warp(block.timestamp + 1 days);
        vm.prank(MAINNET_TIMELOCK);
        poui.setPaused(true);
        assertTrue(poui.paused());

        PouiSettlement.PouiWorkReceipt memory pausedReceipt = PouiSettlement.PouiWorkReceipt({
            nodeId: miners[0].nodeId,
            recipient: miners[0].wallet,
            walletAddressStr: "",
            workClass: PouiSettlement.WorkClass.NullspaceDeltaStep,
            modelSha256: baseBackboneSha256,
            inputDigest: sha256("hanzo:evo:day4:paused-input"),
            outputDigest: sha256("hanzo:evo:day4:paused-output"),
            verifiedTokens: 10_000,
            verifiedRolloutsPassed: 2,
            spotCheckSeed: sha256("hanzo:poui:spot:day4"),
            spotCheckPassed: true,
            pqAttestationHash: sha256("pulsar65:day4:paused")
        });
        vm.prank(MAINNET_SAFE);
        vm.expectRevert(PouiSettlement.ContractPaused.selector);
        poui.settleReceipt(pausedReceipt, bytes32(0));

        uint256 totalWithdrawnWei;
        for (uint256 i = 0; i < 4; ++i) {
            uint256 balBefore = miners[i].wallet.balance;
            vm.prank(miners[i].wallet);
            uint256 paid = poui.withdraw();
            assertEq(paid, expectedEarnedWei[i], "miner payout mismatch during pause");
            assertEq(miners[i].wallet.balance, balBefore + paid);
            assertEq(poui.claimable(miners[i].wallet), 0);
            totalWithdrawnWei += paid;
        }
        assertEq(totalWithdrawnWei, poui.totalSettledWei());
        assertEq(poui.totalClaimable(), 0);
        assertEq(poui.availableTreasury(), 100_000 ether - totalWithdrawnWei);
        assertEq(address(poui).balance, 100_000 ether - totalWithdrawnWei);

        // Timelock executes instant rollbackEpoch(1) on EvoEpochRegistry (preserving full Epoch 2 audit history).
        vm.startPrank(MAINNET_TIMELOCK);
        evo.setPaused(true);
        evo.rollbackEpoch(1);
        vm.stopPrank();

        assertEq(evo.activeEpochId(), 1);
        assertEq(evo.latestEpochId(), 2);
        assertEq(evo.totalRollbacks(), 1);

        EvoEpochRegistry.GlobalEpoch memory activeEp = evo.getActiveEpoch();
        assertEq(activeEp.epochId, 1);
        assertTrue(activeEp.active);
        assertEq(activeEp.deltaSha256, deltaGlobalEpoch1);
        assertEq(activeEp.pairedPValueBps, 120);
        assertEq(uint8(activeEp.aggregationMethod), uint8(EvoEpochRegistry.AggregationMethod.TrimmedMean));

        // Epoch 2 audit history remains preserved immutably on-chain.
        EvoEpochRegistry.GlobalEpoch memory rolledBackEp2 = evo.getEpoch(2);
        assertEq(rolledBackEp2.epochId, 2);
        assertEq(rolledBackEp2.parentEpochId, 1);
        assertFalse(rolledBackEp2.active);
        assertEq(rolledBackEp2.deltaSha256, deltaGlobalEpoch2);
        assertEq(rolledBackEp2.pouiReceiptRoot, epoch2PouiRoot);
        assertEq(rolledBackEp2.contributorCount, 4);
        assertEq(rolledBackEp2.gateScorePassed, 12);
        assertEq(rolledBackEp2.gateScoreTotal, 12);
        assertEq(rolledBackEp2.pairedPValueBps, 85);
        assertEq(rolledBackEp2.maxOrthoLeakPpm, 4);
        assertEq(uint8(rolledBackEp2.aggregationMethod), uint8(EvoEpochRegistry.AggregationMethod.TiesRobust));
    }

    // ============ Internal Helpers ============

    function _deployViaSingletonFactory(address factory, bytes memory factoryCalldata) internal returns (address) {
        (bool ok, bytes memory ret) = factory.call(factoryCalldata);
        assertTrue(ok, "SafeSingletonFactory CREATE2 call failed");
        assertEq(ret.length, 20, "SafeSingletonFactory must return 20-byte deployed address");
        return address(bytes20(ret));
    }

    function _honestMiners() internal pure returns (MinerSpec[4] memory miners) {
        miners[0] = MinerSpec({
            nodeId: "bc250-ps5-01",
            wallet: WALLET_PS5,
            walletAddressStr: "",
            day1Tokens: 60_000,
            day1Rollouts: 12,
            day3Tokens: 75_000,
            day3Rollouts: 15,
            l2NormMicro: 210_000,
            cosineTrustBps: 8900,
            orthoLeakPpm: 0
        });
        miners[1] = MinerSpec({
            nodeId: "xbox-series-x-02",
            wallet: WALLET_XBOX,
            walletAddressStr: "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
            day1Tokens: 48_000,
            day1Rollouts: 10,
            day3Tokens: 52_000,
            day3Rollouts: 11,
            l2NormMicro: 185_000,
            cosineTrustBps: 9150,
            orthoLeakPpm: 3
        });
        miners[2] = MinerSpec({
            nodeId: "rog-ally-x-03",
            wallet: WALLET_ALLY,
            walletAddressStr: "hanzo1rogallyx03qqqqqqqqqqqqqqqqqqqqq8v4k2m",
            day1Tokens: 32_000,
            day1Rollouts: 8,
            day3Tokens: 40_000,
            day3Rollouts: 9,
            l2NormMicro: 140_000,
            cosineTrustBps: 8640,
            orthoLeakPpm: 6
        });
        miners[3] = MinerSpec({
            nodeId: "gaming-pc-rtx-04",
            wallet: WALLET_PC,
            walletAddressStr: "",
            day1Tokens: 120_000,
            day1Rollouts: 24,
            day3Tokens: 150_000,
            day3Rollouts: 30,
            l2NormMicro: 320_000,
            cosineTrustBps: 9320,
            orthoLeakPpm: 10
        });
    }

    function _buildContribution(
        string memory nodeId,
        address recipient,
        uint64 parentEpochId,
        bytes32 parentDeltaSha256,
        bytes32 deltaSha256,
        uint32 expertDiffCount,
        uint32 l2NormMicro,
        int16 cosineTrustBps,
        uint32 orthoLeakPpm,
        bytes32 verifierReceiptHash,
        bytes32 pqAttestationHash
    )
        internal
        view
        returns (EvoEpochRegistry.SubspaceContribution memory)
    {
        return EvoEpochRegistry.SubspaceContribution({
            nodeId: nodeId,
            recipient: recipient,
            parentEpochId: parentEpochId,
            baseBackboneSha256: baseBackboneSha256,
            parentDeltaSha256: parentDeltaSha256,
            deltaSha256: deltaSha256,
            expertDiffCount: expertDiffCount,
            l2NormMicro: l2NormMicro,
            cosineTrustBps: cosineTrustBps,
            orthoLeakPpm: orthoLeakPpm,
            verifierReceiptHash: verifierReceiptHash,
            pqAttestationHash: pqAttestationHash
        });
    }
}
