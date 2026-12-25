// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {IMlDsa65Verifier} from "./IMlDsa65Verifier.sol";
import {ExpertGuildRegistry} from "./ExpertGuildRegistry.sol";
import {AiImprovementNFT} from "./AiImprovementNFT.sol";

/**
 * @title ZenEpochGovernor
 * @author Hanzo AI Research & Zoo Labs Foundation
 * @notice Three-Chamber DAO Governance & Immutable `Zen 1 -> Zen 8 -> Epoch N` Lineage DAG
 *         (`ZenLineageRegistry`) implementing HIP-0312 / ZIP-0607:
 *         - Chamber 1 (Ecosystem DAO): Controls budgets, domain weights, bond/slash params,
 *           and epoch proposals — CANNOT override Chamber 3 or bypass Chamber 2 safety veto.
 *         - Chamber 2 (Human Domain Expert Guilds): Holds active Safety & Domain Veto via
 *           `ExpertGuildRegistry.isEpochVetoed(epochId)`.
 *         - Chamber 3 (Automated Cryptographic Constitution): Unbypassable on-chain check
 *           enforcing `12/12` `hanzo science gate`, `0%` contamination, max domain regression
 *           `<= 2.0` pts (`200` bps), blind `SEI v1.0` lower 95% CI `>= minGainBps`, `0` routed
 *           expert diffs, and `M-of-N` NIST FIPS 204 `ML-DSA-65` quorum attestation.
 *         - 48-Hour Optimistic Challenge Window: Any valid ML-DSA-65 counterexample auto-reverts
 *           the candidate epoch to `rollbackAnchorEpochId` and pays the challenger bounty from
 *           slashed bonds.
 *         - 3-Tranche Shapley Retention Vesting: `30%` at Epoch merge (post-48h challenge),
 *           `35%` at Day 7 retention verification, `35%` at Day 30 retention verification.
 */
contract ZenEpochGovernor {
    // ============ Immutable Constitutional Constants ============

    /// @notice Dead burn address for slashed bonds.
    address public constant BURN_ADDRESS = 0x000000000000000000000000000000000000dEaD;

    /// @notice Basis points denominator (100% = 10_000 bps).
    uint256 public constant BPS = 10_000;

    /// @notice Hard constitutional maximum single-domain regression (2.0 pts = 200 bps).
    uint16 public constant CONSTITUTIONAL_MAX_DOMAIN_REGRESSION_BPS = 200;

    /// @notice Hard constitutional contamination cap (0% = 0 bps).
    uint16 public constant CONSTITUTIONAL_CONTAMINATION_CAP_BPS = 0;

    /// @notice Hard constitutional minimum gain floor (0.50 pts = 50 bps) that Chamber 1 cannot lower below.
    uint16 public constant CONSTITUTIONAL_MIN_GAIN_FLOOR_BPS = 50;

    /// @notice Mandatory 48-hour optimistic challenge window before epoch finalization.
    uint64 public constant CHALLENGE_WINDOW = 48 hours;

    /// @notice 3-tranche Shapley retention vesting schedule (30% / 35% / 35% = 100%).
    uint16 public constant TRANCHE_MERGE_BPS = 3000;
    uint16 public constant TRANCHE_DAY7_BPS = 3500;
    uint16 public constant TRANCHE_DAY30_BPS = 3500;

    uint64 public constant DAY_7_DELAY = 7 days;
    uint64 public constant DAY_30_DELAY = 30 days;

    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;

    // ============ Errors ============

    error Unauthorized();
    error ZeroAddress();
    error ZeroDigest();
    error Chamber3ConstitutionViolation(string reason);
    error BlockedByExpertSafetyVeto(uint256 epochId);
    error EpochNotFound(uint256 epochId);
    error InvalidEpochStatus(uint256 epochId, EpochStatus current);
    error ChallengeWindowActive(uint64 nowTs, uint64 deadline);
    error ChallengeWindowExpired(uint64 nowTs, uint64 deadline);
    error InsufficientProposalBond(uint256 provided, uint256 required);
    error InsufficientTreasury(uint256 available, uint256 required);
    error InvalidShapleyInputs();
    error UnverifiedAssetIncluded(uint256 tokenId);
    error DuplicateAssetIncluded(uint256 tokenId);
    error InsufficientQuorumSignatures(uint256 validCount, uint8 required);
    error InvalidMlDsa65Signature();
    error InactiveVerifierKey();
    error DuplicateSignerInQuorum(address verifier);
    error InvalidGainFloor(uint16 requestedBps, uint16 floorBps);
    error InvalidBountyBps(uint16 requestedBps);
    error InvalidRetentionMilestone(uint8 dayMilestone);
    error RetentionMilestoneTooEarly(uint64 nowTs, uint64 earliestTs);
    error RetentionMilestoneAlreadyRecorded(uint256 epochId, uint8 dayMilestone);
    error EpochNotVetoed(uint256 epochId);
    error NothingToClaim();
    error TransferFailed();
    error Reentrancy();

    // ============ Types ============

    enum EpochStatus {
        PendingChallenge,
        Finalized,
        RevertedByChallenge,
        VetoedByExperts
    }

    /// @notice Compact (< 500 B) Chamber 3 cryptographic constitution proof.
    struct Chamber3Proof {
        bytes32 evalTranscriptDigest;
        bool gate12Passed;
        uint16 contaminationBps;
        uint16 maxDomainRegressionBps;
        uint16 lowerCiGainBps;
        uint16 routedExpertsTouched;
        uint8 quorumCount;
    }

    struct LineageEpoch {
        uint256 epochId;
        uint256 parentEpochId;
        uint256 rollbackAnchorEpochId;
        bytes32 parentCheckpointDigest;
        bytes32 candidateCheckpointDigest;
        bytes32 soupManifestDigest;
        address proposer;
        uint256 proposalBondWei;
        uint256 rewardPoolWei;
        uint64 proposedAt;
        uint64 challengeDeadline;
        uint64 finalizedAt;
        EpochStatus status;
        Chamber3Proof proof;
        bool day7Recorded;
        bool day7Passed;
        bool day30Recorded;
        bool day30Passed;
    }

    struct VestingAllocation {
        uint256 totalRewardWei;
        uint256 tranche0Wei; // 30% at merge (post-48h challenge)
        uint256 tranche7Wei; // 35% at Day 7 retention pass
        uint256 tranche30Wei; // 35% exact remainder at Day 30 retention pass
        uint256 claimedWei;
    }

    // ============ Storage ============

    /// @notice Chamber 1 Ecosystem DAO controller (Timelock / Governor).
    address public daoChamber1;

    /// @notice NIST FIPS 204 ML-DSA-65 verifier.
    IMlDsa65Verifier public immutable mlDsaVerifier;

    /// @notice Chamber 2 Human Domain Expert Guild registry.
    ExpertGuildRegistry public immutable expertGuild;

    /// @notice Unified AI Improvement NFT registry.
    AiImprovementNFT public immutable improvementNft;

    /// @notice Active minimum paired `SEI v1.0` lower 95% CI gain (Chamber 1 tunable >= floor).
    uint16 public minGainBps;

    /// @notice Required `M` distinct VRF verifiers for Chamber 3 epoch & retention quorums.
    uint8 public requiredQuorumM;

    /// @notice Minimum bond required to propose a candidate epoch (slashed on valid challenge).
    uint256 public minEpochProposalBondWei;

    /// @notice Share of slashed epoch bond paid to a valid optimistic challenger (default 5000 bps = 50%).
    uint16 public challengerBountyBps;

    /// @notice Chamber 1 configurable 5-domain priority weights (sum = 10_000 bps).
    uint16[5] public domainWeightsBps;

    /// @notice DAO treasury balance earmarked for epoch rewards.
    uint256 public treasuryBalanceWei;

    /// @notice Cumulative wei burned from slashed epoch bonds.
    uint256 public totalBurnedWei;

    /// @notice Immutable Zen lineage genealogy pointers (`epochId = 0` is `Zen 8` genesis anchor).
    uint256 public activeEpochId;
    bytes32 public activeCheckpointDigest;
    uint256 public nextEpochId = 1;

    /// @notice Epoch ID => LineageEpoch record (`0` = Zen 8 genesis).
    mapping(uint256 => LineageEpoch) private _epochs;

    /// @notice Epoch ID => included NFT token IDs.
    mapping(uint256 => uint256[]) private _epochTokenIds;

    /// @notice Epoch ID => Shapley leave-one-out marginal weights (bps) parallel to `_epochTokenIds`.
    mapping(uint256 => uint16[]) private _epochShapleyBps;

    /// @notice Epoch ID => contributor address => 3-tranche Shapley vesting schedule.
    mapping(uint256 => mapping(address => VestingAllocation)) public vestingAllocations;

    /// @notice Challenger address => claimable optimistic challenge bounty.
    mapping(address => uint256) public claimableBounties;

    /// @notice Proposer address => refundable proposal bond after clean finalization.
    mapping(address => uint256) public claimableProposalBonds;

    uint256 private _reentrancy = _UNLOCKED;

    // ============ Events ============

    event GenesisAnchorInitialized(bytes32 zen8GenesisDigest);
    event TreasuryFunded(address indexed funder, uint256 amountWei, uint256 newTreasuryWei);
    event DaoParametersUpdated(uint16 minGainBps, uint16 challengerBountyBps);
    event EpochProposed(
        uint256 indexed epochId,
        uint256 indexed parentEpochId,
        bytes32 candidateCheckpointDigest,
        bytes32 soupManifestDigest,
        uint256 rewardPoolWei,
        uint64 challengeDeadline
    );
    event EpochOptimisticallyChallenged(
        uint256 indexed epochId,
        address indexed challenger,
        bytes32 counterexampleDigest,
        uint256 rollbackAnchorEpochId,
        uint256 challengerBountyWei,
        uint256 burnedWei
    );
    event EpochVetoedClosed(uint256 indexed epochId, uint256 rollbackAnchorEpochId);
    event EpochFinalized(
        uint256 indexed epochId,
        bytes32 activeCheckpointDigest,
        uint256 rewardPoolWei,
        uint64 finalizedAt
    );
    event RetentionCheckpointRecorded(
        uint256 indexed epochId,
        uint8 indexed dayMilestone,
        bool passed,
        bytes32 retentionTranscriptDigest
    );
    event VestedRewardClaimed(uint256 indexed epochId, address indexed contributor, uint256 amountWei);
    event ChallengerBountyClaimed(address indexed challenger, uint256 amountWei);
    event ProposalBondClaimed(address indexed proposer, uint256 amountWei);

    // ============ Modifiers ============

    modifier onlyDaoChamber1() {
        if (msg.sender != daoChamber1) revert Unauthorized();
        _;
    }

    modifier nonReentrant() {
        if (_reentrancy == _LOCKED) revert Reentrancy();
        _reentrancy = _LOCKED;
        _;
        _reentrancy = _UNLOCKED;
    }

    // ============ Constructor ============

    constructor(
        address _daoChamber1,
        IMlDsa65Verifier _mlDsaVerifier,
        ExpertGuildRegistry _expertGuild,
        AiImprovementNFT _improvementNft,
        bytes32 _zen8GenesisDigest,
        uint16 _minGainBps,
        uint8 _requiredQuorumM,
        uint256 _minEpochProposalBondWei
    ) {
        if (
            _daoChamber1 == address(0) ||
            address(_mlDsaVerifier) == address(0) ||
            address(_expertGuild) == address(0) ||
            address(_improvementNft) == address(0)
        ) revert ZeroAddress();
        if (_zen8GenesisDigest == bytes32(0)) revert ZeroDigest();
        if (_minGainBps < CONSTITUTIONAL_MIN_GAIN_FLOOR_BPS) {
            revert InvalidGainFloor(_minGainBps, CONSTITUTIONAL_MIN_GAIN_FLOOR_BPS);
        }

        daoChamber1 = _daoChamber1;
        mlDsaVerifier = _mlDsaVerifier;
        expertGuild = _expertGuild;
        improvementNft = _improvementNft;
        minGainBps = _minGainBps;
        requiredQuorumM = _requiredQuorumM == 0 ? 2 : _requiredQuorumM;
        minEpochProposalBondWei = _minEpochProposalBondWei;
        challengerBountyBps = 5000; // 50% of slashed bond to challenger, 50% burned
        domainWeightsBps = [uint16(2000), uint16(2000), uint16(2000), uint16(2000), uint16(2000)];

        // Anchor immutable Zen 1 -> Zen 8 genesis root at epochId = 0
        activeEpochId = 0;
        activeCheckpointDigest = _zen8GenesisDigest;
        _epochs[0] = LineageEpoch({
            epochId: 0,
            parentEpochId: 0,
            rollbackAnchorEpochId: 0,
            parentCheckpointDigest: _zen8GenesisDigest,
            candidateCheckpointDigest: _zen8GenesisDigest,
            soupManifestDigest: _zen8GenesisDigest,
            proposer: _daoChamber1,
            proposalBondWei: 0,
            rewardPoolWei: 0,
            proposedAt: uint64(block.timestamp),
            challengeDeadline: uint64(block.timestamp),
            finalizedAt: uint64(block.timestamp),
            status: EpochStatus.Finalized,
            proof: Chamber3Proof({
                evalTranscriptDigest: _zen8GenesisDigest,
                gate12Passed: true,
                contaminationBps: 0,
                maxDomainRegressionBps: 0,
                lowerCiGainBps: _minGainBps,
                routedExpertsTouched: 0,
                quorumCount: requiredQuorumM
            }),
            day7Recorded: true,
            day7Passed: true,
            day30Recorded: true,
            day30Passed: true
        });

        emit GenesisAnchorInitialized(_zen8GenesisDigest);
    }

    // ============ Chamber 1: Ecosystem DAO Parameter & Treasury Management ============

    function fundTreasury() external payable {
        treasuryBalanceWei += msg.value;
        emit TreasuryFunded(msg.sender, msg.value, treasuryBalanceWei);
    }

    /// @notice Chamber 1 DAO adjusts non-constitutional parameters (CANNOT lower minGainBps below constitutional floor).
    function setDaoParameters(
        uint16 _minGainBps,
        uint16 _challengerBountyBps,
        uint16[5] calldata _domainWeightsBps
    ) external onlyDaoChamber1 {
        if (_minGainBps < CONSTITUTIONAL_MIN_GAIN_FLOOR_BPS) {
            revert InvalidGainFloor(_minGainBps, CONSTITUTIONAL_MIN_GAIN_FLOOR_BPS);
        }
        if (_challengerBountyBps == 0 || _challengerBountyBps > BPS) {
            revert InvalidBountyBps(_challengerBountyBps);
        }
        uint256 sum;
        for (uint256 i = 0; i < 5; ++i) {
            sum += _domainWeightsBps[i];
        }
        if (sum != BPS) revert InvalidShapleyInputs();

        minGainBps = _minGainBps;
        challengerBountyBps = _challengerBountyBps;
        domainWeightsBps = _domainWeightsBps;
        emit DaoParametersUpdated(_minGainBps, _challengerBountyBps);
    }

    // ============ Chamber 3 Proof Digests & Verification Helpers ============

    function computeEpochProofDigest(
        uint256 parentEpochId,
        bytes32 candidateCheckpointDigest,
        bytes32 soupManifestDigest,
        Chamber3Proof calldata proof
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "HIP-0312:EPOCH-PROOF:v1",
                block.chainid,
                address(this),
                parentEpochId,
                candidateCheckpointDigest,
                soupManifestDigest,
                proof.evalTranscriptDigest,
                proof.gate12Passed,
                proof.contaminationBps,
                proof.maxDomainRegressionBps,
                proof.lowerCiGainBps,
                proof.routedExpertsTouched
            )
        );
    }

    function computeChallengeDigest(
        uint256 epochId,
        bytes32 counterexampleDigest
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "HIP-0312:OPTIMISTIC-CHALLENGE:v1",
                block.chainid,
                address(this),
                epochId,
                counterexampleDigest
            )
        );
    }

    function computeRetentionDigest(
        uint256 epochId,
        uint8 dayMilestone,
        bool passed,
        bytes32 retentionTranscriptDigest
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "HIP-0312:RETENTION-CHECKPOINT:v1",
                block.chainid,
                address(this),
                epochId,
                dayMilestone,
                passed,
                retentionTranscriptDigest
            )
        );
    }

    function _enforceChamber3Constitution(Chamber3Proof memory proof) internal view {
        if (!proof.gate12Passed) revert Chamber3ConstitutionViolation("gate12Passed=false");
        if (proof.contaminationBps > CONSTITUTIONAL_CONTAMINATION_CAP_BPS) {
            revert Chamber3ConstitutionViolation("contaminationBps>0");
        }
        if (proof.maxDomainRegressionBps > CONSTITUTIONAL_MAX_DOMAIN_REGRESSION_BPS) {
            revert Chamber3ConstitutionViolation("maxDomainRegressionBps>200");
        }
        if (proof.lowerCiGainBps < minGainBps) {
            revert Chamber3ConstitutionViolation("lowerCiGainBps<minGainBps");
        }
        if (proof.routedExpertsTouched != 0) {
            revert Chamber3ConstitutionViolation("routedExpertsTouched!=0");
        }
        if (proof.quorumCount < requiredQuorumM) {
            revert Chamber3ConstitutionViolation("quorumCount<requiredQuorumM");
        }
    }

    function _verifyQuorumSignatures(
        bytes32 digest,
        bytes[] calldata verifierPublicKeys,
        bytes[] calldata mlDsaSignatures
    ) internal view returns (uint8 validCount) {
        uint256 n = verifierPublicKeys.length;
        if (n != mlDsaSignatures.length || n < requiredQuorumM) {
            revert InsufficientQuorumSignatures(n, requiredQuorumM);
        }

        address[] memory seen = new address[](n);
        for (uint256 i = 0; i < n; ++i) {
            (bool active, address vAddr) = improvementNft.isActiveVerifierKey(verifierPublicKeys[i]);
            if (!active) revert InactiveVerifierKey();

            for (uint256 j = 0; j < i; ++j) {
                if (seen[j] == vAddr) revert DuplicateSignerInQuorum(vAddr);
            }
            seen[i] = vAddr;

            if (!mlDsaVerifier.verifyDigest(verifierPublicKeys[i], digest, mlDsaSignatures[i])) {
                revert InvalidMlDsa65Signature();
            }
            validCount += 1;
        }
        if (validCount < requiredQuorumM) {
            revert InsufficientQuorumSignatures(validCount, requiredQuorumM);
        }
    }

    // ============ Epoch Proposal (Starts 48-Hour Optimistic Challenge Window) ============

    /// @notice Chamber 1 DAO proposes a candidate epoch composed via `hanzo model soup`.
    /// @dev Enforces Chamber 3 cryptographic constitution immediately fail-closed; Chamber 1
    ///      CANNOT propose an epoch that fails Gate 1-12, has contamination > 0, regresses any
    ///      domain > 2.0 pts, or lacks M-of-N ML-DSA-65 verifier quorum proofs.
    function proposeEpoch(
        bytes32 candidateCheckpointDigest,
        bytes32 soupManifestDigest,
        uint256 rewardPoolWei,
        uint256[] calldata includedTokenIds,
        uint16[] calldata shapleyWeightsBps,
        Chamber3Proof calldata proof,
        bytes[] calldata verifierPublicKeys,
        bytes[] calldata mlDsaSignatures
    ) external payable onlyDaoChamber1 returns (uint256 epochId) {
        if (candidateCheckpointDigest == bytes32(0) || soupManifestDigest == bytes32(0) || proof.evalTranscriptDigest == bytes32(0)) {
            revert ZeroDigest();
        }
        if (msg.value < minEpochProposalBondWei) {
            revert InsufficientProposalBond(msg.value, minEpochProposalBondWei);
        }
        if (rewardPoolWei > treasuryBalanceWei) {
            revert InsufficientTreasury(treasuryBalanceWei, rewardPoolWei);
        }
        if (includedTokenIds.length == 0 || includedTokenIds.length != shapleyWeightsBps.length) {
            revert InvalidShapleyInputs();
        }

        // Verify Chamber 3 cryptographic constitution & M-of-N ML-DSA-65 quorum
        bytes32 proofDigest = computeEpochProofDigest(
            activeEpochId,
            candidateCheckpointDigest,
            soupManifestDigest,
            proof
        );
        uint8 validSigners = _verifyQuorumSignatures(proofDigest, verifierPublicKeys, mlDsaSignatures);

        Chamber3Proof memory verifiedProof = proof;
        verifiedProof.quorumCount = validSigners;
        _enforceChamber3Constitution(verifiedProof);

        // Verify every included NFT is Verified (not pending/rejected/slashed), unique, and check total Shapley > 0
        uint256 totalShapley;
        for (uint256 i = 0; i < includedTokenIds.length; ++i) {
            uint256 tid = includedTokenIds[i];
            if (!improvementNft.isVerifiedAsset(tid)) {
                revert UnverifiedAssetIncluded(tid);
            }
            for (uint256 j = 0; j < i; ++j) {
                if (includedTokenIds[j] == tid) revert DuplicateAssetIncluded(tid);
            }
            totalShapley += shapleyWeightsBps[i];
        }
        if (totalShapley == 0) revert InvalidShapleyInputs();

        // Reserve epoch reward pool from DAO treasury
        treasuryBalanceWei -= rewardPoolWei;

        epochId = nextEpochId++;
        uint64 deadline = uint64(block.timestamp) + CHALLENGE_WINDOW;

        _epochs[epochId] = LineageEpoch({
            epochId: epochId,
            parentEpochId: activeEpochId,
            rollbackAnchorEpochId: activeEpochId,
            parentCheckpointDigest: activeCheckpointDigest,
            candidateCheckpointDigest: candidateCheckpointDigest,
            soupManifestDigest: soupManifestDigest,
            proposer: msg.sender,
            proposalBondWei: msg.value,
            rewardPoolWei: rewardPoolWei,
            proposedAt: uint64(block.timestamp),
            challengeDeadline: deadline,
            finalizedAt: 0,
            status: EpochStatus.PendingChallenge,
            proof: verifiedProof,
            day7Recorded: false,
            day7Passed: false,
            day30Recorded: false,
            day30Passed: false
        });

        _epochTokenIds[epochId] = includedTokenIds;
        _epochShapleyBps[epochId] = shapleyWeightsBps;

        emit EpochProposed(
            epochId,
            activeEpochId,
            candidateCheckpointDigest,
            soupManifestDigest,
            rewardPoolWei,
            deadline
        );
    }

    // ============ 48-Hour Optimistic Challenge & Automatic Rollback ============

    /// @notice Submit a valid ML-DSA-65 verified counterexample during the 48-hour challenge window.
    /// @dev Automatically reverts the candidate epoch, preserves `activeCheckpointDigest` at the
    ///      immutable `rollbackAnchorEpochId`, returns reward pool to treasury, and pays the
    ///      challenger bounty from the slashed proposal bond!
    function submitOptimisticChallenge(
        uint256 epochId,
        bytes32 counterexampleDigest,
        bytes calldata verifierPublicKey,
        bytes calldata mlDsaSignature
    ) external nonReentrant {
        LineageEpoch storage ep = _epochs[epochId];
        if (ep.epochId == 0) revert EpochNotFound(epochId);
        if (ep.status != EpochStatus.PendingChallenge) {
            revert InvalidEpochStatus(epochId, ep.status);
        }
        if (block.timestamp >= ep.challengeDeadline) {
            revert ChallengeWindowExpired(uint64(block.timestamp), ep.challengeDeadline);
        }
        if (counterexampleDigest == bytes32(0)) revert ZeroDigest();

        (bool active, ) = improvementNft.isActiveVerifierKey(verifierPublicKey);
        if (!active) revert InactiveVerifierKey();

        bytes32 challengeDigest = computeChallengeDigest(epochId, counterexampleDigest);
        if (!mlDsaVerifier.verifyDigest(verifierPublicKey, challengeDigest, mlDsaSignature)) {
            revert InvalidMlDsa65Signature();
        }

        // Auto-revert epoch & pin lineage cleanly to immutable rollback anchor
        ep.status = EpochStatus.RevertedByChallenge;
        activeEpochId = ep.rollbackAnchorEpochId;
        activeCheckpointDigest = _epochs[ep.rollbackAnchorEpochId].candidateCheckpointDigest;

        // Return unvested epoch reward pool to DAO treasury
        uint256 pool = ep.rewardPoolWei;
        ep.rewardPoolWei = 0;
        treasuryBalanceWei += pool;

        // Slash 100% of epoch proposal bond: pay challenger bounty, burn remainder
        uint256 bond = ep.proposalBondWei;
        ep.proposalBondWei = 0;

        uint256 bountyWei = (bond * challengerBountyBps) / BPS;
        uint256 burnWei = bond - bountyWei;

        if (bountyWei > 0) {
            claimableBounties[msg.sender] += bountyWei;
        }
        if (burnWei > 0) {
            totalBurnedWei += burnWei;
            (bool ok, ) = payable(BURN_ADDRESS).call{value: burnWei}("");
            if (!ok) revert TransferFailed();
        }

        emit EpochOptimisticallyChallenged(
            epochId,
            msg.sender,
            counterexampleDigest,
            ep.rollbackAnchorEpochId,
            bountyWei,
            burnWei
        );
    }

    /// @notice Cleanly close a pending epoch that has been vetoed by Chamber 2 Human Expert Guilds.
    function markEpochVetoed(uint256 epochId) external {
        LineageEpoch storage ep = _epochs[epochId];
        if (ep.epochId == 0) revert EpochNotFound(epochId);
        if (ep.status != EpochStatus.PendingChallenge) {
            revert InvalidEpochStatus(epochId, ep.status);
        }
        if (!expertGuild.isEpochVetoed(epochId)) revert EpochNotVetoed(epochId);

        ep.status = EpochStatus.VetoedByExperts;

        // Return reward pool to treasury & refund non-malicious proposal bond
        uint256 pool = ep.rewardPoolWei;
        ep.rewardPoolWei = 0;
        treasuryBalanceWei += pool;

        uint256 bond = ep.proposalBondWei;
        ep.proposalBondWei = 0;
        if (bond > 0) {
            claimableProposalBonds[ep.proposer] += bond;
        }

        emit EpochVetoedClosed(epochId, ep.rollbackAnchorEpochId);
    }

    // ============ Finalization & 3-Tranche Shapley Retention Vesting ============

    /// @notice Finalize a candidate epoch after the 48-hour challenge window expires.
    /// @dev Re-enforces Chamber 3 constitution AND blocks if Chamber 2 Expert Guild holds an active safety veto.
    ///      Allocates 3-tranche Shapley retention vesting: 30% Day 0 / 35% Day 7 / 35% Day 30.
    function finalizeEpoch(uint256 epochId) external {
        LineageEpoch storage ep = _epochs[epochId];
        if (ep.epochId == 0) revert EpochNotFound(epochId);
        if (ep.status != EpochStatus.PendingChallenge) {
            revert InvalidEpochStatus(epochId, ep.status);
        }
        if (block.timestamp < ep.challengeDeadline) {
            revert ChallengeWindowActive(uint64(block.timestamp), ep.challengeDeadline);
        }

        // Chamber 3: Unbypassable cryptographic constitution re-check
        _enforceChamber3Constitution(ep.proof);

        // Chamber 2: Human Domain Expert Guild safety veto check
        if (expertGuild.isEpochVetoed(epochId)) {
            revert BlockedByExpertSafetyVeto(epochId);
        }

        // Re-verify none of the included NFTs were slashed during the 48-hour challenge window
        uint256[] storage tokenIds = _epochTokenIds[epochId];
        uint16[] storage shapleyWeights = _epochShapleyBps[epochId];
        uint256 totalShapley;
        for (uint256 i = 0; i < tokenIds.length; ++i) {
            if (!improvementNft.isVerifiedAsset(tokenIds[i])) {
                revert UnverifiedAssetIncluded(tokenIds[i]);
            }
            totalShapley += shapleyWeights[i];
        }
        if (totalShapley == 0) revert InvalidShapleyInputs();

        // Advance immutable lineage DAG
        ep.status = EpochStatus.Finalized;
        ep.finalizedAt = uint64(block.timestamp);
        activeEpochId = epochId;
        activeCheckpointDigest = ep.candidateCheckpointDigest;

        // Return proposal bond to proposer pull-payment balance
        uint256 bond = ep.proposalBondWei;
        ep.proposalBondWei = 0;
        if (bond > 0) {
            claimableProposalBonds[ep.proposer] += bond;
        }

        // Compute exact 3-tranche Shapley vesting allocations (zero marginal Shapley => 0 reward!)
        uint256 pool = ep.rewardPoolWei;
        uint256 allocatedSum;
        for (uint256 i = 0; i < tokenIds.length; ++i) {
            uint256 w = shapleyWeights[i];
            if (w == 0) continue; // Sybil-immune: zero marginal leave-one-out lift earns strictly 0

            address contributor = improvementNft.getAsset(tokenIds[i]).contributor;
            uint256 share = (pool * w) / totalShapley;
            allocatedSum += share;

            uint256 t0 = (share * TRANCHE_MERGE_BPS) / BPS; // 30%
            uint256 t7 = (share * TRANCHE_DAY7_BPS) / BPS; // 35%
            uint256 t30 = share - t0 - t7; // 35% exact remainder

            VestingAllocation storage alloc = vestingAllocations[epochId][contributor];
            alloc.totalRewardWei += share;
            alloc.tranche0Wei += t0;
            alloc.tranche7Wei += t7;
            alloc.tranche30Wei += t30;
        }

        // Return any integer rounding dust to treasury
        if (pool > allocatedSum) {
            treasuryBalanceWei += (pool - allocatedSum);
        }

        emit EpochFinalized(epochId, activeCheckpointDigest, pool, ep.finalizedAt);
    }

    /// @notice Record Day 7 or Day 30 blind retention checkpoint attested by M-of-N ML-DSA-65 verifiers.
    function recordRetentionCheckpoint(
        uint256 epochId,
        uint8 dayMilestone,
        bool passed,
        bytes32 retentionTranscriptDigest,
        bytes[] calldata verifierPublicKeys,
        bytes[] calldata mlDsaSignatures
    ) external {
        LineageEpoch storage ep = _epochs[epochId];
        if (ep.epochId == 0) revert EpochNotFound(epochId);
        if (ep.status != EpochStatus.Finalized) {
            revert InvalidEpochStatus(epochId, ep.status);
        }
        if (retentionTranscriptDigest == bytes32(0)) revert ZeroDigest();

        if (dayMilestone == 7) {
            if (ep.day7Recorded) revert RetentionMilestoneAlreadyRecorded(epochId, 7);
            uint64 earliest = ep.finalizedAt + DAY_7_DELAY;
            if (block.timestamp < earliest) revert RetentionMilestoneTooEarly(uint64(block.timestamp), earliest);
        } else if (dayMilestone == 30) {
            if (ep.day30Recorded) revert RetentionMilestoneAlreadyRecorded(epochId, 30);
            uint64 earliest = ep.finalizedAt + DAY_30_DELAY;
            if (block.timestamp < earliest) revert RetentionMilestoneTooEarly(uint64(block.timestamp), earliest);
        } else {
            revert InvalidRetentionMilestone(dayMilestone);
        }

        bytes32 digest = computeRetentionDigest(epochId, dayMilestone, passed, retentionTranscriptDigest);
        _verifyQuorumSignatures(digest, verifierPublicKeys, mlDsaSignatures);

        if (dayMilestone == 7) {
            ep.day7Recorded = true;
            ep.day7Passed = passed;
        } else {
            ep.day30Recorded = true;
            ep.day30Passed = passed;
        }

        emit RetentionCheckpointRecorded(epochId, dayMilestone, passed, retentionTranscriptDigest);
    }

    /// @notice Compute currently claimable vested reward for `contributor` on finalized `epochId`.
    function claimableVestedReward(uint256 epochId, address contributor) public view returns (uint256) {
        LineageEpoch storage ep = _epochs[epochId];
        if (ep.status != EpochStatus.Finalized) return 0;

        VestingAllocation storage alloc = vestingAllocations[epochId][contributor];
        if (alloc.totalRewardWei == 0) return 0;

        uint256 unlocked = alloc.tranche0Wei; // 30% unlocked immediately at merge
        if (ep.day7Recorded && ep.day7Passed && block.timestamp >= ep.finalizedAt + DAY_7_DELAY) {
            unlocked += alloc.tranche7Wei; // +35% at Day 7 retention pass
        }
        if (ep.day30Recorded && ep.day30Passed && block.timestamp >= ep.finalizedAt + DAY_30_DELAY) {
            unlocked += alloc.tranche30Wei; // +35% at Day 30 retention pass
        }
        return unlocked > alloc.claimedWei ? unlocked - alloc.claimedWei : 0;
    }

    /// @notice Claim all currently unlocked Shapley retention vesting tranches for `epochId`.
    function claimVestedReward(uint256 epochId) external nonReentrant {
        uint256 claimable = claimableVestedReward(epochId, msg.sender);
        if (claimable == 0) revert NothingToClaim();

        vestingAllocations[epochId][msg.sender].claimedWei += claimable;

        (bool ok, ) = payable(msg.sender).call{value: claimable}("");
        if (!ok) revert TransferFailed();

        emit VestedRewardClaimed(epochId, msg.sender, claimable);
    }

    /// @notice Withdraw challenger bounty earned from a successful 48-hour optimistic challenge.
    function claimBounty() external nonReentrant {
        uint256 amount = claimableBounties[msg.sender];
        if (amount == 0) revert NothingToClaim();
        claimableBounties[msg.sender] = 0;

        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();

        emit ChallengerBountyClaimed(msg.sender, amount);
    }

    /// @notice Withdraw refunded epoch proposal bond after clean finalization or expert veto.
    function claimProposalBond() external nonReentrant {
        uint256 amount = claimableProposalBonds[msg.sender];
        if (amount == 0) revert NothingToClaim();
        claimableProposalBonds[msg.sender] = 0;

        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();

        emit ProposalBondClaimed(msg.sender, amount);
    }

    // ============ Read Views ============

    function getEpoch(uint256 epochId) external view returns (LineageEpoch memory) {
        return _epochs[epochId];
    }

    function getEpochTokens(uint256 epochId) external view returns (uint256[] memory, uint16[] memory) {
        return (_epochTokenIds[epochId], _epochShapleyBps[epochId]);
    }
}
