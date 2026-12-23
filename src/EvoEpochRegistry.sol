// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

/// @notice Minimal read-only interface into canonical Hanzo Mainnet `PouiSettlement`.
interface IPouiSettlement {
    function slashedNodes(bytes32 nodeIdHash) external view returns (bool);
}

/**
 * @title EvoEpochRegistry
 * @author Hanzo AI
 * @notice On-chain global evolution epoch registry and Byzantine-resistant dense-subspace
 *         contribution anchor for Hanzo Evo on Hanzo L1 (chainID 36963).
 * @dev Implements pure post-quantum authentication (native EIP-2718 `0x50` ML-DSA-65/SLH-DSA
 *      `msg.sender` + `pqAttestationHash` transcript commitment; zero classical `ecrecover`),
 *      zero external dependencies, and exact byte-for-byte SHA-256 digest parity with Rust
 *      `hanzoai/node` via EVM precompile `0x02`.
 *
 *      Canonical `computeContributionDigest(SubspaceContribution)` Preimage Layout (exact 1:1
 *      specification for Rust `hanzoai/node`, total length = `241 + nodeId.len()` bytes):
 *        1. `CONTRIBUTION_DOMAIN`   : 35 bytes  ASCII `"hanzo:evo:subspace-contribution:v1\x00"`
 *        2. `nodeId.len()`          :  4 bytes  u32 big-endian (`u32::to_be_bytes`)
 *        3. `nodeId`                :  N bytes  UTF-8/ASCII (`1 <= N <= 128`, `[0-9A-Za-z._-]`)
 *        4. `recipient`             : 20 bytes  raw EVM address bytes (`[u8; 20]`)
 *        5. `parentEpochId`         :  8 bytes  u64 big-endian (`u64::to_be_bytes`)
 *        6. `baseBackboneSha256`    : 32 bytes  raw SHA-256 bytes (`[u8; 32]`)
 *        7. `parentDeltaSha256`     : 32 bytes  raw SHA-256 bytes (`[u8; 32]`)
 *        8. `deltaSha256`           : 32 bytes  raw SHA-256 bytes (`[u8; 32]`)
 *        9. `expertDiffCount`       :  4 bytes  u32 big-endian (`u32::to_be_bytes`)
 *       10. `l2NormMicro`           :  4 bytes  u32 big-endian (`u32::to_be_bytes`)
 *       11. `cosineTrustBps`        :  2 bytes  i16 big-endian two's complement (`i16::to_be_bytes`)
 *       12. `orthoLeakPpm`          :  4 bytes  u32 big-endian (`u32::to_be_bytes`)
 *       13. `verifierReceiptHash`   : 32 bytes  raw SHA-256 bytes (`[u8; 32]`)
 *       14. `pqAttestationHash`     : 32 bytes  raw SHA-256 bytes (`[u8; 32]`)
 *      Digest = `SHA-256(concat(1..14))` via EVM precompile `0x02`.
 */
contract EvoEpochRegistry {
    // ============ Constants ============

    /// @notice Exact domain separation prefix for canonical SHA-256 subspace contribution digests.
    bytes public constant CONTRIBUTION_DOMAIN = "hanzo:evo:subspace-contribution:v1\x00";

    /// @notice Maximum `nodeId` byte length matching `PouiSettlement.MAX_NODE_ID_LEN`.
    uint256 public constant MAX_NODE_ID_LEN = 128;

    /// @notice Maximum allowed orthogonal subspace leak in parts-per-million (`10 ppm = 1e-5`),
    ///         proving private `Delta_project` / `Delta_user` components were stripped.
    uint32 public constant MAX_ORTHO_LEAK_PPM = 10;

    /// @notice Minimum total `hanzo-gate` checks required for epoch certification (12/12).
    uint16 public constant MIN_GATE_SCORE_TOTAL = 12;

    /// @notice Strict upper bound on paired statistical p-value in basis points (`< 500` => `p < 0.05`).
    uint16 public constant MAX_PAIRED_P_VALUE_BPS = 500;

    /// @notice Valid signed cosine similarity basis-point bounds (`[-1.0000, +1.0000]`).
    int16 public constant MIN_COSINE_BPS = -10_000;
    int16 public constant MAX_COSINE_BPS = 10_000;

    // ============ Types ============

    /// @notice Byzantine-robust aggregation method used to produce a certified global epoch delta.
    enum AggregationMethod {
        TrimmedMean,
        Krum,
        TiesRobust
    }

    /// @notice Verified dense-subspace delta contribution submitted by an authorized verifier/aggregator.
    struct SubspaceContribution {
        string nodeId;
        address recipient;
        uint64 parentEpochId;
        bytes32 baseBackboneSha256;
        bytes32 parentDeltaSha256;
        bytes32 deltaSha256;
        uint32 expertDiffCount;
        uint32 l2NormMicro;
        int16 cosineTrustBps;
        uint32 orthoLeakPpm;
        bytes32 verifierReceiptHash;
        bytes32 pqAttestationHash;
    }

    /// @notice Compact on-chain audit record stored per accepted contribution digest.
    struct ContributionRecord {
        bytes32 nodeIdHash;
        address recipient;
        uint64 parentEpochId;
        bytes32 deltaSha256;
        uint32 l2NormMicro;
        int16 cosineTrustBps;
        uint32 orthoLeakPpm;
        bytes32 verifierReceiptHash;
        bytes32 pqAttestationHash;
        uint64 submittedAt;
    }

    /// @notice Certified global model evolution epoch anchored on Hanzo L1.
    struct GlobalEpoch {
        uint64 epochId;
        uint64 parentEpochId;
        bytes32 baseBackboneSha256;
        bytes32 tensorBasisSha256;
        bytes32 parentDeltaSha256;
        bytes32 deltaSha256;
        bytes32 pouiReceiptRoot;
        uint32 contributorCount;
        uint16 gateScorePassed;
        uint16 gateScoreTotal;
        uint16 pairedPValueBps;
        uint32 maxOrthoLeakPpm;
        AggregationMethod aggregationMethod;
        bytes32 pqAttestationHash;
        uint64 certifiedAt;
        bool active;
    }

    /// @notice Input payload for `certifyEpoch`.
    struct EpochCertification {
        uint64 parentEpochId;
        bytes32 baseBackboneSha256;
        bytes32 tensorBasisSha256;
        bytes32 parentDeltaSha256;
        bytes32 deltaSha256;
        bytes32 pouiReceiptRoot;
        uint32 contributorCount;
        uint16 gateScorePassed;
        uint16 gateScoreTotal;
        uint16 pairedPValueBps;
        uint32 maxOrthoLeakPpm;
        AggregationMethod aggregationMethod;
        bytes32 pqAttestationHash;
    }

    // ============ Storage ============

    /// @notice Canonical Hanzo Mainnet `PouiSettlement` contract (`address(0)` allowed in isolated unit tests).
    address public immutable pouiSettlement;

    /// @notice `$SI` governance token reference on Hanzo L1 (HIP-1480).
    address public immutable siToken;

    /// @notice Active `$SI` governance authority (Timelock / Governor / DAO Safe).
    address public governor;

    /// @notice Pending governor for 2-step ownership transfer.
    address public pendingGovernor;

    /// @notice Emergency pause flag for new contributions and epoch certifications (never blocks `rollbackEpoch`).
    bool public paused;

    /// @notice Governed SHA-256 anchor of the frozen 16.875 GiB routed-expert backbone.
    bytes32 public activeBaseBackbone;

    /// @notice Governed SHA-256 anchor of the canonical 57-tensor L24..35 dense subspace basis.
    bytes32 public activeTensorBasis;

    /// @notice Maximum permitted L2 norm (in micro-units, `1_000_000 = 1.0`) for a single contribution.
    uint32 public maxL2NormMicro;

    /// @notice Minimum permitted signed cosine trust score in basis points (Byzantine/sign-flip filter).
    int16 public minCosineTrustBps;

    /// @notice Currently active certified epoch ID (can be rolled back safely by governor).
    uint64 public activeEpochId;

    /// @notice Highest certified epoch ID ever recorded (monotonically increasing; preserves audit history).
    uint64 public latestEpochId;

    /// @notice Total number of accepted subspace contributions.
    uint256 public totalContributions;

    /// @notice Total number of governance rollbacks executed.
    uint256 public totalRollbacks;

    /// @notice Authorized verifiers / aggregators (PQ-authenticated `msg.sender`).
    mapping(address => bool) public authorizedVerifiers;

    /// @notice Replay-protection set of recorded canonical SHA-256 contribution digests.
    mapping(bytes32 => bool) public recordedContributions;

    /// @notice Compact audit record per canonical SHA-256 contribution digest.
    mapping(bytes32 => ContributionRecord) public contributions;

    /// @notice Number of accepted contributions anchored against a given `parentEpochId`.
    mapping(uint64 => uint256) public epochContributionCount;

    /// @notice Cumulative accepted contributions per node (`keccak256(bytes(nodeId))`).
    mapping(bytes32 => uint256) public nodeContributionCount;

    /// @notice Immutable epoch history keyed by `epochId` (`0` = genesis base backbone).
    mapping(uint64 => GlobalEpoch) public epochs;

    // ============ Events ============

    event GovernorProposed(address indexed currentGovernor, address indexed pendingGovernor);
    event GovernorAccepted(address indexed previousGovernor, address indexed newGovernor);
    event VerifierUpdated(address indexed verifier, bool authorized);
    event PausedUpdated(bool paused);
    event BackboneAnchored(bytes32 indexed baseBackboneSha256, bytes32 indexed tensorBasisSha256);
    event TrustThresholdsUpdated(uint32 maxL2NormMicro, int16 minCosineTrustBps);
    event ContributionSubmitted(
        bytes32 indexed contributionDigest,
        bytes32 indexed nodeIdHash,
        address indexed recipient,
        uint64 parentEpochId,
        bytes32 deltaSha256,
        uint32 l2NormMicro,
        int16 cosineTrustBps,
        uint32 orthoLeakPpm,
        bytes32 verifierReceiptHash,
        bytes32 pqAttestationHash
    );
    event EpochCertified(
        uint64 indexed epochId,
        uint64 indexed parentEpochId,
        bytes32 indexed deltaSha256,
        bytes32 pouiReceiptRoot,
        uint32 contributorCount,
        uint16 gateScorePassed,
        uint16 gateScoreTotal,
        uint16 pairedPValueBps,
        uint32 maxOrthoLeakPpm,
        AggregationMethod aggregationMethod,
        bytes32 pqAttestationHash
    );
    event EpochRolledBack(
        uint64 indexed previousEpochId, uint64 indexed targetEpochId, bytes32 indexed targetDeltaSha256, address actor
    );

    // ============ Errors ============

    error ZeroAddress();
    error Unauthorized();
    error ContractPaused();
    error InvalidNodeId();
    error ZeroDigest();
    error InvalidThreshold();
    error InvalidBackboneAnchors();
    error BackboneNotAnchored();
    error ExpertMutationForbidden(uint32 expertDiffCount);
    error OrthoLeakExceeded(uint32 actualPpm, uint32 maxPpm);
    error InvalidL2Norm(uint32 actualMicro, uint32 maxMicro);
    error CosineTrustTooLow(int16 actualBps, int16 minBps);
    error InvalidCosineTrust(int16 actualBps);
    error BackboneMismatch(bytes32 expected, bytes32 actual);
    error TensorBasisMismatch(bytes32 expected, bytes32 actual);
    error ParentEpochMismatch(uint64 expected, uint64 actual);
    error ParentDeltaMismatch(bytes32 expected, bytes32 actual);
    error NodeIsSlashed(bytes32 nodeIdHash);
    error DigestMismatch(bytes32 expected, bytes32 computed);
    error ContributionAlreadyRecorded(bytes32 contributionDigest);
    error ZeroContributors();
    error GateCheckFailed(uint16 passed, uint16 total);
    error StatisticalSignificanceFailed(uint16 pairedPValueBps, uint16 maxExclusiveBps);
    error EpochNotFound(uint64 targetEpochId, uint64 latestEpochId);
    error AlreadyActiveEpoch(uint64 epochId);

    // ============ Modifiers ============

    modifier onlyGovernor() {
        if (msg.sender != governor) revert Unauthorized();
        _;
    }

    modifier onlyVerifier() {
        if (!authorizedVerifiers[msg.sender]) revert Unauthorized();
        _;
    }

    modifier onlyGovernorOrVerifier() {
        if (msg.sender != governor && !authorizedVerifiers[msg.sender]) revert Unauthorized();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert ContractPaused();
        _;
    }

    // ============ Constructor ============

    /// @param _pouiSettlement Canonical Hanzo Mainnet `PouiSettlement` address (`address(0)` allowed in unit tests).
    /// @param _siToken `$SI` governance token address on Hanzo L1 (`address(0)` allowed in unit tests).
    /// @param _governor `$SI` Timelock / Governor / DAO Safe authority.
    /// @param _initialVerifier Initial authorized verifier/aggregator (`address(0)` allowed if added later).
    /// @param _baseBackboneSha256 SHA-256 of the frozen 16.875 GiB routed-expert backbone (`bytes32(0)` allowed if anchored post-deploy).
    /// @param _tensorBasisSha256 SHA-256 of the canonical 57-tensor L24..35 dense subspace (`bytes32(0)` allowed if anchored post-deploy).
    /// @param _maxL2NormMicro Maximum L2 norm in micro-units (must be `> 0`).
    /// @param _minCosineTrustBps Minimum signed cosine trust in bps (`-10_000..=10_000`).
    constructor(
        address _pouiSettlement,
        address _siToken,
        address _governor,
        address _initialVerifier,
        bytes32 _baseBackboneSha256,
        bytes32 _tensorBasisSha256,
        uint32 _maxL2NormMicro,
        int16 _minCosineTrustBps
    ) {
        if (_governor == address(0)) revert ZeroAddress();
        if (_maxL2NormMicro == 0) revert InvalidThreshold();
        if (_minCosineTrustBps < MIN_COSINE_BPS || _minCosineTrustBps > MAX_COSINE_BPS) {
            revert InvalidThreshold();
        }
        if ((_baseBackboneSha256 == bytes32(0)) != (_tensorBasisSha256 == bytes32(0))) {
            revert InvalidBackboneAnchors();
        }

        pouiSettlement = _pouiSettlement;
        siToken = _siToken;
        governor = _governor;
        activeBaseBackbone = _baseBackboneSha256;
        activeTensorBasis = _tensorBasisSha256;
        maxL2NormMicro = _maxL2NormMicro;
        minCosineTrustBps = _minCosineTrustBps;

        epochs[0] = GlobalEpoch({
            epochId: 0,
            parentEpochId: 0,
            baseBackboneSha256: _baseBackboneSha256,
            tensorBasisSha256: _tensorBasisSha256,
            parentDeltaSha256: bytes32(0),
            deltaSha256: bytes32(0),
            pouiReceiptRoot: bytes32(0),
            contributorCount: 0,
            gateScorePassed: 0,
            gateScoreTotal: 0,
            pairedPValueBps: 0,
            maxOrthoLeakPpm: 0,
            aggregationMethod: AggregationMethod.TrimmedMean,
            pqAttestationHash: bytes32(0),
            certifiedAt: uint64(block.timestamp),
            active: true
        });

        if (_initialVerifier != address(0)) {
            authorizedVerifiers[_initialVerifier] = true;
            emit VerifierUpdated(_initialVerifier, true);
        }
        if (_baseBackboneSha256 != bytes32(0)) {
            emit BackboneAnchored(_baseBackboneSha256, _tensorBasisSha256);
        }
        emit TrustThresholdsUpdated(_maxL2NormMicro, _minCosineTrustBps);
    }

    // ============ Canonical SHA-256 Digest ============

    /// @notice Compute the canonical SHA-256 digest of a `SubspaceContribution` via EVM precompile `0x02`.
    /// @dev Exact byte layout (241 + `bytes(c.nodeId).length` bytes):
    ///      `CONTRIBUTION_DOMAIN (35B) || uint32 BE len(nodeId) || nodeId || recipient (20B) ||
    ///       parentEpochId (8B BE) || baseBackboneSha256 (32B) || parentDeltaSha256 (32B) ||
    ///       deltaSha256 (32B) || expertDiffCount (4B BE) || l2NormMicro (4B BE) ||
    ///       cosineTrustBps (2B BE two's complement) || orthoLeakPpm (4B BE) ||
    ///       verifierReceiptHash (32B) || pqAttestationHash (32B)`.
    function computeContributionDigest(SubspaceContribution calldata c) public pure returns (bytes32) {
        bytes memory head = abi.encodePacked(
            CONTRIBUTION_DOMAIN,
            uint32(bytes(c.nodeId).length),
            bytes(c.nodeId),
            c.recipient,
            c.parentEpochId,
            c.baseBackboneSha256,
            c.parentDeltaSha256
        );
        bytes memory tail = abi.encodePacked(
            c.deltaSha256,
            c.expertDiffCount,
            c.l2NormMicro,
            c.cosineTrustBps,
            c.orthoLeakPpm,
            c.verifierReceiptHash,
            c.pqAttestationHash
        );
        return sha256(abi.encodePacked(head, tail));
    }

    // ============ Fail-Closed Subspace Contributions ============

    /// @notice Verify and anchor a dense-subspace delta contribution against the currently active epoch.
    /// @param c Subspace contribution payload.
    /// @param expectedDigest Optional caller-supplied canonical SHA-256 digest (`bytes32(0)` skips check).
    /// @return digest Canonical SHA-256 contribution digest.
    function submitContribution(
        SubspaceContribution calldata c,
        bytes32 expectedDigest
    )
        external
        onlyVerifier
        whenNotPaused
        returns (bytes32 digest)
    {
        if (activeBaseBackbone == bytes32(0) || activeTensorBasis == bytes32(0)) {
            revert BackboneNotAnchored();
        }
        if (c.recipient == address(0)) revert ZeroAddress();
        if (!_isValidNodeId(bytes(c.nodeId))) revert InvalidNodeId();
        if (c.expertDiffCount != 0) revert ExpertMutationForbidden(c.expertDiffCount);
        if (c.orthoLeakPpm > MAX_ORTHO_LEAK_PPM) {
            revert OrthoLeakExceeded(c.orthoLeakPpm, MAX_ORTHO_LEAK_PPM);
        }
        if (c.l2NormMicro == 0 || c.l2NormMicro > maxL2NormMicro) {
            revert InvalidL2Norm(c.l2NormMicro, maxL2NormMicro);
        }
        if (c.cosineTrustBps < MIN_COSINE_BPS || c.cosineTrustBps > MAX_COSINE_BPS) {
            revert InvalidCosineTrust(c.cosineTrustBps);
        }
        if (c.cosineTrustBps < minCosineTrustBps) {
            revert CosineTrustTooLow(c.cosineTrustBps, minCosineTrustBps);
        }
        if (c.baseBackboneSha256 != activeBaseBackbone) {
            revert BackboneMismatch(activeBaseBackbone, c.baseBackboneSha256);
        }
        if (c.parentEpochId != activeEpochId) {
            revert ParentEpochMismatch(activeEpochId, c.parentEpochId);
        }
        bytes32 activeDelta = epochs[activeEpochId].deltaSha256;
        if (c.parentDeltaSha256 != activeDelta) {
            revert ParentDeltaMismatch(activeDelta, c.parentDeltaSha256);
        }
        if (c.deltaSha256 == bytes32(0) || c.verifierReceiptHash == bytes32(0)) {
            revert ZeroDigest();
        }

        bytes32 nodeKey = keccak256(bytes(c.nodeId));
        if (pouiSettlement != address(0) && IPouiSettlement(pouiSettlement).slashedNodes(nodeKey)) {
            revert NodeIsSlashed(nodeKey);
        }

        digest = computeContributionDigest(c);
        if (expectedDigest != bytes32(0) && digest != expectedDigest) {
            revert DigestMismatch(expectedDigest, digest);
        }
        if (recordedContributions[digest]) {
            revert ContributionAlreadyRecorded(digest);
        }

        recordedContributions[digest] = true;
        contributions[digest] = ContributionRecord({
            nodeIdHash: nodeKey,
            recipient: c.recipient,
            parentEpochId: c.parentEpochId,
            deltaSha256: c.deltaSha256,
            l2NormMicro: c.l2NormMicro,
            cosineTrustBps: c.cosineTrustBps,
            orthoLeakPpm: c.orthoLeakPpm,
            verifierReceiptHash: c.verifierReceiptHash,
            pqAttestationHash: c.pqAttestationHash,
            submittedAt: uint64(block.timestamp)
        });
        epochContributionCount[activeEpochId] += 1;
        nodeContributionCount[nodeKey] += 1;
        totalContributions += 1;

        emit ContributionSubmitted(
            digest,
            nodeKey,
            c.recipient,
            c.parentEpochId,
            c.deltaSha256,
            c.l2NormMicro,
            c.cosineTrustBps,
            c.orthoLeakPpm,
            c.verifierReceiptHash,
            c.pqAttestationHash
        );
    }

    // ============ Fail-Closed Epoch Certification & Instant Rollback ============

    /// @notice Certify a new global evolution epoch after passing 12/12 `hanzo-gate`, `p < 0.05`,
    ///         and `<= 10 ppm` orthogonal leak checks.
    /// @param p Certification payload linking strictly to the currently active epoch and delta.
    /// @return newEpochId Newly assigned monotonically increasing global epoch ID.
    function certifyEpoch(EpochCertification calldata p)
        external
        onlyGovernorOrVerifier
        whenNotPaused
        returns (uint64 newEpochId)
    {
        if (activeBaseBackbone == bytes32(0) || activeTensorBasis == bytes32(0)) {
            revert BackboneNotAnchored();
        }
        if (p.baseBackboneSha256 != activeBaseBackbone) {
            revert BackboneMismatch(activeBaseBackbone, p.baseBackboneSha256);
        }
        if (p.tensorBasisSha256 != activeTensorBasis) {
            revert TensorBasisMismatch(activeTensorBasis, p.tensorBasisSha256);
        }
        if (p.parentEpochId != activeEpochId) {
            revert ParentEpochMismatch(activeEpochId, p.parentEpochId);
        }
        bytes32 activeDelta = epochs[activeEpochId].deltaSha256;
        if (p.parentDeltaSha256 != activeDelta) {
            revert ParentDeltaMismatch(activeDelta, p.parentDeltaSha256);
        }
        if (p.deltaSha256 == bytes32(0) || p.pouiReceiptRoot == bytes32(0)) {
            revert ZeroDigest();
        }
        if (p.contributorCount == 0) {
            revert ZeroContributors();
        }
        if (p.gateScoreTotal < MIN_GATE_SCORE_TOTAL || p.gateScorePassed != p.gateScoreTotal) {
            revert GateCheckFailed(p.gateScorePassed, p.gateScoreTotal);
        }
        if (p.pairedPValueBps >= MAX_PAIRED_P_VALUE_BPS) {
            revert StatisticalSignificanceFailed(p.pairedPValueBps, MAX_PAIRED_P_VALUE_BPS);
        }
        if (p.maxOrthoLeakPpm > MAX_ORTHO_LEAK_PPM) {
            revert OrthoLeakExceeded(p.maxOrthoLeakPpm, MAX_ORTHO_LEAK_PPM);
        }

        uint64 prevActive = activeEpochId;
        epochs[prevActive].active = false;

        newEpochId = latestEpochId + 1;
        latestEpochId = newEpochId;
        activeEpochId = newEpochId;

        epochs[newEpochId] = GlobalEpoch({
            epochId: newEpochId,
            parentEpochId: p.parentEpochId,
            baseBackboneSha256: p.baseBackboneSha256,
            tensorBasisSha256: p.tensorBasisSha256,
            parentDeltaSha256: p.parentDeltaSha256,
            deltaSha256: p.deltaSha256,
            pouiReceiptRoot: p.pouiReceiptRoot,
            contributorCount: p.contributorCount,
            gateScorePassed: p.gateScorePassed,
            gateScoreTotal: p.gateScoreTotal,
            pairedPValueBps: p.pairedPValueBps,
            maxOrthoLeakPpm: p.maxOrthoLeakPpm,
            aggregationMethod: p.aggregationMethod,
            pqAttestationHash: p.pqAttestationHash,
            certifiedAt: uint64(block.timestamp),
            active: true
        });

        emit EpochCertified(
            newEpochId,
            p.parentEpochId,
            p.deltaSha256,
            p.pouiReceiptRoot,
            p.contributorCount,
            p.gateScorePassed,
            p.gateScoreTotal,
            p.pairedPValueBps,
            p.maxOrthoLeakPpm,
            p.aggregationMethod,
            p.pqAttestationHash
        );
    }

    /// @notice Instantly switch `activeEpochId` back to any previously certified epoch (`0..=latestEpochId`),
    ///         preserving all epoch audit history immutably. Always enabled even when paused.
    /// @param targetEpochId Previously certified epoch ID to restore as active.
    function rollbackEpoch(uint64 targetEpochId) external onlyGovernor {
        if (targetEpochId > latestEpochId) {
            revert EpochNotFound(targetEpochId, latestEpochId);
        }
        if (targetEpochId == activeEpochId) {
            revert AlreadyActiveEpoch(targetEpochId);
        }

        uint64 previousEpochId = activeEpochId;
        epochs[previousEpochId].active = false;
        epochs[targetEpochId].active = true;
        activeEpochId = targetEpochId;
        totalRollbacks += 1;

        emit EpochRolledBack(previousEpochId, targetEpochId, epochs[targetEpochId].deltaSha256, msg.sender);
    }

    // ============ Views ============

    /// @notice Return full `GlobalEpoch` metadata for any `epochId <= latestEpochId`.
    function getEpoch(uint64 epochId) external view returns (GlobalEpoch memory) {
        if (epochId > latestEpochId) revert EpochNotFound(epochId, latestEpochId);
        return epochs[epochId];
    }

    /// @notice Return the currently active `GlobalEpoch`.
    function getActiveEpoch() external view returns (GlobalEpoch memory) {
        return epochs[activeEpochId];
    }

    /// @notice Query whether a node is slashed on the linked `PouiSettlement` contract.
    function isNodeSlashed(string calldata nodeId) external view returns (bool) {
        if (pouiSettlement == address(0)) return false;
        return IPouiSettlement(pouiSettlement).slashedNodes(keccak256(bytes(nodeId)));
    }

    // ============ $SI Governance ============

    function setVerifier(address verifier, bool authorized) external onlyGovernor {
        if (verifier == address(0)) revert ZeroAddress();
        authorizedVerifiers[verifier] = authorized;
        emit VerifierUpdated(verifier, authorized);
    }

    function setBackboneAnchors(bytes32 _baseBackboneSha256, bytes32 _tensorBasisSha256) external onlyGovernor {
        if (_baseBackboneSha256 == bytes32(0) || _tensorBasisSha256 == bytes32(0)) {
            revert InvalidBackboneAnchors();
        }
        activeBaseBackbone = _baseBackboneSha256;
        activeTensorBasis = _tensorBasisSha256;
        if (latestEpochId == 0) {
            epochs[0].baseBackboneSha256 = _baseBackboneSha256;
            epochs[0].tensorBasisSha256 = _tensorBasisSha256;
        }
        emit BackboneAnchored(_baseBackboneSha256, _tensorBasisSha256);
    }

    function setTrustThresholds(uint32 _maxL2NormMicro, int16 _minCosineTrustBps) external onlyGovernor {
        if (_maxL2NormMicro == 0) revert InvalidThreshold();
        if (_minCosineTrustBps < MIN_COSINE_BPS || _minCosineTrustBps > MAX_COSINE_BPS) {
            revert InvalidThreshold();
        }
        maxL2NormMicro = _maxL2NormMicro;
        minCosineTrustBps = _minCosineTrustBps;
        emit TrustThresholdsUpdated(_maxL2NormMicro, _minCosineTrustBps);
    }

    function setPaused(bool _paused) external onlyGovernor {
        paused = _paused;
        emit PausedUpdated(_paused);
    }

    function proposeGovernor(address newGovernor) external onlyGovernor {
        if (newGovernor == address(0)) revert ZeroAddress();
        pendingGovernor = newGovernor;
        emit GovernorProposed(governor, newGovernor);
    }

    function acceptGovernor() external {
        if (msg.sender != pendingGovernor) revert Unauthorized();
        address prev = governor;
        governor = pendingGovernor;
        pendingGovernor = address(0);
        emit GovernorAccepted(prev, governor);
    }

    // ============ Internal Helpers ============

    function _isValidNodeId(bytes memory b) internal pure returns (bool) {
        uint256 len = b.length;
        if (len == 0 || len > MAX_NODE_ID_LEN) return false;
        for (uint256 i = 0; i < len; ++i) {
            bytes1 c = b[i];
            bool ok = (c >= "0" && c <= "9") || (c >= "A" && c <= "Z") || (c >= "a" && c <= "z") || c == "-" || c == "_"
                || c == ".";
            if (!ok) return false;
        }
        return true;
    }
}
