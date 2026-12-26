// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {AIMiningPrecompileLib} from "./IPoAIPrecompiles.sol";

/**
 * @title FaultProofSlasherV1
 * @author Hanzo AI
 * @notice Cryptographic fault-proof slashing and operator `$AI` bond manager for Hanzo Network
 *         (`chainId 36963`).
 * @dev Security & safety invariants:
 *      1. **HIP-1482 Launch Gate**: `slashingEnabled` defaults to `false`. Dry-run cryptographic
 *         verification (`verifyEquivocationProof`, `verifyInvalidComputationProof`) always works,
 *         while state-mutating slashing reverts with `SlashingDisabled()` until governance enables
 *         slashing after E2E finality sign-off.
 *      2. **Cryptographic Faults ONLY**: accepts ONLY `FaultKind.EQUIVOCATION` (two conflicting
 *         ML-DSA-65 signed messages at the exact same `(epoch, height)` verified via `0x0300`) and
 *         `FaultKind.INVALID_COMPUTATION` (operator's ML-DSA-65 signed receipt + quorum of distinct
 *         authorized verifiers' ML-DSA-65 signed refutations verified via `0x0300`).
 *      3. **Liveness Immunity**: structurally impossible to slash on network partition, timeout,
 *         offline downtime, or missed heartbeat — there is no liveness fault kind and no admin
 *         arbitrary-slash function.
 *      4. **Idempotent by `proofId = sha256(...)`**: canonical order-independent `proofId` ensures
 *         a fault proof can never double-slash (including swapped `(A, B)` vs `(B, A)` replay).
 *      5. **Unbond Cooldown**: operators must wait `unbondDelay` before withdrawing bonds so a
 *         fleeing operator cannot evade an in-flight fault proof.
 */
contract FaultProofSlasherV1 {
    // ============ Constants ============

    /// @notice Basis-points denominator (`10_000 = 100%`).
    uint16 public constant BPS_DENOMINATOR = 10_000;

    /// @notice Canonical burn sink for non-bounty slashed stake.
    address public constant BURN_ADDRESS = 0x000000000000000000000000000000000000dEaD;

    /// @notice Minimum unbond delay floor (1 day) to preserve fault-proof challenge window.
    uint64 public constant MIN_UNBOND_DELAY = 1 days;

    /// @notice Maximum challenger bounty share (50% of slashed stake).
    uint16 public constant MAX_CHALLENGER_BOUNTY_BPS = 5000;

    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;

    // ============ Types ============

    /// @notice Exhaustive cryptographic fault kinds. Liveness/partition/timeout faults do not exist.
    enum FaultKind {
        EQUIVOCATION,
        INVALID_COMPUTATION
    }

    /// @notice Staked `$AI` bond and slashing state for a registered operator (`nodeId = sha256(pubkey)[:8]`).
    struct OperatorBond {
        address owner;
        bytes32 pubkeySha256;
        uint256 bondedWei;
        uint256 pendingUnbondWei;
        uint64 unbondReadyAt;
        uint256 totalSlashedWei;
        uint32 faultCount;
        bool slashed;
        bool registered;
    }

    // ============ Storage ============

    /// @notice Active governance authority (Timelock / DAO Safe).
    address public governor;

    /// @notice Pending governor for 2-step ownership transfer.
    address public pendingGovernor;

    /// @notice HIP-1482 Launch Gate: MUST default to `false` until E2E finality sign-off.
    bool public slashingEnabled = false;

    /// @notice Minimum `$AI` bond required to register as a bonded operator.
    uint256 public minBondWei;

    /// @notice Withdrawal cooldown for unbonding (`>= MIN_UNBOND_DELAY`).
    uint64 public unbondDelay;

    /// @notice Slash fraction for `EQUIVOCATION` in bps (default 50%).
    uint16 public equivocationSlashBps = 5000;

    /// @notice Slash fraction for `INVALID_COMPUTATION` in bps (default 25%).
    uint16 public invalidComputationSlashBps = 2500;

    /// @notice Share of slashed stake awarded to the fault-proof submitter in bps (default 20%).
    uint16 public challengerBountyBps = 2000;

    /// @notice Minimum distinct authorized verifier ML-DSA-65 signatures required to prove `INVALID_COMPUTATION`.
    uint256 public refutationQuorum = 2;

    /// @notice Total `$AI` wei burned across all executed slashes.
    uint256 public totalBurnedWei;

    /// @notice Total `$AI` wei currently owed in challenger pull-payment bounties.
    uint256 public totalClaimableBounty;

    /// @notice Operator bond records keyed by `nodeId = bytes8(sha256(pubkey))`.
    mapping(bytes8 => OperatorBond) public bonds;

    /// @notice Authorized verifier ML-DSA-65 keys (`sha256(pubkey) => authorized`) for refutation quorums.
    mapping(bytes32 => bool) public authorizedVerifiers;

    /// @notice Idempotency registry keyed by `proofId = sha256(...)`.
    mapping(bytes32 => bool) public processedProofs;

    /// @notice Pull-payment challenger bounties owed per submitter address.
    mapping(address => uint256) public claimableBounty;

    uint256 private _reentrancyStatus;

    // ============ Events ============

    event GovernorProposed(address indexed currentGovernor, address indexed pendingGovernor);
    event GovernorAccepted(address indexed previousGovernor, address indexed newGovernor);
    event SlashingEnabledUpdated(bool enabled);
    event VerifierKeyUpdated(bytes32 indexed pubkeySha256, bool authorized);
    event RefutationQuorumUpdated(uint256 quorum);
    event SlashConfigUpdated(
        uint256 minBondWei,
        uint64 unbondDelay,
        uint16 equivocationSlashBps,
        uint16 invalidComputationSlashBps,
        uint16 challengerBountyBps
    );
    event OperatorBonded(bytes8 indexed nodeId, address indexed owner, uint256 addedWei, uint256 totalBondedWei);
    event UnbondRequested(bytes8 indexed nodeId, address indexed owner, uint256 amountWei, uint64 readyAt);
    event UnbondWithdrawn(bytes8 indexed nodeId, address indexed owner, uint256 amountWei);
    event OperatorSlashed(
        bytes32 indexed proofId,
        bytes8 indexed nodeId,
        FaultKind indexed kind,
        uint256 slashedWei,
        uint256 bountyWei,
        uint256 burnedWei,
        address challenger
    );
    event BountyWithdrawn(address indexed challenger, address indexed to, uint256 amountWei);

    // ============ Errors ============

    error ZeroAddress();
    error Unauthorized();
    error Reentrancy();
    error SlashingDisabled();
    error InvalidConfig();
    error Underbonded(uint256 provided, uint256 minimum);
    error OperatorAlreadyRegistered(bytes8 nodeId);
    error OperatorNotRegistered(bytes8 nodeId);
    error OperatorPubkeyMismatch(bytes8 nodeId);
    error InvalidMLDSASignature();
    error NotConflictingMessages();
    error InvalidDigest();
    error ProofAlreadyProcessed(bytes32 proofId);
    error InsufficientQuorum(uint256 provided, uint256 required);
    error UnauthorizedVerifier(bytes32 pubkeySha256);
    error VerifiersNotStrictlySorted();
    error InsufficientBond();
    error NothingToWithdraw();
    error UnbondCooldownActive(uint64 readyAt, uint64 currentTime);
    error TransferFailed();

    // ============ Modifiers ============

    modifier onlyGovernor() {
        if (msg.sender != governor) revert Unauthorized();
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyStatus == _LOCKED) revert Reentrancy();
        _reentrancyStatus = _LOCKED;
        _;
        _reentrancyStatus = _UNLOCKED;
    }

    // ============ Constructor ============

    /// @param _governor Governance authority (Timelock / DAO Safe).
    /// @param _minBondWei Minimum `$AI` bond required to register.
    /// @param _unbondDelay Withdrawal cooldown in seconds (`>= MIN_UNBOND_DELAY`).
    constructor(address _governor, uint256 _minBondWei, uint64 _unbondDelay) {
        if (_governor == address(0)) revert ZeroAddress();
        if (_minBondWei == 0 || _unbondDelay < MIN_UNBOND_DELAY) revert InvalidConfig();

        governor = _governor;
        minBondWei = _minBondWei;
        unbondDelay = _unbondDelay;
        _reentrancyStatus = _UNLOCKED;
        // HIP-1482 Launch Gate: slashingEnabled remains `false` at deployment.
    }

    // ============ Operator $AI Bond Staking ============

    /// @notice Register an operator's ML-DSA-65 public key and stake an initial `$AI` bond.
    /// @dev ML-DSA-65 signature covers `"hanzo-bond-v1:" || u64be(chainId) || msg.sender`.
    function registerAndBond(
        bytes calldata pubkey,
        bytes calldata registrationSig
    )
        external
        payable
        returns (bytes8 nodeId)
    {
        if (msg.value < minBondWei) revert Underbonded(msg.value, minBondWei);

        bytes memory message = abi.encodePacked("hanzo-bond-v1:", uint64(block.chainid), msg.sender);
        if (!AIMiningPrecompileLib.verifyMLDSA65(pubkey, message, registrationSig)) {
            revert InvalidMLDSASignature();
        }

        nodeId = AIMiningPrecompileLib.deriveNodeId(pubkey);
        if (bonds[nodeId].registered) revert OperatorAlreadyRegistered(nodeId);

        bonds[nodeId] = OperatorBond({
            owner: msg.sender,
            pubkeySha256: sha256(pubkey),
            bondedWei: msg.value,
            pendingUnbondWei: 0,
            unbondReadyAt: 0,
            totalSlashedWei: 0,
            faultCount: 0,
            slashed: false,
            registered: true
        });

        emit OperatorBonded(nodeId, msg.sender, msg.value, msg.value);
    }

    /// @notice Add `$AI` stake to a registered operator's bond.
    function addBond(bytes8 nodeId) external payable {
        if (msg.value == 0) revert InsufficientBond();
        OperatorBond storage b = bonds[nodeId];
        if (!b.registered) revert OperatorNotRegistered(nodeId);

        b.bondedWei += msg.value;
        if (msg.sender == b.owner && b.pendingUnbondWei > 0) {
            b.pendingUnbondWei = 0;
            b.unbondReadyAt = 0;
        }
        emit OperatorBonded(nodeId, b.owner, msg.value, b.bondedWei);
    }

    /// @notice Initiate withdrawal cooldown for up to `amountWei` of an operator's bond.
    function requestUnbond(bytes8 nodeId, uint256 amountWei) external {
        OperatorBond storage b = bonds[nodeId];
        if (!b.registered) revert OperatorNotRegistered(nodeId);
        if (msg.sender != b.owner) revert Unauthorized();
        if (amountWei == 0 || amountWei > b.bondedWei) revert InsufficientBond();

        uint64 readyAt = uint64(block.timestamp) + unbondDelay;
        b.pendingUnbondWei = amountWei;
        b.unbondReadyAt = readyAt;
        emit UnbondRequested(nodeId, b.owner, amountWei, readyAt);
    }

    /// @notice Withdraw matured unbonded `$AI` (capped at remaining bond if slashed during cooldown).
    function withdrawUnbonded(bytes8 nodeId) external nonReentrant returns (uint256 amountWei) {
        OperatorBond storage b = bonds[nodeId];
        if (!b.registered) revert OperatorNotRegistered(nodeId);
        if (msg.sender != b.owner) revert Unauthorized();
        if (b.pendingUnbondWei == 0) revert NothingToWithdraw();
        if (block.timestamp < b.unbondReadyAt) {
            revert UnbondCooldownActive(b.unbondReadyAt, uint64(block.timestamp));
        }

        amountWei = b.pendingUnbondWei > b.bondedWei ? b.bondedWei : b.pendingUnbondWei;
        b.pendingUnbondWei = 0;
        b.unbondReadyAt = 0;
        if (amountWei == 0) revert NothingToWithdraw();

        b.bondedWei -= amountWei;

        (bool ok,) = payable(b.owner).call{value: amountWei}("");
        if (!ok) revert TransferFailed();
        emit UnbondWithdrawn(nodeId, b.owner, amountWei);
    }

    /// @notice Report whether an operator has been cryptographically slashed.
    function isSlashed(bytes8 nodeId) external view returns (bool) {
        return bonds[nodeId].slashed;
    }

    // ============ Canonical Proof IDs & Signed Message Builders ============

    /// @notice Canonical consensus message signed by an operator at `(epoch, height)`.
    function consensusMessage(uint64 epoch, uint64 height, bytes32 payloadDigest) public view returns (bytes memory) {
        return abi.encodePacked("hanzo-consensus-v1:", uint64(block.chainid), epoch, height, payloadDigest);
    }

    /// @notice Canonical refutation message signed by authorized verifiers for `INVALID_COMPUTATION`.
    function refutationMessage(
        uint64 epoch,
        bytes8 nodeId,
        bytes32 claimedPayloadSha256,
        bytes32 expectedOutputDigest
    )
        public
        view
        returns (bytes memory)
    {
        return abi.encodePacked(
            "hanzo-refutation-v1:", uint64(block.chainid), epoch, nodeId, claimedPayloadSha256, expectedOutputDigest
        );
    }

    /// @notice Order-independent canonical `proofId = sha256(...)` for an equivocation proof.
    /// @dev Sorting `(digestA, digestB)` guarantees swapped submission order maps to the same `proofId`.
    function computeEquivocationProofId(
        bytes8 nodeId,
        uint64 epoch,
        uint64 height,
        bytes32 digestA,
        bytes32 digestB
    )
        public
        view
        returns (bytes32)
    {
        (bytes32 lo, bytes32 hi) = digestA < digestB ? (digestA, digestB) : (digestB, digestA);
        return
            sha256(
                abi.encodePacked("hanzo-fault-equivocation-v1:", uint64(block.chainid), nodeId, epoch, height, lo, hi)
            );
    }

    /// @notice Canonical `proofId = sha256(...)` for an invalid-computation refutation proof.
    function computeInvalidComputationProofId(
        bytes8 nodeId,
        uint64 epoch,
        bytes32 claimedPayloadSha256,
        bytes32 expectedOutputDigest
    )
        public
        view
        returns (bytes32)
    {
        return sha256(
            abi.encodePacked(
                "hanzo-fault-invalid-compute-v1:",
                uint64(block.chainid),
                nodeId,
                epoch,
                claimedPayloadSha256,
                expectedOutputDigest
            )
        );
    }

    // ============ Dry-Run Cryptographic Verification (Works While Slashing Held) ============

    /// @notice Verify an `EQUIVOCATION` fault proof via `0x0300.verifyMLDSA` without mutating state.
    function verifyEquivocationProof(
        bytes calldata pubkey,
        uint64 epoch,
        uint64 height,
        bytes32 digestA,
        bytes calldata sigA,
        bytes32 digestB,
        bytes calldata sigB
    )
        public
        view
        returns (bool valid, bytes8 nodeId, bytes32 proofId)
    {
        if (digestA == digestB || digestA == bytes32(0) || digestB == bytes32(0)) {
            return (false, bytes8(0), bytes32(0));
        }

        nodeId = AIMiningPrecompileLib.deriveNodeId(pubkey);
        OperatorBond storage b = bonds[nodeId];
        if (!b.registered || sha256(pubkey) != b.pubkeySha256) {
            return (false, nodeId, bytes32(0));
        }

        proofId = computeEquivocationProofId(nodeId, epoch, height, digestA, digestB);
        if (processedProofs[proofId]) {
            return (false, nodeId, proofId);
        }

        bool okA = AIMiningPrecompileLib.verifyMLDSA65(pubkey, consensusMessage(epoch, height, digestA), sigA);
        bool okB = AIMiningPrecompileLib.verifyMLDSA65(pubkey, consensusMessage(epoch, height, digestB), sigB);
        valid = okA && okB;
    }

    /// @notice Verify an `INVALID_COMPUTATION` fault proof via `0x0300.verifyMLDSA` without mutating state.
    function verifyInvalidComputationProof(
        bytes calldata operatorPubkey,
        uint64 epoch,
        bytes32 claimedPayloadSha256,
        bytes calldata operatorSig,
        bytes32 expectedOutputDigest,
        bytes[] calldata verifierPubkeys,
        bytes[] calldata verifierSigs
    )
        public
        view
        returns (bool valid, bytes8 nodeId, bytes32 proofId)
    {
        if (
            claimedPayloadSha256 == bytes32(0) || expectedOutputDigest == bytes32(0)
                || claimedPayloadSha256 == expectedOutputDigest
        ) {
            return (false, bytes8(0), bytes32(0));
        }
        if (verifierPubkeys.length < refutationQuorum || verifierPubkeys.length != verifierSigs.length) {
            return (false, bytes8(0), bytes32(0));
        }

        nodeId = AIMiningPrecompileLib.deriveNodeId(operatorPubkey);
        OperatorBond storage b = bonds[nodeId];
        if (!b.registered || sha256(operatorPubkey) != b.pubkeySha256) {
            return (false, nodeId, bytes32(0));
        }

        proofId = computeInvalidComputationProofId(nodeId, epoch, claimedPayloadSha256, expectedOutputDigest);
        if (processedProofs[proofId]) {
            return (false, nodeId, proofId);
        }

        // Verify the accused operator actually signed the disputed receipt.
        bytes memory claimMsg = AIMiningPrecompileLib.receiptSigningMessage(claimedPayloadSha256);
        if (!AIMiningPrecompileLib.verifyMLDSA65(operatorPubkey, claimMsg, operatorSig)) {
            return (false, nodeId, proofId);
        }

        // Verify quorum of distinct authorized verifiers (strictly sorted by sha256(pubkey)).
        bytes memory refuteMsg = refutationMessage(epoch, nodeId, claimedPayloadSha256, expectedOutputDigest);
        bytes32 prevHash = bytes32(0);
        for (uint256 i = 0; i < verifierPubkeys.length; ++i) {
            bytes32 vHash = sha256(verifierPubkeys[i]);
            if (i > 0 && vHash <= prevHash) {
                return (false, nodeId, proofId);
            }
            if (!authorizedVerifiers[vHash]) {
                return (false, nodeId, proofId);
            }
            if (!AIMiningPrecompileLib.verifyMLDSA65(verifierPubkeys[i], refuteMsg, verifierSigs[i])) {
                return (false, nodeId, proofId);
            }
            prevHash = vHash;
        }

        valid = true;
    }

    // ============ Cryptographic Slashing Entrypoints (Gated by HIP-1482 Launch Gate) ============

    /// @notice Slash an operator for cryptographic `EQUIVOCATION` (two conflicting ML-DSA-65
    ///         signed messages at the exact same `(epoch, height)`).
    function slashEquivocation(
        bytes calldata pubkey,
        uint64 epoch,
        uint64 height,
        bytes32 digestA,
        bytes calldata sigA,
        bytes32 digestB,
        bytes calldata sigB
    )
        external
        nonReentrant
        returns (bytes32 proofId, uint256 slashedWei)
    {
        if (!slashingEnabled) revert SlashingDisabled();
        if (digestA == bytes32(0) || digestB == bytes32(0)) revert InvalidDigest();
        if (digestA == digestB) revert NotConflictingMessages();

        bytes8 nodeId = AIMiningPrecompileLib.deriveNodeId(pubkey);
        OperatorBond storage b = bonds[nodeId];
        if (!b.registered) revert OperatorNotRegistered(nodeId);
        if (sha256(pubkey) != b.pubkeySha256) revert OperatorPubkeyMismatch(nodeId);

        proofId = computeEquivocationProofId(nodeId, epoch, height, digestA, digestB);
        if (processedProofs[proofId]) revert ProofAlreadyProcessed(proofId);

        if (!AIMiningPrecompileLib.verifyMLDSA65(pubkey, consensusMessage(epoch, height, digestA), sigA)) {
            revert InvalidMLDSASignature();
        }
        if (!AIMiningPrecompileLib.verifyMLDSA65(pubkey, consensusMessage(epoch, height, digestB), sigB)) {
            revert InvalidMLDSASignature();
        }

        processedProofs[proofId] = true;
        slashedWei = _executeSlash(nodeId, proofId, FaultKind.EQUIVOCATION, equivocationSlashBps, msg.sender);
    }

    /// @notice Slash an operator for cryptographic `INVALID_COMPUTATION` proven by the operator's
    ///         own ML-DSA-65 receipt signature plus a quorum of distinct authorized verifier refutations.
    function slashInvalidComputation(
        bytes calldata operatorPubkey,
        uint64 epoch,
        bytes32 claimedPayloadSha256,
        bytes calldata operatorSig,
        bytes32 expectedOutputDigest,
        bytes[] calldata verifierPubkeys,
        bytes[] calldata verifierSigs
    )
        external
        nonReentrant
        returns (bytes32 proofId, uint256 slashedWei)
    {
        if (!slashingEnabled) revert SlashingDisabled();
        if (
            claimedPayloadSha256 == bytes32(0) || expectedOutputDigest == bytes32(0)
                || claimedPayloadSha256 == expectedOutputDigest
        ) {
            revert InvalidDigest();
        }
        if (verifierPubkeys.length < refutationQuorum || verifierPubkeys.length != verifierSigs.length) {
            revert InsufficientQuorum(verifierPubkeys.length, refutationQuorum);
        }

        bytes8 nodeId = AIMiningPrecompileLib.deriveNodeId(operatorPubkey);
        OperatorBond storage b = bonds[nodeId];
        if (!b.registered) revert OperatorNotRegistered(nodeId);
        if (sha256(operatorPubkey) != b.pubkeySha256) revert OperatorPubkeyMismatch(nodeId);

        proofId = computeInvalidComputationProofId(nodeId, epoch, claimedPayloadSha256, expectedOutputDigest);
        if (processedProofs[proofId]) revert ProofAlreadyProcessed(proofId);

        // 1. Verify accused operator signed the disputed receipt.
        bytes memory claimMsg = AIMiningPrecompileLib.receiptSigningMessage(claimedPayloadSha256);
        if (!AIMiningPrecompileLib.verifyMLDSA65(operatorPubkey, claimMsg, operatorSig)) {
            revert InvalidMLDSASignature();
        }

        // 2. Verify quorum of distinct authorized verifiers (strictly ascending sha256(pubkey)).
        bytes memory refuteMsg = refutationMessage(epoch, nodeId, claimedPayloadSha256, expectedOutputDigest);
        bytes32 prevHash = bytes32(0);
        for (uint256 i = 0; i < verifierPubkeys.length; ++i) {
            bytes32 vHash = sha256(verifierPubkeys[i]);
            if (i > 0 && vHash <= prevHash) revert VerifiersNotStrictlySorted();
            if (!authorizedVerifiers[vHash]) revert UnauthorizedVerifier(vHash);
            if (!AIMiningPrecompileLib.verifyMLDSA65(verifierPubkeys[i], refuteMsg, verifierSigs[i])) {
                revert InvalidMLDSASignature();
            }
            prevHash = vHash;
        }

        processedProofs[proofId] = true;
        slashedWei =
            _executeSlash(nodeId, proofId, FaultKind.INVALID_COMPUTATION, invalidComputationSlashBps, msg.sender);
    }

    function _executeSlash(
        bytes8 nodeId,
        bytes32 proofId,
        FaultKind kind,
        uint16 slashBps,
        address challenger
    )
        internal
        returns (uint256 slashedWei)
    {
        OperatorBond storage b = bonds[nodeId];
        if (b.bondedWei == 0) revert InsufficientBond();

        slashedWei = (b.bondedWei * uint256(slashBps)) / uint256(BPS_DENOMINATOR);
        if (slashedWei == 0) {
            slashedWei = b.bondedWei;
        }

        b.bondedWei -= slashedWei;
        b.totalSlashedWei += slashedWei;
        b.faultCount += 1;
        b.slashed = true;

        uint256 bountyWei = (slashedWei * uint256(challengerBountyBps)) / uint256(BPS_DENOMINATOR);
        uint256 burnedWei = slashedWei - bountyWei;

        if (bountyWei > 0) {
            claimableBounty[challenger] += bountyWei;
            totalClaimableBounty += bountyWei;
        }
        if (burnedWei > 0) {
            totalBurnedWei += burnedWei;
            (bool ok,) = payable(BURN_ADDRESS).call{value: burnedWei}("");
            if (!ok) revert TransferFailed();
        }

        emit OperatorSlashed(proofId, nodeId, kind, slashedWei, bountyWei, burnedWei, challenger);
    }

    // ============ Pull-Payment Challenger Bounties ============

    function withdrawBounty() external nonReentrant returns (uint256 amountWei) {
        return _withdrawBounty(msg.sender, msg.sender);
    }

    function withdrawBountyTo(address to) external nonReentrant returns (uint256 amountWei) {
        if (to == address(0)) revert ZeroAddress();
        return _withdrawBounty(msg.sender, to);
    }

    function _withdrawBounty(address account, address to) internal returns (uint256 amountWei) {
        amountWei = claimableBounty[account];
        if (amountWei == 0) revert NothingToWithdraw();

        claimableBounty[account] = 0;
        totalClaimableBounty -= amountWei;

        (bool ok,) = payable(to).call{value: amountWei}("");
        if (!ok) revert TransferFailed();
        emit BountyWithdrawn(account, to, amountWei);
    }

    // ============ Governance (Never Can Slash Without Cryptographic Proof) ============

    /// @notice HIP-1482 Launch Gate toggle. Governance enables only after E2E finality sign-off.
    function setSlashingEnabled(bool enabled) external onlyGovernor {
        slashingEnabled = enabled;
        emit SlashingEnabledUpdated(enabled);
    }

    function setVerifierKey(bytes32 pubkeySha256, bool authorized) external onlyGovernor {
        if (pubkeySha256 == bytes32(0)) revert InvalidDigest();
        authorizedVerifiers[pubkeySha256] = authorized;
        emit VerifierKeyUpdated(pubkeySha256, authorized);
    }

    function setRefutationQuorum(uint256 quorum) external onlyGovernor {
        if (quorum == 0) revert InvalidConfig();
        refutationQuorum = quorum;
        emit RefutationQuorumUpdated(quorum);
    }

    function setSlashConfig(
        uint256 _minBondWei,
        uint64 _unbondDelay,
        uint16 _equivocationSlashBps,
        uint16 _invalidComputationSlashBps,
        uint16 _challengerBountyBps
    )
        external
        onlyGovernor
    {
        if (
            _minBondWei == 0 || _unbondDelay < MIN_UNBOND_DELAY || _equivocationSlashBps == 0
                || _equivocationSlashBps > BPS_DENOMINATOR || _invalidComputationSlashBps == 0
                || _invalidComputationSlashBps > BPS_DENOMINATOR || _challengerBountyBps > MAX_CHALLENGER_BOUNTY_BPS
        ) {
            revert InvalidConfig();
        }
        minBondWei = _minBondWei;
        unbondDelay = _unbondDelay;
        equivocationSlashBps = _equivocationSlashBps;
        invalidComputationSlashBps = _invalidComputationSlashBps;
        challengerBountyBps = _challengerBountyBps;
        emit SlashConfigUpdated(
            _minBondWei, _unbondDelay, _equivocationSlashBps, _invalidComputationSlashBps, _challengerBountyBps
        );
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
}
