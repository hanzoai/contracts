// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/// @title PoAIMerkleDistributorV1
/// @author Hanzo AI
/// @notice Fair-mined Proof-of-AI (PoAI) public reward settlement contract for Hanzo Mainnet (chainId 36963).
/// @dev Enforces strict pool separation and dispute-windowed Merkle settlement:
///      1. **Strict Pool Separation**: Holds ONLY the Fair-Mined Public PoAI Pool (45% of 2T = 900B AI;
///         Era 0 halving cap = 450B AI). Zero commingling with Hanzo Industries, Inc.'s 5% Company Safe
///         or Zoo Labs Foundation Inc / DAO Safe. Supports native `$AI` (`REWARD_TOKEN == address(0)`,
///         canonical for Hanzo Mainnet 36963) or an explicit ERC-20 (`WAI` / wrapped AI) fixed immutably
///         at deployment.
///      2. **Zero Arbitrary Sweep**: There is NO `sweep()` or admin withdrawal of pool funds. Once funded,
///         `AI` can only exit through valid, finalized Merkle proof `claim()` calls.
///      3. **Epoch Monotonicity & Dispute Window**: Only `proposer` (verifier quorum / relayer) may post
///         epoch Merkle roots with strictly increasing `epochId` (supporting Epoch 0 for the audited
///         `64,353.8 AI` historical public user PoAI replay, cleanly separated from Hanzo Industries'
///         `16,960.2 AI` provider share). Each proposed epoch enters a mandatory `disputeWindow`
///         (default `24 hours`, bounded `[1 hours, 7 days]`, tunable only by `governance` Timelock for
///         future epochs). Before `finalizeAt`, `guardian` or `governance` may cancel a fraudulent epoch
///         via `challengeEpoch()` (even while paused) and release its `totalAmount` reservation back to
///         the remaining pool cap.
///      4. **Byte-Exact Merkle Leaf Formula (for Go `apps/rlvr` & off-chain tree builders)**:
///         ```solidity
///         bytes32 leaf = keccak256(
///             bytes.concat(
///                 keccak256(abi.encode(block.chainid, address(this), epochId, recipient, amount))
///             )
///         );
///         ```
///         - Inner preimage (160 bytes, ABI-encoded five 32-byte big-endian words):
///           `[0:32]   uint256(block.chainid)` (36963 on Hanzo Mainnet)
///           `[32:64]  address(this)` (12 zero bytes || 20-byte contract address)
///           `[64:96]  uint256(epochId)`
///           `[96:128] address(recipient)` (12 zero bytes || 20-byte recipient address)
///           `[128:160] uint256(amount)` (wei, 18 decimals)
///         - Double-hashed (`keccak256(h1)` over 32-byte `h1`) so leaf preimage length (32 bytes) is
///           disjoint from internal sorted-pair node preimage length (64 bytes), preventing second-preimage
///           attacks.
///         - Internal nodes use OpenZeppelin `MerkleProof` sorted-pair Keccak-256:
///           `a < b ? keccak256(a || b) : keccak256(b || a)`.
contract PoAIMerkleDistributorV1 is Pausable, ReentrancyGuard {
    using SafeERC20 for IERC20;

    // -------------------------------------------------------------------------
    // Tokenomics & Safety Constants
    // -------------------------------------------------------------------------

    /// @notice Constitutional Fair-Mined Public PoAI Pool cap: 900,000,000,000 AI (45% of 2T hard cap).
    uint256 public constant POAI_POOL_CAP = 900_000_000_000 ether;

    /// @notice Era 0 halving budget: 450,000,000,000 AI (50% of 900B public PoAI pool).
    uint256 public constant ERA0_HALVING_CAP = 450_000_000_000 ether;

    /// @notice Audited historical public user PoAI replay allocation (Epoch 0): 64,353.8 AI.
    ///         Cleanly separated from Hanzo Industries, Inc.'s 16,960.2 AI mined provider share.
    uint256 public constant HISTORICAL_USER_REPLAY_WEI = 64_353_800_000_000_000_000_000;

    /// @notice Default dispute window before an epoch finalizes for claims.
    uint64 public constant DEFAULT_DISPUTE_WINDOW = 24 hours;

    /// @notice Minimum allowable dispute window (governance bound).
    uint64 public constant MIN_DISPUTE_WINDOW = 1 hours;

    /// @notice Maximum allowable dispute window (governance bound).
    uint64 public constant MAX_DISPUTE_WINDOW = 7 days;

    /// @notice Maximum allowable forward jump in `epochId` per proposal (prevents `type(uint256).max` bricking DoS).
    uint256 public constant MAX_EPOCH_GAP = 1000;

    // -------------------------------------------------------------------------
    // Types
    // -------------------------------------------------------------------------

    enum EpochStatus {
        NONE,
        PROPOSED,
        CANCELLED
    }

    struct Epoch {
        bytes32 merkleRoot;
        bytes32 scienceLedgerHash;
        uint256 totalAmount;
        uint64 proposedAt;
        uint64 finalizeAt;
        EpochStatus status;
    }

    // -------------------------------------------------------------------------
    // Immutables
    // -------------------------------------------------------------------------

    /// @notice Settlement asset: `address(0)` for native `$AI` coin (Hanzo Mainnet 36963 standard),
    ///         or an ERC-20 token address (e.g. `WAI`). Immutable after deployment.
    address public immutable REWARD_TOKEN;

    /// @notice Hard cumulative allocation cap enforced by this contract (<= `POAI_POOL_CAP`).
    uint256 public immutable TOTAL_POOL_CAP;

    // -------------------------------------------------------------------------
    // Governance & Role State
    // -------------------------------------------------------------------------

    /// @notice Hanzo DAO Timelock authority (updates parameters, roles, and may challenge/pause).
    address public governance;

    /// @notice Pending governance address for 2-step transfer.
    address public pendingGovernance;

    /// @notice Authorized verifier quorum / relayer allowed to post epoch Merkle roots.
    address public proposer;

    /// @notice Emergency guardian allowed to pause and challenge unfinalized epochs (cannot unpause).
    address public guardian;

    // -------------------------------------------------------------------------
    // Emission & Dispute Configuration
    // -------------------------------------------------------------------------

    /// @notice Maximum `AI` emission allowed in a single proposed epoch.
    uint256 public maxEpochEmission;

    /// @notice Challenge window applied to newly proposed epochs (`[1 hours, 7 days]`).
    uint64 public disputeWindow;

    // -------------------------------------------------------------------------
    // Epoch & Claim Accounting
    // -------------------------------------------------------------------------

    /// @notice True once at least one epoch (including Epoch 0) has been proposed.
    bool public hasProposedEpoch;

    /// @notice Highest `epochId` proposed so far (strictly monotonic).
    uint256 public latestEpochId;

    /// @notice Cumulative `AI` reserved across all non-cancelled epochs (never exceeds `TOTAL_POOL_CAP`).
    uint256 public totalAllocated;

    /// @notice Cumulative `AI` claimed across all finalized epochs.
    uint256 public totalClaimed;

    /// @notice Epoch metadata keyed by `epochId`.
    mapping(uint256 epochId => Epoch) public epochs;

    /// @notice Per-epoch single-claim bitmap keyed by `(epochId, recipient)`.
    mapping(uint256 epochId => mapping(address recipient => bool)) public claimed;

    /// @notice Total `AI` claimed so far under `epochId` (never exceeds `epochs[epochId].totalAmount`).
    mapping(uint256 epochId => uint256) public epochClaimed;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event PoolFunded(address indexed funder, uint256 amount);
    event EpochProposed(
        uint256 indexed epochId,
        bytes32 indexed merkleRoot,
        bytes32 indexed scienceLedgerHash,
        uint256 totalAmount,
        uint64 proposedAt,
        uint64 finalizeAt
    );
    event EpochChallenged(uint256 indexed epochId, address indexed challenger, uint256 releasedAmount, string reason);
    event Claimed(uint256 indexed epochId, address indexed recipient, address indexed caller, uint256 amount);
    event DisputeWindowUpdated(uint64 previousWindow, uint64 newWindow);
    event MaxEpochEmissionUpdated(uint256 previousMax, uint256 newMax);
    event ProposerUpdated(address indexed previousProposer, address indexed newProposer);
    event GuardianUpdated(address indexed previousGuardian, address indexed newGuardian);
    event GovernanceProposed(address indexed currentGovernance, address indexed pendingGovernance);
    event GovernanceTransferred(address indexed previousGovernance, address indexed newGovernance);

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error ZeroAddress();
    error ZeroAmount();
    error Unauthorized();
    error InvalidRewardToken();
    error InvalidPoolCap(uint256 cap);
    error InvalidMaxEpochEmission(uint256 emission);
    error InvalidDisputeWindow(uint64 window);
    error InvalidMerkleRoot();
    error InvalidScienceLedgerHash();
    error NonMonotonicEpochId(uint256 epochId, uint256 latestEpochId);
    error EpochIdJumpTooLarge(uint256 epochId, uint256 maxAllowedEpochId);
    error EpochAlreadyExists(uint256 epochId);
    error EpochNotFound(uint256 epochId);
    error EpochCancelled(uint256 epochId);
    error EpochAlreadyCancelled(uint256 epochId);
    error EpochNotFinalized(uint256 epochId, uint64 finalizeAt);
    error DisputeWindowClosed(uint256 epochId, uint64 finalizeAt);
    error EpochEmissionExceeded(uint256 requested, uint256 maxAllowed);
    error PoolCapExceeded(uint256 projected, uint256 cap);
    error EpochCapExceeded(uint256 projected, uint256 epochTotal);
    error AlreadyClaimed(uint256 epochId, address recipient);
    error InvalidMerkleProof();
    error InsufficientPoolBalance(uint256 required, uint256 available);
    error NativeNotAccepted();
    error ERC20NotConfigured();
    error FeeOnTransferNotSupported();
    error NativeTransferFailed();

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    modifier onlyProposer() {
        if (msg.sender != proposer) revert Unauthorized();
        _;
    }

    modifier onlyGuardianOrGovernance() {
        if (msg.sender != guardian && msg.sender != governance) revert Unauthorized();
        _;
    }

    // -------------------------------------------------------------------------
    // Construction
    // -------------------------------------------------------------------------

    /// @param rewardToken_ `address(0)` for native `$AI` coin, or ERC-20 token contract address (e.g. `WAI`).
    /// @param governance_ Hanzo DAO Timelock address.
    /// @param proposer_ Authorized epoch proposer (verifier quorum / relayer).
    /// @param guardian_ Emergency guardian allowed to pause/unpause and challenge unfinalized epochs.
    /// @param totalPoolCap_ Cumulative pool allocation cap (`> 0` and `<= POAI_POOL_CAP`, e.g. `900B AI` or `450B AI`).
    /// @param maxEpochEmission_ Per-epoch emission ceiling (`> 0` and `<= totalPoolCap_`).
    /// @param disputeWindow_ Dispute window in seconds (`[MIN_DISPUTE_WINDOW, MAX_DISPUTE_WINDOW]`).
    constructor(
        address rewardToken_,
        address governance_,
        address proposer_,
        address guardian_,
        uint256 totalPoolCap_,
        uint256 maxEpochEmission_,
        uint64 disputeWindow_
    )
        payable {
        if (governance_ == address(0) || proposer_ == address(0) || guardian_ == address(0)) {
            revert ZeroAddress();
        }
        if (rewardToken_ != address(0)) {
            if (rewardToken_.code.length == 0) revert InvalidRewardToken();
            if (msg.value != 0) revert NativeNotAccepted();
        }
        if (totalPoolCap_ == 0 || totalPoolCap_ > POAI_POOL_CAP) {
            revert InvalidPoolCap(totalPoolCap_);
        }
        if (maxEpochEmission_ == 0 || maxEpochEmission_ > totalPoolCap_) {
            revert InvalidMaxEpochEmission(maxEpochEmission_);
        }
        if (disputeWindow_ < MIN_DISPUTE_WINDOW || disputeWindow_ > MAX_DISPUTE_WINDOW) {
            revert InvalidDisputeWindow(disputeWindow_);
        }

        REWARD_TOKEN = rewardToken_;
        TOTAL_POOL_CAP = totalPoolCap_;
        governance = governance_;
        proposer = proposer_;
        guardian = guardian_;
        maxEpochEmission = maxEpochEmission_;
        disputeWindow = disputeWindow_;

        if (msg.value != 0) {
            emit PoolFunded(msg.sender, msg.value);
        }
    }

    // -------------------------------------------------------------------------
    // Pool Funding (Strict Public PoAI Pool Inflow Only — Zero Sweep)
    // -------------------------------------------------------------------------

    /// @notice Accepts native `$AI` funding into the Fair-Mined Public PoAI Pool.
    receive() external payable {
        if (REWARD_TOKEN != address(0)) revert NativeNotAccepted();
        if (msg.value != 0) {
            emit PoolFunded(msg.sender, msg.value);
        }
    }

    /// @notice Explicitly funds the native `$AI` pool.
    function fundPool() external payable {
        if (REWARD_TOKEN != address(0)) revert NativeNotAccepted();
        if (msg.value == 0) revert ZeroAmount();
        emit PoolFunded(msg.sender, msg.value);
    }

    /// @notice Explicitly funds the ERC-20 (`WAI`) pool (rejects fee-on-transfer tokens).
    function fundPoolERC20(uint256 amount) external nonReentrant {
        if (REWARD_TOKEN == address(0)) revert ERC20NotConfigured();
        if (amount == 0) revert ZeroAmount();

        IERC20 token = IERC20(REWARD_TOKEN);
        uint256 balBefore = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = token.balanceOf(address(this)) - balBefore;
        if (received != amount) revert FeeOnTransferNotSupported();

        emit PoolFunded(msg.sender, received);
    }

    // -------------------------------------------------------------------------
    // Epoch Lifecycle: Propose -> Dispute Window -> Finalized Claim
    // -------------------------------------------------------------------------

    /// @notice Propose a new PoAI settlement epoch Merkle root.
    /// @dev Enforces strictly monotonic `epochId` (Epoch 0 allowed as first epoch for the historical
    ///      `64,353.8 AI` public user replay), per-epoch emission cap, and cumulative pool cap.
    /// @param epochId Strictly increasing epoch identifier (`0` allowed as initial epoch).
    /// @param merkleRoot Sorted-pair Keccak-256 Merkle root over double-hashed domain-separated leaves.
    /// @param totalAmount Total `AI` (wei) claimable across all leaves in this epoch.
    /// @param scienceLedgerHash Immutable Science / verifier attestation ledger hash for off-chain auditability.
    function proposeEpoch(
        uint256 epochId,
        bytes32 merkleRoot,
        uint256 totalAmount,
        bytes32 scienceLedgerHash
    )
        external
        onlyProposer
        whenNotPaused
    {
        if (hasProposedEpoch) {
            if (epochId <= latestEpochId) {
                revert NonMonotonicEpochId(epochId, latestEpochId);
            }
            uint256 maxAllowedEpochId = latestEpochId + MAX_EPOCH_GAP;
            if (epochId > maxAllowedEpochId) {
                revert EpochIdJumpTooLarge(epochId, maxAllowedEpochId);
            }
        } else if (epochId > MAX_EPOCH_GAP) {
            revert EpochIdJumpTooLarge(epochId, MAX_EPOCH_GAP);
        }
        if (epochs[epochId].status != EpochStatus.NONE) {
            revert EpochAlreadyExists(epochId);
        }
        if (merkleRoot == bytes32(0)) revert InvalidMerkleRoot();
        if (scienceLedgerHash == bytes32(0)) revert InvalidScienceLedgerHash();
        if (totalAmount == 0) revert ZeroAmount();
        if (totalAmount > maxEpochEmission) {
            revert EpochEmissionExceeded(totalAmount, maxEpochEmission);
        }

        uint256 remainingCap = TOTAL_POOL_CAP - totalAllocated;
        if (totalAmount > remainingCap) {
            revert PoolCapExceeded(totalAllocated + totalAmount, TOTAL_POOL_CAP);
        }

        uint64 proposedAt = SafeCast.toUint64(block.timestamp);
        uint64 finalizeAt = SafeCast.toUint64(block.timestamp + uint256(disputeWindow));

        hasProposedEpoch = true;
        latestEpochId = epochId;
        totalAllocated += totalAmount;

        epochs[epochId] = Epoch({
            merkleRoot: merkleRoot,
            scienceLedgerHash: scienceLedgerHash,
            totalAmount: totalAmount,
            proposedAt: proposedAt,
            finalizeAt: finalizeAt,
            status: EpochStatus.PROPOSED
        });

        emit EpochProposed(epochId, merkleRoot, scienceLedgerHash, totalAmount, proposedAt, finalizeAt);
    }

    /// @notice Challenge and cancel a fraudulent or erroneous epoch before its dispute window closes.
    /// @dev Intentionally callable even while paused so `guardian` or `governance` can pause and cancel
    ///      in either order. Releases `epoch.totalAmount` back to the remaining pool allocation budget
    ///      while keeping `epochId` permanently tombstoned as `CANCELLED`.
    /// @param epochId The epoch to cancel.
    /// @param reason Human-readable dispute reason recorded in the on-chain event log.
    function challengeEpoch(uint256 epochId, string calldata reason) external onlyGuardianOrGovernance {
        Epoch storage ep = epochs[epochId];
        if (ep.status == EpochStatus.NONE) revert EpochNotFound(epochId);
        if (ep.status == EpochStatus.CANCELLED) revert EpochAlreadyCancelled(epochId);
        if (block.timestamp >= ep.finalizeAt) revert DisputeWindowClosed(epochId, ep.finalizeAt);

        uint256 releasedAmount = ep.totalAmount;
        ep.status = EpochStatus.CANCELLED;
        totalAllocated -= releasedAmount;

        emit EpochChallenged(epochId, msg.sender, releasedAmount, reason);
    }

    /// @notice Claim fair-mined `AI` rewards for `recipient` under a finalized epoch.
    /// @dev Callable by `recipient` or any relayer; payout always transfers strictly to `recipient`.
    ///      Enforces CEI, `ReentrancyGuard`, single-claim per `(epochId, recipient)`, per-epoch cap,
    ///      and double-hashed domain-separated Merkle proof verification.
    /// @param epochId Finalized epoch identifier.
    /// @param recipient Entitled reward recipient address.
    /// @param amount Reward amount in wei (18 decimals).
    /// @param proof Sorted-pair Keccak-256 Merkle sibling path to `epochs[epochId].merkleRoot`.
    function claim(
        uint256 epochId,
        address recipient,
        uint256 amount,
        bytes32[] calldata proof
    )
        external
        nonReentrant
        whenNotPaused
    {
        if (recipient == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();

        Epoch storage ep = epochs[epochId];
        if (ep.status == EpochStatus.NONE) revert EpochNotFound(epochId);
        if (ep.status == EpochStatus.CANCELLED) revert EpochCancelled(epochId);
        if (block.timestamp < ep.finalizeAt) revert EpochNotFinalized(epochId, ep.finalizeAt);
        if (claimed[epochId][recipient]) revert AlreadyClaimed(epochId, recipient);

        uint256 currentEpochClaimed = epochClaimed[epochId];
        uint256 remaining = ep.totalAmount - currentEpochClaimed;
        if (amount > remaining) {
            uint256 projected =
                amount > type(uint256).max - currentEpochClaimed ? type(uint256).max : currentEpochClaimed + amount;
            revert EpochCapExceeded(projected, ep.totalAmount);
        }

        bytes32 leaf = computeLeaf(epochId, recipient, amount);
        if (!MerkleProof.verifyCalldata(proof, ep.merkleRoot, leaf)) {
            revert InvalidMerkleProof();
        }

        uint256 bal = poolBalance();
        if (bal < amount) revert InsufficientPoolBalance(amount, bal);

        // Effects (strict CEI before external call)
        claimed[epochId][recipient] = true;
        epochClaimed[epochId] = currentEpochClaimed + amount;
        totalClaimed += amount;

        // Interactions
        if (REWARD_TOKEN == address(0)) {
            (bool ok,) = payable(recipient).call{value: amount}("");
            if (!ok) revert NativeTransferFailed();
        } else {
            IERC20(REWARD_TOKEN).safeTransfer(recipient, amount);
        }

        emit Claimed(epochId, recipient, msg.sender, amount);
    }

    // -------------------------------------------------------------------------
    // Emergency Pause Controls (Guardian / Governance)
    // -------------------------------------------------------------------------

    /// @notice Emergency pause halting new epoch proposals and claims (challenges remain active).
    function pause() external onlyGuardianOrGovernance {
        _pause();
    }

    /// @notice Resume epoch proposals and claims after an emergency pause (governance Timelock only).
    function unpause() external onlyGovernance {
        _unpause();
    }

    // -------------------------------------------------------------------------
    // Governance-Only Parameter & Role Management (Timelock)
    // -------------------------------------------------------------------------

    /// @notice Update the dispute window for future proposed epochs (`[1 hours, 7 days]`).
    function setDisputeWindow(uint64 newDisputeWindow) external onlyGovernance {
        if (newDisputeWindow < MIN_DISPUTE_WINDOW || newDisputeWindow > MAX_DISPUTE_WINDOW) {
            revert InvalidDisputeWindow(newDisputeWindow);
        }
        uint64 previous = disputeWindow;
        disputeWindow = newDisputeWindow;
        emit DisputeWindowUpdated(previous, newDisputeWindow);
    }

    /// @notice Update the per-epoch emission ceiling (`> 0` and `<= TOTAL_POOL_CAP`).
    function setMaxEpochEmission(uint256 newMaxEpochEmission) external onlyGovernance {
        if (newMaxEpochEmission == 0 || newMaxEpochEmission > TOTAL_POOL_CAP) {
            revert InvalidMaxEpochEmission(newMaxEpochEmission);
        }
        uint256 previous = maxEpochEmission;
        maxEpochEmission = newMaxEpochEmission;
        emit MaxEpochEmissionUpdated(previous, newMaxEpochEmission);
    }

    /// @notice Rotate the authorized epoch proposer (verifier quorum / relayer).
    function setProposer(address newProposer) external onlyGovernance {
        if (newProposer == address(0)) revert ZeroAddress();
        address previous = proposer;
        proposer = newProposer;
        emit ProposerUpdated(previous, newProposer);
    }

    /// @notice Rotate the emergency guardian.
    function setGuardian(address newGuardian) external onlyGovernance {
        if (newGuardian == address(0)) revert ZeroAddress();
        address previous = guardian;
        guardian = newGuardian;
        emit GuardianUpdated(previous, newGuardian);
    }

    /// @notice Initiate 2-step governance rotation to a new Timelock.
    function proposeGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        pendingGovernance = newGovernance;
        emit GovernanceProposed(governance, newGovernance);
    }

    /// @notice Complete 2-step governance rotation.
    function acceptGovernance() external {
        if (msg.sender != pendingGovernance) revert Unauthorized();
        address previous = governance;
        governance = pendingGovernance;
        pendingGovernance = address(0);
        emit GovernanceTransferred(previous, governance);
    }

    // -------------------------------------------------------------------------
    // Views
    // -------------------------------------------------------------------------

    /// @notice Canonical domain-separated double-hashed Merkle leaf formula.
    /// @dev Matches Go `apps/rlvr` Merkle builder byte-for-byte:
    ///      `keccak256(bytes.concat(keccak256(abi.encode(block.chainid, address(this), epochId, recipient, amount))))`
    function computeLeaf(uint256 epochId, address recipient, uint256 amount) public view returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(block.chainid, address(this), epochId, recipient, amount))));
    }

    /// @notice Current settlement pool balance held by this contract.
    function poolBalance() public view returns (uint256) {
        if (REWARD_TOKEN == address(0)) {
            return address(this).balance;
        }
        return IERC20(REWARD_TOKEN).balanceOf(address(this));
    }

    /// @notice Outstanding unclaimed `AI` reserved across active/finalized epochs.
    function outstandingObligations() external view returns (uint256) {
        return totalAllocated - totalClaimed;
    }

    /// @notice Remaining unallocated emission budget under `TOTAL_POOL_CAP`.
    function remainingPoolBudget() external view returns (uint256) {
        return TOTAL_POOL_CAP - totalAllocated;
    }

    /// @notice True if `epochId` has passed its dispute window and has not been cancelled.
    function isEpochFinalized(uint256 epochId) external view returns (bool) {
        Epoch storage ep = epochs[epochId];
        return ep.status == EpochStatus.PROPOSED && block.timestamp >= ep.finalizeAt;
    }

    /// @notice Full struct view for `epochId`.
    function getEpoch(uint256 epochId) external view returns (Epoch memory) {
        return epochs[epochId];
    }
}
