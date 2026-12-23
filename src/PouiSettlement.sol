// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

/**
 * @title PouiSettlement
 * @author Hanzo AI
 * @notice Mainnet Proof-of-Useful-Intelligence (PoUI) verifier and `$AI` Coin payout settlement
 *         contract for Hanzo SI @ Home nodes (BC-250 PS5 APU, Xbox Series X|S Dev Mode,
 *         ROG Xbox Ally X, Apple Silicon, and Gaming PCs) on Hanzo L1 (chainID 36963).
 * @dev Implements exact byte-for-byte parity with `hanzoai/node/daemon/src/si_at_home.rs`:
 *      - Canonical SHA-256 content-addressed receipt digest (`POUI_RECEIPT_DOMAIN` + u32 BE
 *        length-prefixed fields + big-endian token/rollout counters + spot-check flag) computed
 *        via native EVM precompile `0x02`.
 *      - Exact fail-closed deterministic `$AI` micro-unit reward accounting
 *        (`1 AI = 1_000_000 micro-units = 1e18 wei`, capped at `100 AI` per receipt) across all
 *        four open work classes: `OpenInference`, `RlvrRolloutVerify`, `BlindEval`, and
 *        `NullspaceDeltaStep`.
 *      - Zero external dependencies, strict Checks-Effects-Interactions, storage reentrancy lock,
 *        pull-payment accounting (`claimable` + `withdraw`), QR wallet binding (`bindNodeWallet`),
 *        Zoo/Mugen anti-poisoning slashing (`slashNode`), per-epoch emission caps, and pure
 *        post-quantum transaction authentication (native `msg.sender` from EIP-2718 `0x50`
 *        ML-DSA-65/SLH-DSA envelopes + `pqAttestationHash` transcript commitment; zero classical
 *        `ecrecover` assumptions).
 */
contract PouiSettlement {
    // ============ Constants ============

    /// @notice Exact domain separation prefix matching `si_at_home.rs::POUI_RECEIPT_DOMAIN`.
    bytes public constant POUI_RECEIPT_DOMAIN = "hanzo:si-at-home:poui-receipt:v1\x00";

    /// @notice Wei per AI Coin micro-unit (`1 AI = 1_000_000 micro-units = 1e18 wei`).
    uint256 public constant WEI_PER_MICRO_UNIT = 1_000_000_000_000;

    /// @notice Hard cap per single receipt matching `si_at_home.rs::MAX_RECEIPT_REWARD_MICRO_UNITS` (100 AI).
    uint64 public constant MAX_RECEIPT_REWARD_MICRO_UNITS = 100_000_000;

    /// @notice Maximum batch size per `settleBatch` call.
    uint256 public constant MAX_BATCH_SIZE = 64;

    /// @notice Maximum node_id length matching `si_at_home.rs::validate_node_id`.
    uint256 public constant MAX_NODE_ID_LEN = 128;

    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;

    bytes16 private constant _HEX_LOWER = "0123456789abcdef";

    // ============ Types ============

    /// @notice Open PoUI work classes matching `si_at_home.rs::WorkClass`.
    enum WorkClass {
        OpenInference,
        RlvrRolloutVerify,
        BlindEval,
        NullspaceDeltaStep
    }

    /// @notice Content-addressed PoUI work receipt submitted by an authorized Mainnet verifier/relay.
    struct PouiWorkReceipt {
        string nodeId;
        /// @notice EVM payout address credited in `claimable`.
        address recipient;
        /// @notice Optional exact wallet string from the receipt preimage (e.g. checksummed EVM or
        ///         Bech32 `hanzo1...`). If empty, defaults to lowercase `"0x" + hex(recipient)`.
        ///         If an EVM `"0x..."` string is provided, it MUST decode to `recipient`.
        ///         If a non-EVM Bech32 string is provided, `nodeId` MUST be bound to `recipient`.
        string walletAddressStr;
        WorkClass workClass;
        bytes32 modelSha256;
        bytes32 inputDigest;
        bytes32 outputDigest;
        uint64 verifiedTokens;
        uint32 verifiedRolloutsPassed;
        bytes32 spotCheckSeed;
        bool spotCheckPassed;
        /// @notice Pulsar-65 / ML-DSA-65 PQ attestation transcript hash anchored on-chain.
        bytes32 pqAttestationHash;
    }

    /// @notice Per-node cumulative settlement telemetry.
    struct NodeStats {
        uint256 totalReceipts;
        uint256 totalTokens;
        uint256 totalRollouts;
        uint256 totalEarnedWei;
        uint64 lastSettledAt;
    }

    // ============ Storage ============

    /// @notice `$SI` governance token reference on Hanzo L1 (HIP-1480).
    address public immutable siToken;

    /// @notice Active `$SI` governance authority (Timelock / Governor / DAO Safe).
    address public governor;

    /// @notice Pending governor for 2-step transfer.
    address public pendingGovernor;

    /// @notice Emergency pause flag for new settlements (never blocks `withdraw`).
    bool public paused;

    /// @notice Duration of one emission budget epoch in seconds (e.g. `1 days`).
    uint64 public epochDuration;

    /// @notice Maximum `$AI` wei settleable per epoch (`0` disables epoch cap).
    uint256 public epochBudgetWei;

    /// @notice Authorized PoUI verifiers / Mainnet relays (PQ-authenticated `msg.sender`).
    mapping(address => bool) public authorizedVerifiers;

    /// @notice Replay-protection set of settled canonical SHA-256 receipt digests.
    mapping(bytes32 => bool) public spentReceipts;

    /// @notice On-chain PQ attestation commitment stored per settled receipt digest.
    mapping(bytes32 => bytes32) public receiptAttestations;

    /// @notice Optional QR wallet binding: `keccak256(bytes(nodeId)) => payoutWallet`.
    mapping(bytes32 => address) public boundWallet;

    /// @notice Zoo/Mugen anti-poisoning slash registry: `keccak256(bytes(nodeId)) => slashed`.
    mapping(bytes32 => bool) public slashedNodes;

    /// @notice Cumulative per-node telemetry keyed by `keccak256(bytes(nodeId))`.
    mapping(bytes32 => NodeStats) public nodeStats;

    /// @notice Pull-payment claimable `$AI` balances per wallet.
    mapping(address => uint256) public claimable;

    /// @notice Total `$AI` wei currently owed to wallets (protected from treasury sweeps).
    uint256 public totalClaimable;

    /// @notice Total `$AI` wei settled across all epochs.
    uint256 public totalSettledWei;

    /// @notice Total number of receipts settled.
    uint256 public totalReceiptsSettled;

    /// @notice Total `$AI` wei settled per epoch index (`block.timestamp / epochDuration`).
    mapping(uint256 => uint256) public epochSettledWei;

    uint256 private _reentrancyStatus;

    // ============ Events ============

    event TreasuryFunded(address indexed sender, uint256 amountWei);
    event TreasurySwept(address indexed to, uint256 amountWei);
    event GovernorProposed(address indexed currentGovernor, address indexed pendingGovernor);
    event GovernorAccepted(address indexed previousGovernor, address indexed newGovernor);
    event VerifierUpdated(address indexed verifier, bool authorized);
    event EpochConfigUpdated(uint256 epochBudgetWei, uint64 epochDuration);
    event PausedUpdated(bool paused);
    event NodeWalletBound(bytes32 indexed nodeIdHash, string nodeId, address indexed wallet);
    event NodeWalletUnbound(bytes32 indexed nodeIdHash, address indexed previousWallet);
    event NodeSlashed(bytes32 indexed nodeIdHash, string nodeId, bytes32 indexed reasonHash, address indexed actor);
    event NodeUnslashed(bytes32 indexed nodeIdHash, address indexed actor);
    event ReceiptSettled(
        bytes32 indexed receiptDigest,
        bytes32 indexed nodeIdHash,
        address indexed recipient,
        WorkClass workClass,
        uint64 rewardMicroUnits,
        uint256 rewardWei,
        bytes32 pqAttestationHash
    );
    event Withdrawn(address indexed account, address indexed to, uint256 amountWei);

    // ============ Errors ============

    error ZeroAddress();
    error Unauthorized();
    error ContractPaused();
    error Reentrancy();
    error InvalidNodeId();
    error InvalidWalletAddress();
    error WalletMismatch(address expected, address actual);
    error NodeNotBoundToRecipient(bytes32 nodeIdHash, address recipient);
    error ZeroDigest();
    error SpotCheckFailed();
    error ZeroReward();
    error ReceiptAlreadySpent(bytes32 receiptDigest);
    error DigestMismatch(bytes32 expected, bytes32 computed);
    error NodeIsSlashed(bytes32 nodeIdHash);
    error EpochBudgetExceeded(uint256 epoch, uint256 requested, uint256 remaining);
    error InsufficientTreasury(uint256 required, uint256 available);
    error InvalidEpochDuration();
    error EmptyBatch();
    error BatchTooLarge(uint256 length, uint256 max);
    error NothingToWithdraw();
    error TransferFailed();
    error InsufficientSurplus(uint256 requested, uint256 available);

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

    modifier nonReentrant() {
        if (_reentrancyStatus == _LOCKED) revert Reentrancy();
        _reentrancyStatus = _LOCKED;
        _;
        _reentrancyStatus = _UNLOCKED;
    }

    // ============ Constructor ============

    /// @param _siToken `$SI` governance token address on Hanzo L1 (`address(0)` allowed in isolated unit tests).
    /// @param _governor `$SI` Timelock / Governor / DAO Safe authority.
    /// @param _initialVerifier Initial Mainnet PoUI relay/verifier address (`address(0)` allowed if added later).
    /// @param _epochBudgetWei Maximum `$AI` wei settleable per epoch (`0` = uncapped, bounded by treasury balance).
    /// @param _epochDuration Epoch duration in seconds (must be `>= 1`).
    constructor(
        address _siToken,
        address _governor,
        address _initialVerifier,
        uint256 _epochBudgetWei,
        uint64 _epochDuration
    ) {
        if (_governor == address(0)) revert ZeroAddress();
        if (_epochDuration == 0) revert InvalidEpochDuration();

        siToken = _siToken;
        governor = _governor;
        epochBudgetWei = _epochBudgetWei;
        epochDuration = _epochDuration;
        _reentrancyStatus = _UNLOCKED;

        if (_initialVerifier != address(0)) {
            authorizedVerifiers[_initialVerifier] = true;
            emit VerifierUpdated(_initialVerifier, true);
        }

        emit EpochConfigUpdated(_epochBudgetWei, _epochDuration);
    }

    // ============ Treasury Funding ============

    /// @notice Accept native `$AI` deposits to fund PoUI settlements.
    receive() external payable {
        if (msg.value > 0) {
            emit TreasuryFunded(msg.sender, msg.value);
        }
    }

    /// @notice Explicitly fund the PoUI payout treasury with native `$AI`.
    function fundTreasury() external payable {
        if (msg.value == 0) revert ZeroReward();
        emit TreasuryFunded(msg.sender, msg.value);
    }

    /// @notice Unallocated `$AI` wei currently available for new PoUI settlements.
    function availableTreasury() public view returns (uint256) {
        uint256 bal = address(this).balance;
        return bal > totalClaimable ? bal - totalClaimable : 0;
    }

    /// @notice Current epoch index (`block.timestamp / epochDuration`).
    function currentEpoch() public view returns (uint256) {
        return block.timestamp / uint256(epochDuration);
    }

    // ============ Pure Receipt Verification & Reward Accounting ============

    /// @notice Return the exact ASCII work-class domain tag matching `si_at_home.rs::WorkClass::domain_tag`.
    function workClassDomainTag(WorkClass workClass) public pure returns (bytes memory) {
        if (workClass == WorkClass.OpenInference) return "open_inference";
        if (workClass == WorkClass.RlvrRolloutVerify) return "rlvr_rollout_verify";
        if (workClass == WorkClass.BlindEval) return "blind_eval";
        return "nullspace_delta_step";
    }

    /// @notice Deterministically compute the exact SHA-256 receipt digest matching
    ///         `si_at_home.rs::PouiWorkReceipt::compute_digest`.
    function computeReceiptDigest(PouiWorkReceipt calldata r) public pure returns (bytes32) {
        bytes memory walletBytes = _canonicalWalletBytes(r.recipient, r.walletAddressStr);
        bytes memory tag = workClassDomainTag(r.workClass);
        bytes memory head = abi.encodePacked(
            POUI_RECEIPT_DOMAIN,
            uint32(bytes(r.nodeId).length),
            bytes(r.nodeId),
            uint32(walletBytes.length),
            walletBytes,
            uint32(tag.length),
            tag
        );
        bytes memory tail = abi.encodePacked(
            uint32(64),
            _toLowerHex64(r.modelSha256),
            uint32(64),
            _toLowerHex64(r.inputDigest),
            uint32(64),
            _toLowerHex64(r.outputDigest),
            r.verifiedTokens,
            r.verifiedRolloutsPassed,
            uint32(64),
            _toLowerHex64(r.spotCheckSeed),
            r.spotCheckPassed ? uint8(1) : uint8(0)
        );
        return sha256(abi.encodePacked(head, tail));
    }

    /// @notice Deterministically compute AI Coin reward micro-units (`1 AI = 1_000_000` micro-units)
    ///         matching `si_at_home.rs::PouiWorkReceipt::compute_ai_coin_micro_units`.
    /// @dev Fail-closed: returns `0` if `spotCheckPassed` is false, any required digest is zero,
    ///      or verified work for the class is zero. Uses saturating arithmetic capped at
    ///      `MAX_RECEIPT_REWARD_MICRO_UNITS`.
    function computeRewardMicroUnits(PouiWorkReceipt calldata r) public pure returns (uint64) {
        if (!r.spotCheckPassed) return 0;
        if (r.modelSha256 == bytes32(0) || r.inputDigest == bytes32(0) || r.outputDigest == bytes32(0)) {
            return 0;
        }
        if (!_isValidNodeId(bytes(r.nodeId))) return 0;

        uint256 tokens = uint256(r.verifiedTokens);
        uint256 rollouts = uint256(r.verifiedRolloutsPassed);
        uint256 raw;

        if (r.workClass == WorkClass.OpenInference) {
            if (tokens == 0) return 0;
            raw = tokens * 2;
        } else if (r.workClass == WorkClass.RlvrRolloutVerify) {
            if (rollouts == 0) return 0;
            raw = tokens + (rollouts * 5000);
        } else if (r.workClass == WorkClass.BlindEval) {
            if (tokens == 0 && rollouts == 0) return 0;
            raw = (tokens * 3) + (rollouts * 2500);
        } else {
            // WorkClass.NullspaceDeltaStep
            if (tokens == 0 && rollouts == 0) return 0;
            raw = (tokens * 4) + (rollouts * 10_000);
        }

        if (raw > uint256(MAX_RECEIPT_REWARD_MICRO_UNITS)) {
            return MAX_RECEIPT_REWARD_MICRO_UNITS;
        }
        return uint64(raw);
    }

    // ============ Settlement ============

    /// @notice Verify and settle a single PoUI work receipt, crediting `$AI` to `receipt.recipient`.
    /// @param r The content-addressed PoUI work receipt.
    /// @param expectedDigest Optional caller-supplied digest (`bytes32(0)` skips comparison; non-zero
    ///                       must match `computeReceiptDigest(r)`).
    /// @return receiptDigest Canonical SHA-256 digest of the settled receipt.
    /// @return rewardWei `$AI` wei credited to `r.recipient`.
    function settleReceipt(
        PouiWorkReceipt calldata r,
        bytes32 expectedDigest
    )
        external
        onlyVerifier
        whenNotPaused
        nonReentrant
        returns (bytes32 receiptDigest, uint256 rewardWei)
    {
        return _settleSingle(r, expectedDigest);
    }

    /// @notice Verify and settle a batch of PoUI work receipts atomically.
    /// @param receipts Array of PoUI receipts (1..=MAX_BATCH_SIZE).
    /// @param expectedDigests Optional expected digests (empty array skips per-item checks, or same
    ///                        length as `receipts` with `bytes32(0)` allowed per element).
    /// @return totalRewardWei Total `$AI` wei credited across the batch.
    function settleBatch(
        PouiWorkReceipt[] calldata receipts,
        bytes32[] calldata expectedDigests
    )
        external
        onlyVerifier
        whenNotPaused
        nonReentrant
        returns (uint256 totalRewardWei)
    {
        uint256 len = receipts.length;
        if (len == 0) revert EmptyBatch();
        if (len > MAX_BATCH_SIZE) revert BatchTooLarge(len, MAX_BATCH_SIZE);
        bool checkExpected = expectedDigests.length != 0;
        if (checkExpected && expectedDigests.length != len) {
            revert BatchTooLarge(expectedDigests.length, len);
        }

        for (uint256 i = 0; i < len; ++i) {
            bytes32 exp = checkExpected ? expectedDigests[i] : bytes32(0);
            (, uint256 rw) = _settleSingle(receipts[i], exp);
            totalRewardWei += rw;
        }
    }

    // ============ Pull-Payment Withdrawals ============

    /// @notice Withdraw caller's accumulated `$AI` PoUI earnings. Always enabled even when paused.
    function withdraw() external nonReentrant returns (uint256 amountWei) {
        return _withdraw(msg.sender, msg.sender);
    }

    /// @notice Withdraw caller's accumulated `$AI` PoUI earnings to an explicit destination address.
    function withdrawTo(address to) external nonReentrant returns (uint256 amountWei) {
        if (to == address(0)) revert ZeroAddress();
        return _withdraw(msg.sender, to);
    }

    // ============ QR Wallet Binding & Zoo/Mugen Slashing ============

    /// @notice Bind a home node ID to a Mainnet `$AI` payout wallet (30-second QR wallet bind).
    /// @dev Callable by governor, an authorized relay/verifier, or the node's currently bound wallet
    ///      (for self-service wallet rotation).
    function bindNodeWallet(string calldata nodeId, address wallet) external {
        if (wallet == address(0)) revert ZeroAddress();
        if (!_isValidNodeId(bytes(nodeId))) revert InvalidNodeId();

        bytes32 nodeIdHash = keccak256(bytes(nodeId));
        address current = boundWallet[nodeIdHash];
        bool isSelfRotate = current != address(0) && msg.sender == current;
        if (msg.sender != governor && !authorizedVerifiers[msg.sender] && !isSelfRotate) {
            revert Unauthorized();
        }
        if (slashedNodes[nodeIdHash] && msg.sender != governor) {
            revert NodeIsSlashed(nodeIdHash);
        }

        boundWallet[nodeIdHash] = wallet;
        emit NodeWalletBound(nodeIdHash, nodeId, wallet);
    }

    /// @notice Remove a node's wallet binding (governor or currently bound wallet).
    function unbindNodeWallet(string calldata nodeId) external {
        bytes32 nodeIdHash = keccak256(bytes(nodeId));
        address prev = boundWallet[nodeIdHash];
        if (prev == address(0)) revert ZeroAddress();
        if (msg.sender != governor && msg.sender != prev) revert Unauthorized();

        delete boundWallet[nodeIdHash];
        emit NodeWalletUnbound(nodeIdHash, prev);
    }

    /// @notice Slash/ban a malicious node flagged by spot-checks or Zoo/Mugen OGP poisoning guard.
    function slashNode(string calldata nodeId, bytes32 reasonHash) external onlyGovernorOrVerifier {
        if (!_isValidNodeId(bytes(nodeId))) revert InvalidNodeId();
        bytes32 nodeIdHash = keccak256(bytes(nodeId));
        slashedNodes[nodeIdHash] = true;
        emit NodeSlashed(nodeIdHash, nodeId, reasonHash, msg.sender);
    }

    /// @notice Reinstate a previously slashed node after `$SI` governance review.
    function unslashNode(string calldata nodeId) external onlyGovernor {
        bytes32 nodeIdHash = keccak256(bytes(nodeId));
        slashedNodes[nodeIdHash] = false;
        emit NodeUnslashed(nodeIdHash, msg.sender);
    }

    // ============ $SI Governance ============

    function setVerifier(address verifier, bool authorized) external onlyGovernor {
        if (verifier == address(0)) revert ZeroAddress();
        authorizedVerifiers[verifier] = authorized;
        emit VerifierUpdated(verifier, authorized);
    }

    function setEpochBudget(uint256 _epochBudgetWei, uint64 _epochDuration) external onlyGovernor {
        if (_epochDuration == 0) revert InvalidEpochDuration();
        epochBudgetWei = _epochBudgetWei;
        epochDuration = _epochDuration;
        emit EpochConfigUpdated(_epochBudgetWei, _epochDuration);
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

    /// @notice Sweep unallocated surplus `$AI` back to DAO treasury (never touches user `claimable`).
    function sweepSurplus(address to, uint256 amountWei) external onlyGovernor nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        uint256 surplus = availableTreasury();
        if (amountWei > surplus) revert InsufficientSurplus(amountWei, surplus);

        (bool ok,) = to.call{value: amountWei}("");
        if (!ok) revert TransferFailed();
        emit TreasurySwept(to, amountWei);
    }

    // ============ Internal Helpers ============

    function _settleSingle(
        PouiWorkReceipt calldata r,
        bytes32 expectedDigest
    )
        internal
        returns (bytes32 receiptDigest, uint256 rewardWei)
    {
        if (r.recipient == address(0)) revert ZeroAddress();
        if (!_isValidNodeId(bytes(r.nodeId))) revert InvalidNodeId();
        if (r.modelSha256 == bytes32(0) || r.inputDigest == bytes32(0) || r.outputDigest == bytes32(0)) {
            revert ZeroDigest();
        }
        if (!r.spotCheckPassed) revert SpotCheckFailed();

        bytes32 nodeIdHash = keccak256(bytes(r.nodeId));
        if (slashedNodes[nodeIdHash]) revert NodeIsSlashed(nodeIdHash);

        // Enforce wallet hygiene and QR wallet binding consistency.
        address bound = boundWallet[nodeIdHash];
        if (bound != address(0) && bound != r.recipient) {
            revert WalletMismatch(bound, r.recipient);
        }
        _validateWalletAlignment(nodeIdHash, r.recipient, r.walletAddressStr, bound);

        receiptDigest = computeReceiptDigest(r);
        if (expectedDigest != bytes32(0) && receiptDigest != expectedDigest) {
            revert DigestMismatch(expectedDigest, receiptDigest);
        }
        if (spentReceipts[receiptDigest]) {
            revert ReceiptAlreadySpent(receiptDigest);
        }

        uint64 rewardMicro = computeRewardMicroUnits(r);
        if (rewardMicro == 0) revert ZeroReward();

        rewardWei = uint256(rewardMicro) * WEI_PER_MICRO_UNIT;

        // Enforce epoch emission budget if configured.
        uint256 ep = currentEpoch();
        if (epochBudgetWei > 0) {
            uint256 used = epochSettledWei[ep];
            if (used + rewardWei > epochBudgetWei) {
                revert EpochBudgetExceeded(ep, rewardWei, epochBudgetWei > used ? epochBudgetWei - used : 0);
            }
            epochSettledWei[ep] = used + rewardWei;
        }

        // Enforce treasury solvency (unallocated balance >= rewardWei).
        uint256 avail = availableTreasury();
        if (avail < rewardWei) {
            revert InsufficientTreasury(rewardWei, avail);
        }

        // Effects (CEI).
        spentReceipts[receiptDigest] = true;
        if (r.pqAttestationHash != bytes32(0)) {
            receiptAttestations[receiptDigest] = r.pqAttestationHash;
        }
        claimable[r.recipient] += rewardWei;
        totalClaimable += rewardWei;
        totalSettledWei += rewardWei;
        totalReceiptsSettled += 1;

        NodeStats storage st = nodeStats[nodeIdHash];
        st.totalReceipts += 1;
        st.totalTokens += uint256(r.verifiedTokens);
        st.totalRollouts += uint256(r.verifiedRolloutsPassed);
        st.totalEarnedWei += rewardWei;
        st.lastSettledAt = uint64(block.timestamp);

        emit ReceiptSettled(
            receiptDigest, nodeIdHash, r.recipient, r.workClass, rewardMicro, rewardWei, r.pqAttestationHash
        );
    }

    function _withdraw(address account, address to) internal returns (uint256 amountWei) {
        amountWei = claimable[account];
        if (amountWei == 0) revert NothingToWithdraw();

        claimable[account] = 0;
        totalClaimable -= amountWei;

        (bool ok,) = to.call{value: amountWei}("");
        if (!ok) revert TransferFailed();

        emit Withdrawn(account, to, amountWei);
    }

    function _validateWalletAlignment(
        bytes32 nodeIdHash,
        address recipient,
        string calldata walletStr,
        address bound
    )
        internal
        pure
    {
        bytes memory wb = bytes(walletStr);
        if (wb.length == 0) {
            // Canonical lowercase EVM hex derived from `recipient`.
            return;
        }
        if (wb.length < 16 || wb.length > 128) revert InvalidWalletAddress();

        // Check if EVM `0x` + 40 hex chars: MUST decode to `recipient`.
        if (wb.length == 42 && wb[0] == "0" && (wb[1] == "x" || wb[1] == "X")) {
            address parsed = _parseEvmAddress(wb);
            if (parsed != recipient) revert WalletMismatch(parsed, recipient);
            return;
        }

        // Non-EVM Bech32 wallet (e.g. `hanzo1...`, `lux1...`, `ai1...`): require active QR binding
        // to `recipient` so settlement cannot redirect Bech32 receipts to an unbound EVM address.
        if (bound != recipient) {
            revert NodeNotBoundToRecipient(nodeIdHash, recipient);
        }
    }

    function _canonicalWalletBytes(address recipient, string calldata walletStr) internal pure returns (bytes memory) {
        bytes memory wb = bytes(walletStr);
        if (wb.length != 0) {
            return wb;
        }
        return _toLowerHexAddress(recipient);
    }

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

    function _parseEvmAddress(bytes memory wb) internal pure returns (address) {
        uint160 acc = 0;
        for (uint256 i = 2; i < 42; ++i) {
            uint8 nib = _hexVal(wb[i]);
            acc = (acc << 4) | uint160(nib);
        }
        return address(acc);
    }

    function _hexVal(bytes1 c) internal pure returns (uint8) {
        if (c >= "0" && c <= "9") return uint8(c) - uint8(bytes1("0"));
        if (c >= "a" && c <= "f") return uint8(c) - uint8(bytes1("a")) + 10;
        if (c >= "A" && c <= "F") return uint8(c) - uint8(bytes1("A")) + 10;
        revert InvalidWalletAddress();
    }

    function _toLowerHex64(bytes32 value) internal pure returns (bytes memory out) {
        out = new bytes(64);
        for (uint256 i = 0; i < 32; ++i) {
            uint8 b = uint8(value[i]);
            out[i * 2] = _HEX_LOWER[b >> 4];
            out[i * 2 + 1] = _HEX_LOWER[b & 0x0f];
        }
    }

    function _toLowerHexAddress(address addr) internal pure returns (bytes memory out) {
        out = new bytes(42);
        out[0] = "0";
        out[1] = "x";
        uint160 v = uint160(addr);
        for (uint256 i = 41; i >= 2; --i) {
            out[i] = _HEX_LOWER[v & 0x0f];
            v >>= 4;
        }
    }
}
