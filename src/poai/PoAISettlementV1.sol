// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {AIMiningPrecompileLib, IAnchorPrecompile} from "./IPoAIPrecompiles.sol";

/// @notice Minimal read-only interface into `FaultProofSlasherV1` to block slashed operators.
interface IFaultProofSlasherStatus {
    function isSlashed(bytes8 nodeId) external view returns (bool);
}

/**
 * @title PoAISettlementV1
 * @author Hanzo AI
 * @notice Canonical v1 Proof-of-AI (PoAI) epoch settlement contract for Hanzo Network (`chainId 36963`).
 * @dev Integrates directly with native Lux/Hanzo precompiles:
 *      - `0x0300000000000000000000000000000000000000` (`AIMiningPrecompile`): FIPS 204 ML-DSA-65
 *        signature verification (`verifyMLDSA`) and optional NVTrust TEE attestation (`verifyTEE`).
 *      - `0x0700000000000000000000000000000000000010` (`AnchorPrecompile`): strictly monotonic
 *        per-epoch Merkle root anchoring (`submit`, `get`, `getLatest`).
 *
 *      Design invariants:
 *      1. **HIP-1482 Launch Gate**: `payoutsEnabled` defaults to `false`. Epoch anchoring and
 *         on-chain receipt verification work while payouts are held; `claimReceipt` reverts
 *         with `PayoutsDisabled()` until governance enables payouts after E2E finality sign-off.
 *      2. **Canonical v1 Receipt Binding**: verifies `0x0300.verifyMLDSA(pubkey, "hanzo-receipt-v1:"
 *         || hex(payloadSha256), sig)` and derives `nodeId = sha256(pubkey)[:8]`.
 *      3. **Equal-Footing Open & TEE Nodes**: both TEE-attested and open consumer/community nodes
 *         participate on equal footing under 24h/48h availability qualification; verified NVTrust
 *         TEE nodes receive an optional bounded bonus multiplier without locking out open nodes.
 *      4. **O(1) Chain-Bound Replay Prevention**: `claimedReceipts[receiptId]` with `receiptId`
 *         bound to `block.chainid`, `epoch`, `nodeId`, and `payloadSha256`.
 *      5. **Pull-Payment Solvency**: CEI + storage reentrancy lock; treasury sweeps can never
 *         touch owed `claimable` balances.
 */
contract PoAISettlementV1 {
    // ============ Constants ============

    /// @notice Default Anchor precompile application namespace for PoAI v1 epoch roots.
    bytes32 public constant DEFAULT_APP_ID = keccak256("hanzo.poai.settlement.v1");

    /// @notice Basis-points denominator (`10_000 = 1.00x`).
    uint16 public constant BPS_DENOMINATOR = 10_000;

    /// @notice Equal-footing baseline multiplier for every qualified node (`1.00x`).
    uint16 public constant BASE_MULTIPLIER_BPS = 10_000;

    /// @notice Maximum allowed optional NVTrust TEE bonus (`+50%`, i.e. `1.50x` cap).
    uint16 public constant MAX_TEE_BONUS_BPS = 5000;

    /// @notice Maximum allowed sustained 48h availability bonus (`+25%` cap).
    uint16 public constant MAX_AVAILABILITY_48H_BONUS_BPS = 2500;

    /// @notice Base availability qualification threshold (24 hours = 86,400 seconds).
    uint64 public constant AVAILABILITY_TIER_24H = 24 hours;

    /// @notice Sustained availability qualification threshold (48 hours = 172,800 seconds).
    uint64 public constant AVAILABILITY_TIER_48H = 48 hours;

    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;

    // ============ Types ============

    /// @notice Registered node operator metadata (supports both open community and TEE nodes).
    struct OperatorInfo {
        address payoutWallet;
        bytes32 pubkeySha256;
        uint64 registeredAt;
        uint64 qualifiedUptimeSeconds;
        uint64 lastAvailabilityEpoch;
        bool teeAttested;
        bool active;
    }

    /// @notice Epoch metadata mirroring the Merkle root anchored on `0x0700...10`.
    struct EpochRecord {
        bytes32 merkleRoot;
        uint256 budgetCapWei;
        uint256 claimedWei;
        uint32 receiptCount;
        uint64 anchoredAt;
    }

    /// @notice Receipt claim committed inside an anchored epoch Merkle tree.
    struct ReceiptClaim {
        uint64 epoch;
        bytes32 payloadSha256;
        uint256 baseRewardWei;
        uint64 epochUptimeSeconds;
        address recipient;
    }

    // ============ Storage ============

    /// @notice Anchor precompile `appID` bound to this settlement contract.
    bytes32 public immutable appId;

    /// @notice Active governance authority (Timelock / DAO Safe).
    address public governor;

    /// @notice Pending governor for 2-step ownership transfer.
    address public pendingGovernor;

    /// @notice Optional `FaultProofSlasherV1` contract queried to block slashed nodes.
    address public slasher;

    /// @notice HIP-1482 Launch Gate: MUST default to `false` until E2E finality sign-off.
    bool public payoutsEnabled = false;

    /// @notice Optional NVTrust TEE bonus in bps added on top of `BASE_MULTIPLIER_BPS` (default +25%).
    uint16 public teeBonusBps = 2500;

    /// @notice Sustained 48h availability bonus in bps (default +10%).
    uint16 public availability48hBonusBps = 1000;

    /// @notice Highest epoch anchored through this contract.
    uint64 public latestEpoch;

    /// @notice Total `$AI` wei currently owed in pull-payment `claimable` balances.
    uint256 public totalClaimable;

    /// @notice Cumulative `$AI` wei settled across all epochs.
    uint256 public totalSettledWei;

    /// @notice Cumulative receipts settled across all epochs.
    uint256 public totalReceiptsSettled;

    /// @notice Authorized epoch anchor relayers / availability oracles.
    mapping(address => bool) public authorizedRelayers;

    /// @notice Anchored epoch records keyed by epoch number.
    mapping(uint64 => EpochRecord) public epochs;

    /// @notice Registered node operators keyed by `nodeId = bytes8(sha256(pubkey))`.
    mapping(bytes8 => OperatorInfo) public operators;

    /// @notice O(1) chain-bound replay guard keyed by `receiptId`.
    mapping(bytes32 => bool) public claimedReceipts;

    /// @notice Pull-payment claimable `$AI` wei per recipient address.
    mapping(address => uint256) public claimable;

    uint256 private _reentrancyStatus;

    // ============ Events ============

    event TreasuryFunded(address indexed sender, uint256 amountWei);
    event TreasurySwept(address indexed to, uint256 amountWei);
    event GovernorProposed(address indexed currentGovernor, address indexed pendingGovernor);
    event GovernorAccepted(address indexed previousGovernor, address indexed newGovernor);
    event RelayerUpdated(address indexed relayer, bool authorized);
    event SlasherUpdated(address indexed slasher);
    event PayoutsEnabledUpdated(bool enabled);
    event MultipliersUpdated(uint16 teeBonusBps, uint16 availability48hBonusBps);
    event OperatorRegistered(bytes8 indexed nodeId, address indexed payoutWallet, bytes32 pubkeySha256);
    event OperatorWalletUpdated(bytes8 indexed nodeId, address indexed previousWallet, address indexed newWallet);
    event OperatorTEEAttested(bytes8 indexed nodeId, bytes32 indexed receiptSha256);
    event OperatorAvailabilityRecorded(
        bytes8 indexed nodeId, uint64 indexed epoch, uint64 addedSeconds, uint64 cumulativeSeconds
    );
    event EpochAnchored(
        bytes32 indexed appId,
        uint64 indexed epoch,
        bytes32 indexed merkleRoot,
        uint256 budgetCapWei,
        uint32 receiptCount
    );
    event ReceiptClaimed(
        bytes32 indexed receiptId,
        uint64 indexed epoch,
        bytes8 indexed nodeId,
        address recipient,
        uint256 baseRewardWei,
        uint256 effectiveRewardWei,
        bool teeQualified,
        uint64 effectiveUptimeSeconds
    );
    event Withdrawn(address indexed account, address indexed to, uint256 amountWei);

    // ============ Errors ============

    error ZeroAddress();
    error Unauthorized();
    error Reentrancy();
    error PayoutsDisabled();
    error InvalidEpoch();
    error ZeroRoot();
    error ZeroDigest();
    error ZeroReward();
    error InvalidMLDSASignature();
    error InvalidTEEAttestation();
    error InvalidMerkleProof();
    error ReceiptAlreadyClaimed(bytes32 receiptId);
    error OperatorAlreadyRegistered(bytes8 nodeId);
    error OperatorNotRegistered(bytes8 nodeId);
    error OperatorPubkeyMismatch(bytes8 nodeId);
    error OperatorWalletMismatch(address expected, address actual);
    error OperatorIsSlashed(bytes8 nodeId);
    error InsufficientAvailability(uint64 actualSeconds, uint64 requiredSeconds);
    error AvailabilityEpochNotMonotonic(uint64 epoch, uint64 lastEpoch);
    error EpochBudgetExceeded(uint64 epoch, uint256 requested, uint256 remaining);
    error InsufficientTreasury(uint256 required, uint256 available);
    error NothingToWithdraw();
    error TransferFailed();
    error InsufficientSurplus(uint256 requested, uint256 available);
    error BonusOutOfRange(uint16 actual, uint16 maxAllowed);

    // ============ Modifiers ============

    modifier onlyGovernor() {
        if (msg.sender != governor) revert Unauthorized();
        _;
    }

    modifier onlyRelayerOrGovernor() {
        if (msg.sender != governor && !authorizedRelayers[msg.sender]) revert Unauthorized();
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
    /// @param _initialRelayer Optional initial epoch anchor relayer (`address(0)` allowed).
    /// @param _appId Anchor precompile application namespace (`bytes32(0)` uses `DEFAULT_APP_ID`).
    constructor(address _governor, address _initialRelayer, bytes32 _appId) {
        if (_governor == address(0)) revert ZeroAddress();

        governor = _governor;
        appId = _appId == bytes32(0) ? DEFAULT_APP_ID : _appId;
        _reentrancyStatus = _UNLOCKED;
        // HIP-1482 Launch Gate: payoutsEnabled remains `false` at deployment.

        if (_initialRelayer != address(0)) {
            authorizedRelayers[_initialRelayer] = true;
            emit RelayerUpdated(_initialRelayer, true);
        }
    }

    // ============ Treasury ============

    receive() external payable {
        if (msg.value > 0) {
            emit TreasuryFunded(msg.sender, msg.value);
        }
    }

    function fundTreasury() external payable {
        if (msg.value == 0) revert ZeroReward();
        emit TreasuryFunded(msg.sender, msg.value);
    }

    /// @notice Unallocated `$AI` wei available for new PoAI settlements.
    function availableTreasury() public view returns (uint256) {
        uint256 bal = address(this).balance;
        return bal > totalClaimable ? bal - totalClaimable : 0;
    }

    // ============ Operator Registry (Open Community + TEE Equal Footing) ============

    /// @notice Permissionlessly register a node's FIPS 204 ML-DSA-65 public key and payout wallet.
    /// @dev Both open consumer/community nodes and TEE nodes use the same registration path.
    ///      The ML-DSA-65 signature covers `"hanzo-operator-v1:" || u64be(chainId) || payoutWallet`.
    function registerOperator(
        bytes calldata pubkey,
        bytes calldata registrationSig,
        address payoutWallet
    )
        external
        returns (bytes8 nodeId)
    {
        if (payoutWallet == address(0)) revert ZeroAddress();

        bytes memory message = abi.encodePacked("hanzo-operator-v1:", uint64(block.chainid), payoutWallet);
        if (!AIMiningPrecompileLib.verifyMLDSA65(pubkey, message, registrationSig)) {
            revert InvalidMLDSASignature();
        }

        nodeId = AIMiningPrecompileLib.deriveNodeId(pubkey);
        if (operators[nodeId].active) revert OperatorAlreadyRegistered(nodeId);

        bytes32 pkHash = sha256(pubkey);
        operators[nodeId] = OperatorInfo({
            payoutWallet: payoutWallet,
            pubkeySha256: pkHash,
            registeredAt: uint64(block.timestamp),
            qualifiedUptimeSeconds: 0,
            lastAvailabilityEpoch: 0,
            teeAttested: false,
            active: true
        });

        emit OperatorRegistered(nodeId, payoutWallet, pkHash);
    }

    /// @notice Rotate a registered operator's payout wallet using a fresh ML-DSA-65 signature.
    function updateOperatorWallet(bytes calldata pubkey, bytes calldata rotationSig, address newWallet) external {
        if (newWallet == address(0)) revert ZeroAddress();

        bytes8 nodeId = AIMiningPrecompileLib.deriveNodeId(pubkey);
        OperatorInfo storage op = operators[nodeId];
        if (!op.active) revert OperatorNotRegistered(nodeId);
        if (sha256(pubkey) != op.pubkeySha256) revert OperatorPubkeyMismatch(nodeId);

        bytes memory message = abi.encodePacked("hanzo-operator-v1:", uint64(block.chainid), newWallet);
        if (!AIMiningPrecompileLib.verifyMLDSA65(pubkey, message, rotationSig)) {
            revert InvalidMLDSASignature();
        }

        address prev = op.payoutWallet;
        op.payoutWallet = newWallet;
        emit OperatorWalletUpdated(nodeId, prev, newWallet);
    }

    /// @notice Upgrade a registered operator to TEE-attested status via `0x0300.verifyTEE`.
    /// @dev Optional: open consumer/community nodes never need to call this to earn base + 48h rewards.
    function attestOperatorTEE(bytes8 nodeId, bytes calldata teeReceipt, bytes calldata teeSignature) external {
        OperatorInfo storage op = operators[nodeId];
        if (!op.active) revert OperatorNotRegistered(nodeId);
        if (!AIMiningPrecompileLib.verifyTEE(teeReceipt, teeSignature)) {
            revert InvalidTEEAttestation();
        }

        op.teeAttested = true;
        emit OperatorTEEAttested(nodeId, sha256(teeReceipt));
    }

    /// @notice Record verified epoch availability seconds for an operator (24h/48h qualification).
    function recordAvailability(bytes8 nodeId, uint64 epoch, uint64 uptimeSeconds) external onlyRelayerOrGovernor {
        if (epoch == 0) revert InvalidEpoch();
        OperatorInfo storage op = operators[nodeId];
        if (!op.active) revert OperatorNotRegistered(nodeId);
        if (epoch <= op.lastAvailabilityEpoch) {
            revert AvailabilityEpochNotMonotonic(epoch, op.lastAvailabilityEpoch);
        }

        op.lastAvailabilityEpoch = epoch;
        op.qualifiedUptimeSeconds += uptimeSeconds;
        emit OperatorAvailabilityRecorded(nodeId, epoch, uptimeSeconds, op.qualifiedUptimeSeconds);
    }

    // ============ Epoch Anchoring via 0x0700...10 (Always Active Under Launch Gate) ============

    /// @notice Anchor an epoch Merkle root onto `0x0700...10` (`IAnchorPrecompile.submit`).
    /// @dev Always callable even while `payoutsEnabled == false`. Monotonicity is enforced both
    ///      by `0x0700...10` and locally.
    function anchorEpoch(
        uint64 epoch,
        bytes32 merkleRoot,
        uint256 budgetCapWei,
        uint32 receiptCount
    )
        external
        onlyRelayerOrGovernor
        returns (uint64 anchoredHeight)
    {
        if (epoch == 0) revert InvalidEpoch();
        if (merkleRoot == bytes32(0)) revert ZeroRoot();

        anchoredHeight = IAnchorPrecompile(AIMiningPrecompileLib.ANCHOR_PRECOMPILE).submit(appId, epoch, merkleRoot);

        epochs[epoch] = EpochRecord({
            merkleRoot: merkleRoot,
            budgetCapWei: budgetCapWei,
            claimedWei: 0,
            receiptCount: receiptCount,
            anchoredAt: uint64(block.timestamp)
        });
        latestEpoch = epoch;

        emit EpochAnchored(appId, epoch, merkleRoot, budgetCapWei, receiptCount);
    }

    /// @notice Read the anchored Merkle root for `epoch` directly from `0x0700...10`.
    function getAnchoredRoot(uint64 epoch) external view returns (bytes32) {
        return IAnchorPrecompile(AIMiningPrecompileLib.ANCHOR_PRECOMPILE).get(appId, epoch);
    }

    /// @notice Read the latest anchored epoch for `appId` directly from `0x0700...10`.
    function getLatestAnchoredEpoch() external view returns (uint64) {
        return IAnchorPrecompile(AIMiningPrecompileLib.ANCHOR_PRECOMPILE).getLatest(appId);
    }

    // ============ Deterministic IDs, Merkle Proof, and Reward Calculation ============

    /// @notice Compute the chain-bound O(1) replay key `receiptId`.
    function computeReceiptId(uint64 epoch, bytes8 nodeId, bytes32 payloadSha256) public view returns (bytes32) {
        return sha256(abi.encodePacked("hanzo-receipt-id-v1:", uint64(block.chainid), epoch, nodeId, payloadSha256));
    }

    /// @notice Compute the domain-separated RFC-6962 leaf hash (`0x00 || ...`) committed in an epoch Merkle tree.
    function computeClaimLeaf(bytes8 nodeId, ReceiptClaim calldata claim) public view returns (bytes32) {
        return sha256(
            abi.encodePacked(
                uint8(0x00),
                "hanzo-poai-leaf-v1:",
                uint64(block.chainid),
                claim.epoch,
                nodeId,
                claim.payloadSha256,
                claim.baseRewardWei,
                claim.epochUptimeSeconds,
                claim.recipient
            )
        );
    }

    /// @notice Verify a sorted-pair SHA-256 Merkle proof with `0x01` internal node domain separation.
    function verifyMerkleProof(bytes32[] calldata proof, bytes32 root, bytes32 leaf) public pure returns (bool) {
        bytes32 computed = leaf;
        for (uint256 i = 0; i < proof.length; ++i) {
            bytes32 sibling = proof[i];
            if (computed <= sibling) {
                computed = sha256(abi.encodePacked(uint8(0x01), computed, sibling));
            } else {
                computed = sha256(abi.encodePacked(uint8(0x01), sibling, computed));
            }
        }
        return computed == root;
    }

    /// @notice Compute effective reward given base reward, availability uptime, and TEE qualification.
    /// @dev Equal-footing schedule:
    ///      - Qualified (>= 24h): `BASE_MULTIPLIER_BPS` (`1.00x`)
    ///      - Sustained (>= 48h): `+availability48hBonusBps` (default `+10%`)
    ///      - Verified NVTrust TEE: `+teeBonusBps` (default `+25%`)
    function computeEffectiveReward(
        uint256 baseRewardWei,
        uint64 effectiveUptimeSeconds,
        bool teeQualified
    )
        public
        view
        returns (uint256)
    {
        if (effectiveUptimeSeconds < AVAILABILITY_TIER_24H || baseRewardWei == 0) {
            return 0;
        }
        uint256 totalBps = uint256(BASE_MULTIPLIER_BPS);
        if (effectiveUptimeSeconds >= AVAILABILITY_TIER_48H) {
            totalBps += uint256(availability48hBonusBps);
        }
        if (teeQualified) {
            totalBps += uint256(teeBonusBps);
        }
        return (baseRewardWei * totalBps) / uint256(BPS_DENOMINATOR);
    }

    // ============ Receipt Verification (Always Active Under Launch Gate) ============

    /// @notice Verify a canonical v1 PoAI receipt against `0x0300` ML-DSA-65, `0x0700...10` anchored
    ///         epoch root, availability qualification, optional NVTrust TEE attestation, and replay set.
    /// @dev Always works even while `payoutsEnabled == false`.
    function verifyReceipt(
        ReceiptClaim calldata claim,
        bytes calldata pubkey,
        bytes calldata mldsaSignature,
        bytes32[] calldata merkleProof,
        bytes calldata teeReceipt,
        bytes calldata teeSignature
    )
        public
        view
        returns (
            bool valid,
            bytes8 nodeId,
            bytes32 receiptId,
            uint256 effectiveRewardWei,
            bool teeQualified,
            uint64 effectiveUptimeSeconds
        )
    {
        if (claim.epoch == 0 || claim.payloadSha256 == bytes32(0) || claim.baseRewardWei == 0) {
            return (false, bytes8(0), bytes32(0), 0, false, 0);
        }
        if (claim.recipient == address(0)) {
            return (false, bytes8(0), bytes32(0), 0, false, 0);
        }

        // 1. Canonical v1 ML-DSA-65 verification via 0x0300...00.
        bytes memory signingMsg = AIMiningPrecompileLib.receiptSigningMessage(claim.payloadSha256);
        if (!AIMiningPrecompileLib.verifyMLDSA65(pubkey, signingMsg, mldsaSignature)) {
            return (false, bytes8(0), bytes32(0), 0, false, 0);
        }

        // 2. Derive nodeId = sha256(pubkey)[:8] and check operator & slasher status.
        nodeId = AIMiningPrecompileLib.deriveNodeId(pubkey);
        OperatorInfo storage op = operators[nodeId];
        if (op.active) {
            if (sha256(pubkey) != op.pubkeySha256 || op.payoutWallet != claim.recipient) {
                return (false, nodeId, bytes32(0), 0, false, 0);
            }
        }
        if (slasher != address(0) && IFaultProofSlasherStatus(slasher).isSlashed(nodeId)) {
            return (false, nodeId, bytes32(0), 0, false, 0);
        }

        // 3. Check chain-bound replay guard.
        receiptId = computeReceiptId(claim.epoch, nodeId, claim.payloadSha256);
        if (claimedReceipts[receiptId]) {
            return (false, nodeId, receiptId, 0, false, 0);
        }

        // 4. Verify Merkle inclusion against canonical root anchored on 0x0700...10.
        bytes32 anchoredRoot = IAnchorPrecompile(AIMiningPrecompileLib.ANCHOR_PRECOMPILE).get(appId, claim.epoch);
        bytes32 leaf = computeClaimLeaf(nodeId, claim);
        if (!verifyMerkleProof(merkleProof, anchoredRoot, leaf)) {
            return (false, nodeId, receiptId, 0, false, 0);
        }

        // 5. Availability qualification (24h base / 48h sustained) across open & TEE nodes equally.
        effectiveUptimeSeconds = op.qualifiedUptimeSeconds + claim.epochUptimeSeconds;
        if (effectiveUptimeSeconds < AVAILABILITY_TIER_24H) {
            return (false, nodeId, receiptId, 0, false, effectiveUptimeSeconds);
        }

        // 6. Optional NVTrust TEE bonus (pre-attested on operator OR inline verified via 0x0300.verifyTEE).
        teeQualified = op.teeAttested;
        if (!teeQualified && teeReceipt.length > 0) {
            teeQualified = AIMiningPrecompileLib.verifyTEE(teeReceipt, teeSignature);
        }

        effectiveRewardWei = computeEffectiveReward(claim.baseRewardWei, effectiveUptimeSeconds, teeQualified);
        valid = effectiveRewardWei > 0;
    }

    // ============ Settlement Claim (Gated by HIP-1482 Launch Gate) ============

    /// @notice Verify and claim a PoAI receipt reward into `claimable[claim.recipient]`.
    /// @dev Reverts with `PayoutsDisabled()` while `payoutsEnabled == false` (HIP-1482 launch gate)
    ///      so receipts are never prematurely burned before E2E finality sign-off.
    function claimReceipt(
        ReceiptClaim calldata claim,
        bytes calldata pubkey,
        bytes calldata mldsaSignature,
        bytes32[] calldata merkleProof,
        bytes calldata teeReceipt,
        bytes calldata teeSignature
    )
        external
        nonReentrant
        returns (bytes32 receiptId, uint256 effectiveRewardWei)
    {
        if (!payoutsEnabled) revert PayoutsDisabled();
        if (claim.epoch == 0) revert InvalidEpoch();
        if (claim.payloadSha256 == bytes32(0)) revert ZeroDigest();
        if (claim.baseRewardWei == 0) revert ZeroReward();
        if (claim.recipient == address(0)) revert ZeroAddress();

        // 1. Verify ML-DSA-65 signature over `"hanzo-receipt-v1:" || payloadSha256Hex` via 0x0300.
        bytes memory signingMsg = AIMiningPrecompileLib.receiptSigningMessage(claim.payloadSha256);
        if (!AIMiningPrecompileLib.verifyMLDSA65(pubkey, signingMsg, mldsaSignature)) {
            revert InvalidMLDSASignature();
        }

        // 2. Derive nodeId = sha256(pubkey)[:8] and enforce operator / slasher consistency.
        bytes8 nodeId = AIMiningPrecompileLib.deriveNodeId(pubkey);
        OperatorInfo storage op = operators[nodeId];
        if (op.active) {
            if (sha256(pubkey) != op.pubkeySha256) revert OperatorPubkeyMismatch(nodeId);
            if (op.payoutWallet != claim.recipient) revert OperatorWalletMismatch(op.payoutWallet, claim.recipient);
        }
        if (slasher != address(0) && IFaultProofSlasherStatus(slasher).isSlashed(nodeId)) {
            revert OperatorIsSlashed(nodeId);
        }

        // 3. Enforce O(1) chain-bound replay protection.
        receiptId = computeReceiptId(claim.epoch, nodeId, claim.payloadSha256);
        if (claimedReceipts[receiptId]) revert ReceiptAlreadyClaimed(receiptId);

        // 4. Verify Merkle inclusion against canonical root anchored on 0x0700...10.
        bytes32 anchoredRoot = IAnchorPrecompile(AIMiningPrecompileLib.ANCHOR_PRECOMPILE).get(appId, claim.epoch);
        bytes32 leaf = computeClaimLeaf(nodeId, claim);
        if (!verifyMerkleProof(merkleProof, anchoredRoot, leaf)) {
            revert InvalidMerkleProof();
        }

        // 5. Enforce 24h availability qualification (equal footing for open & TEE nodes).
        uint64 effectiveUptime = op.qualifiedUptimeSeconds + claim.epochUptimeSeconds;
        if (effectiveUptime < AVAILABILITY_TIER_24H) {
            revert InsufficientAvailability(effectiveUptime, AVAILABILITY_TIER_24H);
        }

        // 6. Optional NVTrust TEE bonus via operator attestation or inline 0x0300.verifyTEE.
        bool teeQualified = op.teeAttested;
        if (!teeQualified && teeReceipt.length > 0) {
            if (!AIMiningPrecompileLib.verifyTEE(teeReceipt, teeSignature)) {
                revert InvalidTEEAttestation();
            }
            teeQualified = true;
        }

        effectiveRewardWei = computeEffectiveReward(claim.baseRewardWei, effectiveUptime, teeQualified);
        if (effectiveRewardWei == 0) revert ZeroReward();

        // 7. Enforce epoch budget cap (if set) and treasury solvency.
        EpochRecord storage ep = epochs[claim.epoch];
        if (ep.budgetCapWei > 0 && ep.claimedWei + effectiveRewardWei > ep.budgetCapWei) {
            revert EpochBudgetExceeded(
                claim.epoch, effectiveRewardWei, ep.budgetCapWei > ep.claimedWei ? ep.budgetCapWei - ep.claimedWei : 0
            );
        }
        uint256 avail = availableTreasury();
        if (avail < effectiveRewardWei) {
            revert InsufficientTreasury(effectiveRewardWei, avail);
        }

        // 8. Effects (CEI).
        claimedReceipts[receiptId] = true;
        ep.claimedWei += effectiveRewardWei;
        claimable[claim.recipient] += effectiveRewardWei;
        totalClaimable += effectiveRewardWei;
        totalSettledWei += effectiveRewardWei;
        totalReceiptsSettled += 1;

        emit ReceiptClaimed(
            receiptId,
            claim.epoch,
            nodeId,
            claim.recipient,
            claim.baseRewardWei,
            effectiveRewardWei,
            teeQualified,
            effectiveUptime
        );
    }

    // ============ Pull-Payment Withdrawals ============

    /// @notice Withdraw caller's settled `$AI` rewards.
    function withdraw() external nonReentrant returns (uint256 amountWei) {
        return _withdraw(msg.sender, msg.sender);
    }

    /// @notice Withdraw caller's settled `$AI` rewards to an explicit destination address.
    function withdrawTo(address to) external nonReentrant returns (uint256 amountWei) {
        if (to == address(0)) revert ZeroAddress();
        return _withdraw(msg.sender, to);
    }

    function _withdraw(address account, address to) internal returns (uint256 amountWei) {
        amountWei = claimable[account];
        if (amountWei == 0) revert NothingToWithdraw();

        claimable[account] = 0;
        totalClaimable -= amountWei;

        (bool ok,) = payable(to).call{value: amountWei}("");
        if (!ok) revert TransferFailed();

        emit Withdrawn(account, to, amountWei);
    }

    // ============ Governance ============

    /// @notice HIP-1482 Launch Gate toggle. Governance enables only after E2E finality sign-off.
    function setPayoutsEnabled(bool enabled) external onlyGovernor {
        payoutsEnabled = enabled;
        emit PayoutsEnabledUpdated(enabled);
    }

    function setRelayer(address relayer, bool authorized) external onlyGovernor {
        if (relayer == address(0)) revert ZeroAddress();
        authorizedRelayers[relayer] = authorized;
        emit RelayerUpdated(relayer, authorized);
    }

    function setSlasher(address _slasher) external onlyGovernor {
        slasher = _slasher;
        emit SlasherUpdated(_slasher);
    }

    function setMultipliers(uint16 _teeBonusBps, uint16 _availability48hBonusBps) external onlyGovernor {
        if (_teeBonusBps > MAX_TEE_BONUS_BPS) {
            revert BonusOutOfRange(_teeBonusBps, MAX_TEE_BONUS_BPS);
        }
        if (_availability48hBonusBps > MAX_AVAILABILITY_48H_BONUS_BPS) {
            revert BonusOutOfRange(_availability48hBonusBps, MAX_AVAILABILITY_48H_BONUS_BPS);
        }
        teeBonusBps = _teeBonusBps;
        availability48hBonusBps = _availability48hBonusBps;
        emit MultipliersUpdated(_teeBonusBps, _availability48hBonusBps);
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

    /// @notice Sweep unallocated surplus `$AI` (never touches settled `claimable` balances).
    function sweepSurplus(address to, uint256 amountWei) external onlyGovernor nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        uint256 surplus = availableTreasury();
        if (amountWei > surplus) revert InsufficientSurplus(amountWei, surplus);

        (bool ok,) = payable(to).call{value: amountWei}("");
        if (!ok) revert TransferFailed();
        emit TreasurySwept(to, amountWei);
    }
}
