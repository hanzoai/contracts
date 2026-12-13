// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {IGuardian} from "@luxfi/governance/interfaces/IGuardian.sol";

/// @title GenesisClaim
/// @notice Redeems the historic usage replay. An entry is a leaf
///   keccak256(abi.encodePacked(LEAF_TAG, uint256 chainId, bytes32 key, uint256 amount))
/// (128 bytes; an internal node is 64) in a sorted-pair keccak Merkle tree whose root is fixed at
/// deploy, one root per chain. `key` is the IAM identity the usage was earned under. The sum of
/// all payouts can never pass CAP, whatever the tree or the signer says. Holding a proof is not enough: Hanzo IAM must also attest, with an
/// EIP-712 signature from its signer key (held in KMS), that `key` is bound to `recipient`. See
/// specs/genesis-claim.md.
///
/// A claim never expires: there is no deadline on the entry, no sweep, no owner. The attestation
/// carries a short deadline so a leaked signature cannot be replayed later; a holder who missed it
/// asks IAM for a fresh one. What happens to entries nobody redeems is a DAO decision, taken by
/// proposal; this contract cannot forfeit them (it has no sweep).
contract GenesisClaim is EIP712 {
    /// @notice The PoAI precompile (luxfi/precompile ai). Its `claimReplay` credits native $AI against the
    /// claims root the A-chain attested for this chain, once per key.
    address public constant PRECOMPILE = 0x0300000000000000000000000000000000000000;
    /// @notice claimReplay(bytes32 key, uint256 amount, bytes32[] proof): key(32) || amount(32) || proof(32*m).
    bytes4 public constant CLAIM_REPLAY = 0x0f000000;
    /// @notice Gas forwarded to the precompile. Its cost is 200,000; a failed call burns everything forwarded
    /// (measured against the real precompile), so the forward is bounded here, not left to the caller.
    uint256 public constant FUND_GAS = 300_000;

    bytes32 public constant CLAIM_TYPEHASH =
        keccak256("Claim(bytes32 key,address recipient,uint256 amount,uint256 deadline)");

    /// @notice Domain tag of a leaf. A leaf is 128 bytes and an internal node 64, and the tag keeps
    /// the two preimage spaces apart even if a tree were built carelessly.
    bytes32 public constant LEAF_TAG = keccak256("hanzo/genesis-claim/leaf/v1");

    bytes32 public immutable ROOT;
    /// @notice Hard ceiling on the sum of everything this contract ever credits (wei).
    uint256 public immutable CAP;
    /// @notice The only account that may rotate the IAM signer: the DAO Timelock.
    address public immutable TIMELOCK;

    /// @notice The post-quantum guardian multisig; zero means none. Its only power here is `guardianPause`.
    address public immutable GUARDIAN;
    uint256 public constant GUARDIAN_PAUSE_TTL = 7 days;
    /// @notice After a pause lapses, the guardian waits this long before it may pause again.
    uint256 public constant GUARDIAN_PAUSE_COOLDOWN = 7 days;

    /// @notice Floor of the pending delay.
    uint256 public constant MIN_PENDING_DELAY = 7 days;
    /// @notice Ceiling of the pending delay: no delay near 2^64 can wrap the uint64 `readyAt`.
    uint256 public constant MAX_PENDING_DELAY = 60 days;
    /// @notice A claim filed before a pause matures this long after the guardian's next allowed pause, so the guardian
    /// always has a window to extend before any batched execution can land.
    uint256 public constant MATURITY_MARGIN = 1 hours;
    /// @notice Delay before a claim larger than the day's remaining limit may be executed. Default 14 days.
    /// A vote-based signer rotation takes 10 days (voting delay 1d + period 7d + timelock 2d) once a proposer holds
    /// the threshold in warmed veSI, which with the 30-day veSI warmup is not before about day 32 of the chain, so
    /// in the launch window the Guardian pause, not the rotation, is what holds pending claims (see the specs).
    /// Timelock-settable, never below `MIN_PENDING_DELAY`; a change applies to claims filed after it.
    uint256 public pendingDelay = 14 days;
    /// @notice Incremented by every signer rotation. A pending claim only executes under the epoch it was filed in.
    uint64 public signerEpoch;

    struct Pending {
        address recipient;
        uint64 filedAt;
        uint64 readyAt;
        uint64 epoch;
        uint256 amount;
    }

    /// @notice Claims waiting out `pendingDelay`, by key. Their amount is reserved against CAP.
    mapping(bytes32 key => Pending) public pending;
    uint256 public reserved;

    /// @notice Most wei that may be paid out directly in one UTC day. Timelock-settable. A leaf above the
    /// day's remainder is not refused: it waits `pendingDelay`, then its recipient executes it.
    uint256 public dailyLimit;
    uint256 public day;
    uint256 public paidToday;
    uint256 public pausedUntil;
    /// @notice Start of the latest guardian pause. A pending claim filed before it cannot execute until
    /// `pauseStart` + its own delay: pausing early covers the whole maturity of everything already filed.
    uint256 public pauseStart;
    /// @notice The guardian may not pause again before this time (the last pause's expiry + cooldown); an
    /// early `unpause` does not move it.
    uint256 public nextPauseAt;

    /// @notice Address of the KMS-held key IAM attests with. Zero until the DAO sets it: no claim can
    /// pass while it is zero.
    address public signer;
    /// @notice Wei credited so far; never above CAP.
    uint256 public paid;
    mapping(bytes32 key => bool) public claimed;

    /// @notice True once the precompile has credited CAP to this contract.
    bool public funded;

    event Funded(uint256 amount, bool creditedByThisCall);
    event Claimed(bytes32 indexed key, address indexed recipient, uint256 amount);
    event SignerSet(address indexed signer);
    event DailyLimitSet(uint256 limit);
    event GuardianPaused(uint256 until);
    event Unpaused();
    event ClaimPending(bytes32 indexed key, address indexed recipient, uint256 amount, uint256 readyAt);
    event ClaimCancelled(bytes32 indexed key);
    event ClaimStale(bytes32 indexed key);
    event PendingDelaySet(uint256 delay);

    error ZeroAddress();
    error NotTimelock();
    error AlreadyClaimed();
    error AttestationExpired();
    error BadProof();
    error BadAttestation();
    error CapExceeded();
    error AlreadyFunded();
    error NotFunded();
    error FundFailed();
    error PayFailed();
    error NotPending();
    error NotReady();
    error NotRecipient();
    error DelayBelowFloor();
    error DelayAboveCeiling();
    error Paused();
    error NoGuardian();
    error PauseCooldown();

    /// @param signer_ the IAM attestation key; zero at genesis is allowed (claims stay closed until the DAO sets it).
    /// @param guardian_ the Guardian multisig (zero: none).
    /// @param dailyLimit_ payout ceiling per UTC day (wei).
    constructor(
        bytes32 root,
        address timelock,
        address signer_,
        uint256 cap,
        address guardian_,
        uint256 dailyLimit_
    )
        EIP712("HanzoGenesisClaim", "1")
    {
        if (timelock == address(0) || cap == 0) revert ZeroAddress();
        GUARDIAN = guardian_;
        dailyLimit = dailyLimit_;
        emit DailyLimitSet(dailyLimit_);
        ROOT = root;
        TIMELOCK = timelock;
        CAP = cap;
        signer = signer_;
        emit SignerSet(signer_);
    }

    /// @notice Pull the whole CAP from the PoAI precompile, once. The precompile checks `proof` against the
    /// claims root attested for this chain, which is the one-leaf root keccak(pad32(address(this)) || CAP),
    /// so `proof` is empty. The credit enters the precompile's supply table; nothing is pre-funded at genesis.
    /// Anyone may call it; claims revert until it has succeeded.
    function fund(bytes32[] calldata proof) external {
        if (funded) revert AlreadyFunded();
        funded = true;
        (bool ok,) = PRECOMPILE.call{gas: FUND_GAS}(
            abi.encodePacked(CLAIM_REPLAY, bytes32(uint256(uint160(address(this)))), CAP, proof)
        );
        // The credit goes to the key's address whoever submits it, so a third party may have called
        // `claimReplay` first and made this call fail as already claimed. The balance is the truth: funded
        // means CAP is here, however it arrived. `paid` still caps every payout at CAP, so extra coin
        // sent to this contract is never paid out.
        if (address(this).balance < CAP) revert FundFailed();
        emit Funded(CAP, ok);
    }

    /// @notice Redeem `key` for `amount`, paid to `recipient`. Anyone may submit; the attestation
    /// binds the payee, so a relayer cannot redirect it.
    function claim(
        bytes32 key,
        uint256 amount,
        bytes32[] calldata proof,
        address recipient,
        uint256 deadline,
        bytes calldata attestation
    )
        external
    {
        if (!funded) revert NotFunded();
        if (block.timestamp < pausedUntil) revert Paused();
        _expireStale(key);
        if (claimed[key]) revert AlreadyClaimed();
        if (block.timestamp > deadline) revert AttestationExpired();
        if (!MerkleProof.verifyCalldata(proof, ROOT, leaf(key, amount))) revert BadProof();
        if (amount > CAP - paid - reserved) revert CapExceeded();

        bytes32 digest = _hashTypedDataV4(keccak256(abi.encode(CLAIM_TYPEHASH, key, recipient, amount, deadline)));
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(digest, attestation);
        if (err != ECDSA.RecoverError.NoError || recovered != signer || signer == address(0)) revert BadAttestation();

        uint256 today = block.timestamp / 1 days;
        if (today != day) {
            day = today;
            paidToday = 0;
        }
        uint256 left = dailyLimit > paidToday ? dailyLimit - paidToday : 0;
        if (amount > left) {
            // too large for today: wait, counting nothing against the limit
            claimed[key] = true;
            reserved += amount;
            uint256 readyAt = block.timestamp + pendingDelay;
            pending[key] = Pending(recipient, uint64(block.timestamp), uint64(readyAt), signerEpoch, amount);
            emit ClaimPending(key, recipient, amount, readyAt);
            return;
        }
        paidToday += amount;

        claimed[key] = true;
        paid += amount;
        (bool sent,) = recipient.call{value: amount}("");
        if (!sent) revert PayFailed();
        emit Claimed(key, recipient, amount);
    }

    /// @notice The leaf of an entry on this chain.
    function leaf(bytes32 key, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encodePacked(LEAF_TAG, block.chainid, key, amount));
    }

    /// @notice The EIP-712 domain separator IAM signs under.
    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    /// @notice Rotate the IAM signer (KMS key rotation). DAO only.
    function setSigner(address signer_) external {
        if (msg.sender != TIMELOCK) revert NotTimelock();
        if (signer_ == address(0)) revert ZeroAddress();
        signer = signer_;
        // every pending claim was attested by the old key: none may execute, and none holds CAP any more
        ++signerEpoch;
        reserved = 0;
        emit SignerSet(signer_);
    }

    /// @notice Set the pending delay, within [`MIN_PENDING_DELAY`, `MAX_PENDING_DELAY`]. DAO only.
    function setPendingDelay(uint256 delay) external {
        if (msg.sender != TIMELOCK) revert NotTimelock();
        if (delay < MIN_PENDING_DELAY) revert DelayBelowFloor();
        if (delay > MAX_PENDING_DELAY) revert DelayAboveCeiling();
        pendingDelay = delay;
        emit PendingDelaySet(delay);
    }

    /// @dev Free the key of a pending claim filed under an older signer epoch. Its reserve was released by the
    /// rotation itself, so the holder may re-file with a fresh attestation.
    function _expireStale(bytes32 key) internal {
        Pending storage p = pending[key];
        if (p.amount != 0 && p.epoch != signerEpoch) {
            delete pending[key];
            claimed[key] = false;
            emit ClaimStale(key);
        }
    }

    /// @notice Pay a pending claim once its delay has passed. Only its recipient may execute, and not while paused.
    /// It does not count against the daily limit: the delay, the pause and the cancel are its control.
    function executePending(bytes32 key) external {
        Pending memory p = pending[key];
        if (p.amount == 0) revert NotPending();
        if (p.epoch != signerEpoch) {
            _expireStale(key);
            return;
        }
        if (msg.sender != p.recipient) revert NotRecipient();
        if (block.timestamp < pausedUntil) revert Paused();
        if (block.timestamp < p.readyAt) revert NotReady();
        // A claim filed before the guardian's next allowed pause (nextPauseAt) matures strictly after it, so the
        // guardian always has a window to extend first. Filed before or in the second of the latest pause (nothing
        // is filed while paused): the clock also restarts at the pause.
        if (p.filedAt < nextPauseAt) {
            uint256 restart = p.filedAt <= pauseStart ? pauseStart + (p.readyAt - p.filedAt) : p.readyAt;
            if (nextPauseAt > restart) restart = nextPauseAt;
            if (block.timestamp < restart + MATURITY_MARGIN) revert NotReady();
        }
        delete pending[key];
        reserved -= p.amount;
        paid += p.amount;
        (bool sent,) = p.recipient.call{value: p.amount}("");
        if (!sent) revert PayFailed();
        emit Claimed(key, p.recipient, p.amount);
    }

    /// @notice Cancel a pending claim and free its key to be claimed again with a fresh attestation. DAO only.
    function cancelPending(bytes32 key) external {
        if (msg.sender != TIMELOCK) revert NotTimelock();
        Pending memory p = pending[key];
        if (p.amount == 0) revert NotPending();
        if (p.epoch == signerEpoch) reserved -= p.amount;
        delete pending[key];
        claimed[key] = false;
        emit ClaimCancelled(key);
    }

    /// @notice Set the daily payout ceiling. DAO only.
    function setDailyLimit(uint256 limit) external {
        if (msg.sender != TIMELOCK) revert NotTimelock();
        dailyLimit = limit;
        emit DailyLimitSet(limit);
    }

    /// @notice Stop claims for `GUARDIAN_PAUSE_TTL`; it lapses by itself and cannot be extended. Three of the
    /// guardian's five ML-DSA keys must have signed this action for this contract. Pause only: it moves no funds.
    function guardianPause(IGuardian.Sig[] calldata sigs) external {
        if (GUARDIAN == address(0)) revert NoGuardian();
        if (block.timestamp < nextPauseAt) revert PauseCooldown();
        IGuardian(GUARDIAN).authorize(2, "", sigs);
        pauseStart = block.timestamp;
        pausedUntil = block.timestamp + GUARDIAN_PAUSE_TTL;
        nextPauseAt = pausedUntil + GUARDIAN_PAUSE_COOLDOWN;
        emit GuardianPaused(pausedUntil);
    }

    /// @notice Lift a pause early. DAO only.
    function unpause() external {
        if (msg.sender != TIMELOCK) revert NotTimelock();
        pausedUntil = 0;
        emit Unpaused();
    }
}
