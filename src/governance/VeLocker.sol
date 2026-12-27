// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @notice Minimal interface for Wrapped AI (WLUX on Hanzo 36963).
interface IWAI {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function balanceOf(address account) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice Minimal interface for Hanzo 36963 GovMinter (WAI collateral -> SI governance token).
interface IGovMinter {
    function depositCollateral(uint256 luxAmount) external returns (uint256 govMinted);
    function withdrawCollateral(uint256 govAmount) external returns (uint256 luxReturned);
    function mintCapRemaining() external view returns (uint256);
    function collateral(address user) external view returns (uint256 amount, uint256 govMinted, uint256 depositTime);
    function MIN_COLLATERAL_HOLD() external view returns (uint256);
}

/// @notice Minimal interface for Hanzo 36963 xSI (LiquidLUX fee vault).
interface IXSI {
    function deposit(uint256 amount) external returns (uint256 shares);
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice Minimal interface for Hanzo 36963 veSI (VeVotes 4-year vote-escrow with 30-day warmup).
interface IVeSI {
    function WEEK() external view returns (uint256);
    function MIN_LOCK() external view returns (uint256);
    function MAX_LOCK() external view returns (uint256);
    function locks(address account) external view returns (uint128 amount, uint48 end);
    function lock(uint256 amount, uint256 duration) external;
    function withdraw() external;
    function delegate(address delegatee) external;
    function delegates(address account) external view returns (address);
    function balanceOf(address account) external view returns (uint256);
    function warmedBalanceOf(address account) external view returns (uint256);
    function getVotes(address account) external view returns (uint256);
}

/**
 * @title VeLocker
 * @author Hanzo AI
 * @notice Personal non-upgradeable ERC-1167 clone for 1-click Auto-Stake + 4-Year Rolling veSI.
 * @dev Each user/Safe receives an isolated deterministic clone deployed by `AutoVeLockFactory`.
 *      - Accepts native AI directly via `receive()` (usable as a PoAI provider/user reward recipient).
 *      - `sweep()` is permissionless: wraps native AI -> WAI, mints SI up to `GovMinter.mintCapRemaining()`
 *        (safely queuing any excess WAI in the clone without reverting), optionally splits `xSIBps` into
 *        xSI (sent to `owner`), and locks the remaining SI for 208 weeks in `veSI`.
 *      - `roll()` is permissionless while `autoRoll == true`: calls `veSI.lock(0, 208 weeks)` whenever a
 *        new week boundary advances, pinning voting power at 99.5%-100% of 4-year max without resetting
 *        warmup on settled tranches.
 *      - Toggling `setAutoRoll(false)` stops rolling and starts a clean 4-year unlock; permissionless
 *        sweeps cannot extend `end` or re-lock an unlocking/expired locker when `autoRoll == false`.
 *      - After unlock, `withdrawAndUnwrap()` withdraws SI from `veSI`, burns it via `GovMinter` to
 *        release WAI collateral (respecting `MIN_COLLATERAL_HOLD`), unwraps WAI, and transfers native AI
 *        back to `owner`.
 */
contract VeLocker {
    using SafeERC20 for IERC20;

    // ============ Constants ============

    uint256 public constant WEEK = 7 days;
    uint256 public constant MIN_LOCK = 1 weeks;
    uint256 public constant MAX_LOCK = 208 weeks;
    uint16 public constant MAX_BPS = 10_000;

    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;

    // ============ Immutables (shared across all ERC-1167 clones) ============

    address public immutable factory;
    IWAI public immutable wai;
    IGovMinter public immutable govMinter;
    IERC20 public immutable si;
    IXSI public immutable xSI;
    IVeSI public immutable veSI;

    // ============ Clone Storage ============

    address public owner;
    uint16 public xSIBps;
    bool public autoRoll;
    uint256 private _lockStatus;

    // ============ Events ============

    event Initialized(address indexed owner, address indexed delegatee, uint16 xSIBps, bool autoRoll);
    event Swept(
        address indexed caller,
        uint256 nativeWrapped,
        uint256 siMinted,
        uint256 xSIShares,
        uint256 veSILocked,
        uint256 waiQueued
    );
    event Rolled(address indexed caller, uint48 previousEnd, uint48 newEnd);
    event AutoRollSet(bool enabled);
    event DelegateSet(address indexed delegatee);
    event XSIBpsSet(uint16 xSIBps);
    event WithdrawnAndUnwrapped(address indexed owner, uint256 siWithdrawn, uint256 aiReturned);
    event QueuedWAIWithdrawn(address indexed owner, uint256 waiAmount);
    event NativeAIWithdrawn(address indexed owner, uint256 aiAmount);

    // ============ Errors ============

    error ZeroAddress();
    error OnlyFactory();
    error OnlyOwner();
    error AlreadyInitialized();
    error InvalidBps();
    error AutoRollDisabled();
    error NoActiveLock();
    error RollNotReady(uint48 currentEnd, uint48 targetEnd);
    error NothingToWithdraw();
    error TransferFailed();
    error Reentrancy();

    // ============ Modifiers ============

    modifier onlyOwner() {
        if (msg.sender != owner) revert OnlyOwner();
        _;
    }

    modifier nonReentrant() {
        if (_lockStatus == _ENTERED) revert Reentrancy();
        _lockStatus = _ENTERED;
        _;
        _lockStatus = _NOT_ENTERED;
    }

    // ============ Implementation Constructor ============

    constructor(address factory_, address wai_, address govMinter_, address si_, address xSI_, address veSI_) {
        if (
            factory_ == address(0) || wai_ == address(0) || govMinter_ == address(0) || si_ == address(0)
                || xSI_ == address(0) || veSI_ == address(0)
        ) revert ZeroAddress();

        factory = factory_;
        wai = IWAI(wai_);
        govMinter = IGovMinter(govMinter_);
        si = IERC20(si_);
        xSI = IXSI(xSI_);
        veSI = IVeSI(veSI_);

        // Lock implementation contract so it can never be initialized directly.
        owner = address(0x000000000000000000000000000000000000dEaD);
        _lockStatus = _NOT_ENTERED;
    }

    // ============ Clone Initialization & Factory Entrypoint ============

    /// @notice Initializes a freshly deployed ERC-1167 clone. Callable once by `factory`.
    function initialize(address owner_, address delegatee_, uint16 xSIBps_, bool autoRoll_) external {
        if (msg.sender != factory) revert OnlyFactory();
        if (owner != address(0)) revert AlreadyInitialized();
        if (owner_ == address(0)) revert ZeroAddress();
        if (xSIBps_ > MAX_BPS) revert InvalidBps();

        owner = owner_;
        xSIBps = xSIBps_;
        autoRoll = autoRoll_;
        _lockStatus = _NOT_ENTERED;

        address del = delegatee_ == address(0) ? owner_ : delegatee_;
        veSI.delegate(del);

        emit Initialized(owner_, del, xSIBps_, autoRoll_);
    }

    /// @notice Updates locker preferences and sweeps native AI + queued WAI from `AutoVeLockFactory.stakeAndLock`.
    function stakeFromFactory(
        address delegatee_,
        uint16 xSIBps_,
        bool autoRoll_
    )
        external
        payable
        nonReentrant
        returns (uint256 siMinted, uint256 xSIShares, uint256 veSILocked, uint256 waiQueued)
    {
        if (msg.sender != factory) {
            revert OnlyFactory();
        }
        if (xSIBps_ > MAX_BPS) revert InvalidBps();

        if (xSIBps != xSIBps_) {
            xSIBps = xSIBps_;
            emit XSIBpsSet(xSIBps_);
        }
        if (autoRoll != autoRoll_) {
            autoRoll = autoRoll_;
            emit AutoRollSet(autoRoll_);
        }

        address del = delegatee_ == address(0) ? owner : delegatee_;
        if (veSI.delegates(address(this)) != del) {
            veSI.delegate(del);
            emit DelegateSet(del);
        }

        return _sweep(true);
    }

    /// @notice Accepts native AI directly (e.g., PoAI provider/user rewards or WAI unwrap proceeds).
    receive() external payable {}

    // ============ Permissionless Automation ============

    /**
     * @notice Permissionless sweep callable by `hanzod`, any keeper, or `owner`.
     * @dev Wraps native AI -> WAI, mints SI up to `GovMinter.mintCapRemaining()` (queuing excess WAI
     *      instead of reverting), deposits `xSIBps` into xSI (transferred to `owner`), and locks the
     *      remainder in `veSI`.
     *      When `autoRoll == true`, locks for `MAX_LOCK` (208 weeks).
     *      When `autoRoll == false`, tops up an existing active lock (`duration = 0`, preserving `end`)
     *      and refuses to create a new lock or extend an unlocking/expired lock so third parties cannot
     *      delay an owner's unlock.
     */
    function sweep()
        external
        nonReentrant
        returns (uint256 siMinted, uint256 xSIShares, uint256 veSILocked, uint256 waiQueued)
    {
        return _sweep(msg.sender == owner);
    }

    /**
     * @notice Permissionless weekly roll while `autoRoll == true`.
     * @dev Calls `veSI.lock(0, MAX_LOCK)` once `floor((now + 208w) / WEEK) * WEEK > currentEnd`,
     *      keeping voting power pinned at 99.5%-100% of 4-year max without resetting warmup on
     *      settled tranches.
     */
    function roll() external nonReentrant returns (uint48 newEnd) {
        if (!autoRoll) revert AutoRollDisabled();

        (uint128 lockAmt, uint48 currentEnd) = veSI.locks(address(this));
        if (lockAmt == 0) revert NoActiveLock();

        uint256 targetEnd = ((block.timestamp + MAX_LOCK) / WEEK) * WEEK;
        if (targetEnd <= currentEnd) revert RollNotReady(currentEnd, uint48(targetEnd));

        veSI.lock(0, MAX_LOCK);
        (, newEnd) = veSI.locks(address(this));

        emit Rolled(msg.sender, currentEnd, newEnd);
    }

    // ============ Owner Configuration ============

    /// @notice Enable or disable weekly auto-rolling. Setting `false` begins the clean 4-year unlock.
    function setAutoRoll(bool enabled) external onlyOwner {
        autoRoll = enabled;
        emit AutoRollSet(enabled);
    }

    /// @notice Change the `veSI` vote delegate. Passing `address(0)` self-delegates to `owner`.
    function setDelegate(address delegatee_) external onlyOwner {
        address del = delegatee_ == address(0) ? owner : delegatee_;
        veSI.delegate(del);
        emit DelegateSet(del);
    }

    /// @notice Set share of newly minted SI routed into liquid `xSI` (0..10_000 bps).
    function setXSIBps(uint16 xSIBps_) external onlyOwner {
        if (xSIBps_ > MAX_BPS) revert InvalidBps();
        xSIBps = xSIBps_;
        emit XSIBpsSet(xSIBps_);
    }

    // ============ Owner Withdrawals ============

    /**
     * @notice Withdraws unlocked SI from `veSI`, burns SI via `GovMinter.withdrawCollateral` (respecting
     *         the 1-day collateral hold), unwraps WAI, and transfers native AI back to `owner`.
     * @dev Any residual SI above `govMinter.collateral(this).govMinted` (e.g., unsolicited donations or
     *      xSI yield sent back to the locker) is forwarded to `owner` rather than causing a revert.
     */
    function withdrawAndUnwrap() external onlyOwner nonReentrant returns (uint256 aiReturned) {
        (uint128 lockedAmt,) = veSI.locks(address(this));
        if (lockedAmt > 0) {
            veSI.withdraw();
        }

        uint256 siBal = si.balanceOf(address(this));
        uint256 waiReturned;
        if (siBal > 0) {
            (, uint256 govMinted,) = govMinter.collateral(address(this));
            uint256 toBurn = siBal < govMinted ? siBal : govMinted;
            if (toBurn > 0) {
                si.forceApprove(address(govMinter), toBurn);
                waiReturned = govMinter.withdrawCollateral(toBurn);
            }

            uint256 remSI = si.balanceOf(address(this));
            if (remSI > 0) {
                si.safeTransfer(owner, remSI);
            }
        }

        if (waiReturned > 0) {
            wai.withdraw(waiReturned);
        }

        aiReturned = address(this).balance;
        if (aiReturned == 0 && siBal == 0) revert NothingToWithdraw();

        if (aiReturned > 0) {
            (bool ok,) = payable(owner).call{value: aiReturned}("");
            if (!ok) revert TransferFailed();
        }

        emit WithdrawnAndUnwrapped(owner, siBal, aiReturned);
    }

    /// @notice Transfers any unminted excess WAI queued in this clone back to `owner`.
    function withdrawQueuedWAI() external onlyOwner nonReentrant returns (uint256 waiAmount) {
        waiAmount = wai.balanceOf(address(this));
        if (waiAmount == 0) revert NothingToWithdraw();

        IERC20(address(wai)).safeTransfer(owner, waiAmount);
        emit QueuedWAIWithdrawn(owner, waiAmount);
    }

    /// @notice Transfers any unwrapped native AI sitting in this clone back to `owner`.
    function withdrawNativeAI() external onlyOwner nonReentrant returns (uint256 aiAmount) {
        aiAmount = address(this).balance;
        if (aiAmount == 0) revert NothingToWithdraw();

        (bool ok,) = payable(owner).call{value: aiAmount}("");
        if (!ok) revert TransferFailed();
        emit NativeAIWithdrawn(owner, aiAmount);
    }

    // ============ Views ============

    /// @notice Returns true if `roll()` can currently advance the `veSI` unlock boundary.
    function canRoll() external view returns (bool) {
        if (!autoRoll) return false;
        (uint128 lockAmt, uint48 currentEnd) = veSI.locks(address(this));
        if (lockAmt == 0) return false;
        uint256 targetEnd = ((block.timestamp + MAX_LOCK) / WEEK) * WEEK;
        return targetEnd > currentEnd;
    }

    /// @notice Summary view for keepers, CLI tooling, and dashboards.
    function status()
        external
        view
        returns (
            uint128 lockedSI,
            uint48 unlockTime,
            uint256 queuedWAI,
            uint256 nativeAI,
            uint256 rawPower,
            uint256 warmedPower,
            address delegatee
        )
    {
        (lockedSI, unlockTime) = veSI.locks(address(this));
        queuedWAI = wai.balanceOf(address(this));
        nativeAI = address(this).balance;
        rawPower = veSI.balanceOf(address(this));
        warmedPower = veSI.warmedBalanceOf(address(this));
        delegatee = veSI.delegates(address(this));
    }

    // ============ Internal ============

    function _sweep(bool ownerInitiated)
        internal
        returns (uint256 siMinted, uint256 xSIShares, uint256 veSILocked, uint256 waiQueued)
    {
        uint256 nativeBal = address(this).balance;
        uint256 availableWAI = wai.balanceOf(address(this)) + nativeBal;
        uint256 cap = govMinter.mintCapRemaining();
        uint256 waiToMint = availableWAI < cap ? availableWAI : cap;
        uint256 existingSI = si.balanceOf(address(this));

        // Determine lock duration and guard against third-party re-locking when autoRoll is disabled.
        uint256 lockDuration;
        if ((waiToMint > 0 || existingSI > 0) && xSIBps < MAX_BPS) {
            (uint128 lockAmt, uint48 lockEnd) = veSI.locks(address(this));
            if (autoRoll) {
                lockDuration = MAX_LOCK;
            } else if (lockAmt == 0) {
                if (!ownerInitiated) revert AutoRollDisabled();
                lockDuration = MAX_LOCK;
            } else {
                if (lockEnd < block.timestamp + MIN_LOCK) revert AutoRollDisabled();
                lockDuration = 0; // Add to existing lock without extending unlock time.
            }
        }

        if (nativeBal > 0) {
            wai.deposit{value: nativeBal}();
        }

        if (waiToMint > 0) {
            IERC20(address(wai)).forceApprove(address(govMinter), waiToMint);
            siMinted = govMinter.depositCollateral(waiToMint);
        }

        uint256 siBal = si.balanceOf(address(this));
        if (siBal > 0) {
            uint256 toXSI = (siBal * xSIBps) / MAX_BPS;
            veSILocked = siBal - toXSI;

            if (toXSI > 0) {
                si.forceApprove(address(xSI), toXSI);
                xSIShares = xSI.deposit(toXSI);
                IERC20(address(xSI)).safeTransfer(owner, xSIShares);
            }

            if (veSILocked > 0) {
                si.forceApprove(address(veSI), veSILocked);
                veSI.lock(veSILocked, lockDuration);
            }
        }

        waiQueued = wai.balanceOf(address(this));
        emit Swept(msg.sender, nativeBal, siMinted, xSIShares, veSILocked, waiQueued);
    }
}
