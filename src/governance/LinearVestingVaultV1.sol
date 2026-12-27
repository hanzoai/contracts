// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title IVeLocker
/// @notice Minimal interface for an `AutoVeLockFactory` per-account `VeLocker` that sweeps native
///         $AI through WAI -> SI -> 4-year rolling veSI lock.
interface IVeLocker {
    /// @notice Sweeps native balance held by the locker into WAI -> SI -> 4-year rolling veSI.
    function sweep() external;
}

/// @title HanzoTokenomics2T
/// @notice Canonical 2T native-coin supply, vesting duration presets, and two-Safe custody constants
///         for Hanzo Network (chain 36963), aligned with LUX (96369) and ZOO (200200).
///
///         Exact 2T Split:
///           - 1,000,000,000,000 AI (50%) DAO Vault — 100-year 4-year halving schedule (`VEST_100Y`,
///             `Curve.HALVING_4Y_ANNUAL_STEP` or `Curve.HALVING_4Y`, dust released cleanly at 100y).
///           -   100,000,000,000 AI ( 5%) Operating Company Vault — 4-year linear schedule (`VEST_4Y`, `Curve.LINEAR`):
///             Hanzo Industries, Inc. (36963, $AI), Lux Industries, Inc. (96369, $LUX), Zoo Industries, Inc. (200200, $ZOO).
///           -   900,000,000,000 AI (45%) Fair-Mined PoAI Pool — Era 0 = 450B, 4-year halvings.
///           Total = 2,000,000,000,000 AI exact hard cap.
///
///         Two-Safe Custody Topology (identical across lux.network, zoo.network, hanzo.network):
///           1. DAO Safe (`1/1 0x9011` bootstrap) -> rotates/transfers to Zoo Labs Foundation Inc / DAO (`Governor` + `Timelock`).
///           2. Company Safe (`1/1 0x9011` bootstrap) -> rotates/transfers to Hanzo Industries, Inc. (`36963`),
///              Lux Industries, Inc. (`96369`), or Zoo Industries, Inc. (`200200`).
library HanzoTokenomics2T {
    /// @notice Hard protocol supply cap: 2,000,000,000,000 AI (18 decimals).
    uint256 internal constant HARD_CAP = 2_000_000_000_000 ether;

    /// @notice DAO allocation: 1,000,000,000,000 AI (50% of 2T).
    uint256 internal constant DAO_ALLOCATION = 1_000_000_000_000 ether;

    /// @notice Operating company allocation: 100,000,000,000 AI (5% of 2T).
    uint256 internal constant COMPANY_ALLOCATION = 100_000_000_000 ether;

    /// @notice Fair-mined Proof-of-AI pool: 900,000,000,000 AI (45% of 2T).
    uint256 internal constant POAI_POOL = 900_000_000_000 ether;

    /// @notice Era 0 PoAI cap: 450,000,000,000 AI (POAI_POOL / 2; 4-year halvings sum asymptotically to 900B).
    uint256 internal constant POAI_ERA0_CAP = 450_000_000_000 ether;

    /// @notice Mean Julian year (365.25 days = 31,557,600 seconds).
    uint64 internal constant YEAR_SECONDS = 31_557_600;

    /// @notice 4-year vesting / halving era preset (4 * 365.25 days = 1,461 days = 126,230,400s).
    uint64 internal constant VEST_4Y = 126_230_400;

    /// @notice 10-year vesting preset (10 * 365.25 days = 315,576,000s).
    uint64 internal constant VEST_10Y = 315_576_000;

    /// @notice 100-year vesting preset (100 * 365.25 days = 25 four-year eras = 3,155,760,000s).
    uint64 internal constant VEST_100Y = 3_155_760_000;

    /// @notice Canonical LUX 100-year / 10-year schedule epoch start (2020-01-01T00:00:00Z).
    uint64 internal constant LUX_GENESIS_START = 1_577_836_800;

    /// @notice Bootstrap 1/1 Safe owner across lux.network, zoo.network, and hanzo.network.
    address internal constant BOOTSTRAP_SAFE_OWNER = 0x9011E888251AB053B7bD1cdB598Db4f9DEd94714;

    /// @notice Canonical Hanzo DAO Timelock address on chain 36963.
    address internal constant HANZO_DAO_TIMELOCK = 0x940fDFaEF5707529f868C777352917850A5F7339;

    /// @notice Canonical Hanzo Industries, Inc. Safe (1/1 0x9011 bootstrap) on chain 36963.
    address internal constant HANZO_CORP_SAFE = 0xf20a4A55C634F793CB69173768Dd948B15A65915;
}

/// @title LinearVestingVaultV1
/// @notice Non-upgradeable native-coin and ERC-20 vesting vault supporting four pure-integer curves:
///         - `Curve.LINEAR`: Straight-line linear vesting over `DURATION` (used for 5% / `VEST_4Y` operating company).
///         - `Curve.HALVING_4Y`: 4-year halving super-cycle (`ERA_4Y_SECONDS = 126,230,400s = 1,461 days`,
///           Era k vests `allocation / 2^(k+1)`, piecewise-linear within each era, residual dust released at `DURATION`).
///         - `Curve.HALVING_1Y`: Annual halving (`0.5x` every `YEAR_SECONDS = 31,557,600s`: Year 1 = 50%,
///           Year 2 = 75%, Year 3 = 87.5%, Year 4 = 93.75%, Year 7 = 99.21875%, residual dust released cleanly
///           at `START + DURATION`, e.g. `1/1024 = 0.0977%` at `VEST_10Y` or `1/2^100` at `VEST_100Y`).
///         - `Curve.HALVING_4Y_ANNUAL_STEP`: Outer 4-year halving super-cycle (`allocation / 2^(k+1)`) nested
///           with 4 annual `2^(-1/4)` step-down sub-cycles (`YEAR_SECONDS = 31,557,600s`) using exact integer
///           basis-point weights `[3182, 2676, 2250, 1892]` (sum = 10,000 bps): Year 1 = 15.91%, Year 2 = 13.38%
///           (cum 29.29%), Year 3 = 11.25% (cum 40.54%), Year 4 = 9.46% (cum exact 50.00%), Year 5 = 7.955%
///           (exact 0.5x Year 1, cum 57.955%), Year 8 = 75.00%, Year 12 = 87.50%, residual dust released at `DURATION`.
///         Supports optional cliff, permissionless release to `beneficiary`, beneficiary-only Safe rotation
///         (`transferBeneficiary`), and beneficiary-only 1-click claim into a 4-year rolling `veSI` locker
///         (`releaseAndAutoStake`).
/// @dev Immutables fix `START`, `DURATION`, `CLIFF`, and `CURVE` at deployment; there is no admin key,
///      no pause, no acceleration, and no clawback.
contract LinearVestingVaultV1 is ReentrancyGuard {
    using SafeERC20 for IERC20;

    // -------------------------------------------------------------------------
    // Types & Constants
    // -------------------------------------------------------------------------

    enum Curve {
        LINEAR,
        HALVING_4Y,
        HALVING_1Y,
        HALVING_4Y_ANNUAL_STEP
    }

    /// @notice Mean Julian year (365.25 days = 31,557,600s).
    uint64 public constant YEAR_SECONDS = 31_557_600;

    /// @notice 4-year halving super-cycle / Company vest preset (4 * 365.25 days = 1,461 days = 126,230,400s).
    uint64 public constant VEST_4Y = 126_230_400;

    /// @notice 10-year unlock preset (10 * 365.25 days = 315,576,000s).
    uint64 public constant VEST_10Y = 315_576_000;

    /// @notice 100-year DAO unlock preset (100 * 365.25 days = 25 four-year eras = 3,155,760,000s).
    uint64 public constant VEST_100Y = 3_155_760_000;

    /// @notice Exact integer bps weights for annual `2^(-1/4)` sub-steps inside each 4-year era (sum = 10,000).
    uint16 public constant WEIGHT_BPS_DENOMINATOR = 10_000;
    uint16 public constant ANNUAL_STEP_Y0_BPS = 3182;
    uint16 public constant ANNUAL_STEP_Y1_BPS = 2676;
    uint16 public constant ANNUAL_STEP_Y2_BPS = 2250;
    uint16 public constant ANNUAL_STEP_Y3_BPS = 1892;

    // -------------------------------------------------------------------------
    // Immutables
    // -------------------------------------------------------------------------

    /// @notice Unix timestamp at which vesting begins.
    uint64 public immutable START;

    /// @notice Total vesting duration in seconds (> 0). At `START + DURATION`, 100% is vested.
    uint64 public immutable DURATION;

    /// @notice Cliff offset from `START` in seconds (0 = no cliff, <= `DURATION`).
    uint64 public immutable CLIFF;

    /// @notice Emission curve (`LINEAR`, `HALVING_4Y`, `HALVING_1Y`, or `HALVING_4Y_ANNUAL_STEP`).
    Curve public immutable CURVE;

    // -------------------------------------------------------------------------
    // State
    // -------------------------------------------------------------------------

    /// @notice Current recipient of released funds; sole authority to rotate itself or auto-stake.
    address public beneficiary;

    /// @notice Cumulative native coin released from this vault.
    uint256 public released;

    /// @notice Cumulative ERC-20 tokens released per token address.
    mapping(address => uint256) public erc20Released;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event NativeFunded(address indexed sender, uint256 amount);
    event NativeReleased(address indexed beneficiary, uint256 amount);
    event ERC20Released(address indexed token, address indexed beneficiary, uint256 amount);
    event ReleasedAndAutoStaked(address indexed beneficiary, address indexed locker, uint256 amount);
    event BeneficiaryTransferred(address indexed previousBeneficiary, address indexed newBeneficiary);

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error ZeroAddress();
    error ZeroDuration();
    error CliffExceedsDuration(uint64 cliff, uint64 duration);
    error NotBeneficiary();
    error NothingToRelease();
    error NativeTransferFailed();

    // -------------------------------------------------------------------------
    // Construction
    // -------------------------------------------------------------------------

    /// @param beneficiary_ Initial beneficiary (DAO Safe / Timelock or Operating Company Safe).
    /// @param start_ Unix timestamp when vesting begins.
    /// @param duration_ Total vesting length in seconds (> 0; e.g. `VEST_4Y`, `VEST_10Y`, `VEST_100Y`).
    /// @param cliff_ Optional cliff length in seconds (default 0; must be <= `duration_`).
    /// @param curve_ Vesting schedule curve (`LINEAR`, `HALVING_4Y`, `HALVING_1Y`, or `HALVING_4Y_ANNUAL_STEP`).
    constructor(address beneficiary_, uint64 start_, uint64 duration_, uint64 cliff_, Curve curve_) payable {
        if (beneficiary_ == address(0)) revert ZeroAddress();
        if (duration_ == 0) revert ZeroDuration();
        if (cliff_ > duration_) revert CliffExceedsDuration(cliff_, duration_);

        beneficiary = beneficiary_;
        START = start_;
        DURATION = duration_;
        CLIFF = cliff_;
        CURVE = curve_;

        if (msg.value != 0) {
            emit NativeFunded(msg.sender, msg.value);
        }
    }

    /// @notice Accepts native coin funding or top-ups into the vesting allocation.
    receive() external payable {
        if (msg.value != 0) {
            emit NativeFunded(msg.sender, msg.value);
        }
    }

    // -------------------------------------------------------------------------
    // Views
    // -------------------------------------------------------------------------

    /// @notice Unix timestamp when vesting reaches 100%.
    function end() external view returns (uint256) {
        return uint256(START) + uint256(DURATION);
    }

    /// @notice Unix timestamp when the cliff unlocks (`START` when `CLIFF == 0`).
    function cliffEnd() external view returns (uint256) {
        return uint256(START) + uint256(CLIFF);
    }

    /// @notice Total native coin vested at timestamp `ts`.
    function vestedAmount(uint64 ts) public view returns (uint256) {
        return _vestingSchedule(address(this).balance + released, ts);
    }

    /// @notice Total ERC-20 `token` vested at timestamp `ts`.
    function vestedAmount(address token, uint64 ts) public view returns (uint256) {
        return _vestingSchedule(IERC20(token).balanceOf(address(this)) + erc20Released[token], ts);
    }

    /// @notice Native coin currently vested and available to release.
    function releasable() public view returns (uint256) {
        uint256 vested = vestedAmount(uint64(block.timestamp));
        return vested > released ? vested - released : 0;
    }

    /// @notice ERC-20 `token` currently vested and available to release.
    function releasable(address token) public view returns (uint256) {
        uint256 vested = vestedAmount(token, uint64(block.timestamp));
        uint256 alreadyReleased = erc20Released[token];
        return vested > alreadyReleased ? vested - alreadyReleased : 0;
    }

    // -------------------------------------------------------------------------
    // Release & Auto-Stake
    // -------------------------------------------------------------------------

    /// @notice Permissionlessly pushes all currently releasable native coin to `beneficiary`.
    function release() external nonReentrant returns (uint256 amount) {
        amount = releasable();
        if (amount == 0) revert NothingToRelease();

        released += amount;
        address recipient = beneficiary;

        (bool ok,) = payable(recipient).call{value: amount}("");
        if (!ok) revert NativeTransferFailed();

        emit NativeReleased(recipient, amount);
    }

    /// @notice Permissionlessly pushes all currently releasable ERC-20 `token` to `beneficiary`.
    function release(address token) external nonReentrant returns (uint256 amount) {
        if (token == address(0)) revert ZeroAddress();
        amount = releasable(token);
        if (amount == 0) revert NothingToRelease();

        erc20Released[token] += amount;
        address recipient = beneficiary;

        IERC20(token).safeTransfer(recipient, amount);

        emit ERC20Released(token, recipient, amount);
    }

    /// @notice Beneficiary-only 1-click claim of releasable native $AI directly into `locker.sweep()`,
    ///         converting AI -> WAI -> SI -> 4-year rolling veSI in a single transaction.
    function releaseAndAutoStake(IVeLocker locker) external nonReentrant returns (uint256 amount) {
        if (msg.sender != beneficiary) revert NotBeneficiary();
        if (address(locker) == address(0)) revert ZeroAddress();

        amount = releasable();
        if (amount == 0) revert NothingToRelease();

        released += amount;

        (bool ok,) = payable(address(locker)).call{value: amount}("");
        if (!ok) revert NativeTransferFailed();

        locker.sweep();

        emit ReleasedAndAutoStaked(beneficiary, address(locker), amount);
    }

    // -------------------------------------------------------------------------
    // Beneficiary Rotation
    // -------------------------------------------------------------------------

    /// @notice Rotates `beneficiary` (e.g. bootstrap 1/1 0x9011 Safe -> Zoo Labs Foundation Inc / DAO
    ///         or Hanzo/Lux/Zoo Industries, Inc. multisig). Strictly callable by the current `beneficiary`.
    function transferBeneficiary(address newBeneficiary) external {
        if (msg.sender != beneficiary) revert NotBeneficiary();
        if (newBeneficiary == address(0)) revert ZeroAddress();

        address previous = beneficiary;
        beneficiary = newBeneficiary;

        emit BeneficiaryTransferred(previous, newBeneficiary);
    }

    // -------------------------------------------------------------------------
    // Internal Schedule
    // -------------------------------------------------------------------------

    function _vestingSchedule(uint256 totalAllocation, uint64 ts) internal view returns (uint256) {
        uint256 t = uint256(ts);
        uint256 start_ = uint256(START);
        if (t < start_ + uint256(CLIFF)) {
            return 0;
        }
        uint256 duration_ = uint256(DURATION);
        if (t >= start_ + duration_) {
            return totalAllocation;
        }

        uint256 elapsed = t - start_;
        if (CURVE == Curve.LINEAR) {
            return Math.mulDiv(totalAllocation, elapsed, duration_);
        }

        if (CURVE == Curve.HALVING_1Y) {
            uint256 yr = elapsed / YEAR_SECONDS;
            uint256 withinYr = elapsed % YEAR_SECONDS;
            uint256 remainingAtYrStart = yr >= 256 ? 0 : (totalAllocation >> yr);
            uint256 completedYr = totalAllocation - remainingAtYrStart;
            uint256 yrBudget = remainingAtYrStart >> 1;
            return completedYr + Math.mulDiv(yrBudget, withinYr, YEAR_SECONDS);
        }

        // Both HALVING_4Y and HALVING_4Y_ANNUAL_STEP share the outer 4-year halving super-cycle:
        // Era k (0-indexed) lasts VEST_4Y (126,230,400s) and allocates totalAllocation / 2^(k+1).
        uint256 era = elapsed / VEST_4Y;
        uint256 withinEra = elapsed % VEST_4Y;

        uint256 remainingAtEraStart = era >= 256 ? 0 : (totalAllocation >> era);
        uint256 completed = totalAllocation - remainingAtEraStart;
        uint256 eraBudget = remainingAtEraStart >> 1;

        if (CURVE == Curve.HALVING_4Y) {
            return completed + Math.mulDiv(eraBudget, withinEra, VEST_4Y);
        }

        // Curve.HALVING_4Y_ANNUAL_STEP: 4 annual 2^(-1/4) sub-steps per 4-year era with exact
        // integer bps weights [3182, 2676, 2250, 1892] (sum = 10,000 exact).
        uint256 subYear = withinEra / YEAR_SECONDS; // 0, 1, 2, or 3
        uint256 withinSub = withinEra % YEAR_SECONDS;

        (uint256 prevBps, uint256 curBps) = _annualStepWeights(subYear);
        uint256 prevVestedInEra = Math.mulDiv(eraBudget, prevBps, WEIGHT_BPS_DENOMINATOR);
        uint256 nextVestedInEra = Math.mulDiv(eraBudget, prevBps + curBps, WEIGHT_BPS_DENOMINATOR);
        uint256 subBudget = nextVestedInEra - prevVestedInEra;

        return completed + prevVestedInEra + Math.mulDiv(subBudget, withinSub, YEAR_SECONDS);
    }

    function _annualStepWeights(uint256 subYear) internal pure returns (uint256 prevBps, uint256 curBps) {
        if (subYear == 0) return (0, ANNUAL_STEP_Y0_BPS);
        if (subYear == 1) return (ANNUAL_STEP_Y0_BPS, ANNUAL_STEP_Y1_BPS);
        if (subYear == 2) return (uint256(ANNUAL_STEP_Y0_BPS) + ANNUAL_STEP_Y1_BPS, ANNUAL_STEP_Y2_BPS);
        return (uint256(ANNUAL_STEP_Y0_BPS) + ANNUAL_STEP_Y1_BPS + ANNUAL_STEP_Y2_BPS, ANNUAL_STEP_Y3_BPS);
    }
}
