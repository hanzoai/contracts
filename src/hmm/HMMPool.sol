// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {HMMMath} from "./HMMMath.sol";

/// @title HMMPool
/// @notice Constant-product logarithmic Hamiltonian AMM pool (HIP-0008) for ERC-20 / wrapped
///         ERC-1155 compute credits (`GPU-hr`, `tok/s`, `VRAM`), `.hmem` bulk call-credit tokens,
///         and `$AI` <-> `$SI` pairs on Hanzo L1 (chainID 36963).
/// @dev Enforces CEI + storage reentrancy lock, minimum-liquidity dead-share lock against
///      inflation attacks, exact `x' * y' >= x * y` post-swap invariant conservation, a 30-minute
///      cumulative TWAP oracle, and a 48-hour `$SI` Governor Timelock for fee updates.
///      Strictly post-quantum compatible (no `ecrecover` or classical permit assumptions).
contract HMMPool is ERC20, ReentrancyGuard {
    using SafeERC20 for IERC20;

    /// @notice Minimum LP shares permanently locked at `DEAD_ADDRESS` on first deposit.
    uint256 public constant MINIMUM_LIQUIDITY = 1000;

    /// @notice Sink address holding permanently locked minimum liquidity shares.
    address public constant DEAD_ADDRESS = address(0x000000000000000000000000000000000000dEaD);

    /// @notice Ring-buffer capacity for TWAP observations (256 * 15s = 64m > 30m window).
    uint16 internal constant OBSERVATION_CARDINALITY = 256;

    /// @notice Minimum interval between ring-buffer writes to prevent window eviction.
    uint64 internal constant OBSERVATION_MIN_INTERVAL = 15;

    struct Observation {
        uint64 timestamp;
        uint256 price0Cumulative;
        uint256 price1Cumulative;
    }

    struct PendingFeeUpdate {
        uint256 feeBps;
        uint256 protocolFeeBps;
        uint64 executableAt;
        bool pending;
    }

    address public immutable factory;
    address public immutable token0;
    address public immutable token1;

    string public resourceKind;

    uint256 public reserve0;
    uint256 public reserve1;
    uint64 public blockTimestampLast;

    uint256 public price0CumulativeLast;
    uint256 public price1CumulativeLast;

    address public governor;
    address public treasury;

    uint256 public feeBps;
    uint256 public protocolFeeBps;
    PendingFeeUpdate public pendingFeeUpdate;

    Observation[256] internal _observations;
    uint16 internal _obsIndex;
    uint16 internal _obsCount;

    event LiquidityAdded(
        address indexed provider, uint256 amount0, uint256 amount1, uint256 lpMinted, uint256 reserve0, uint256 reserve1
    );
    event LiquidityRemoved(
        address indexed provider, uint256 lpBurned, uint256 amount0, uint256 amount1, uint256 reserve0, uint256 reserve1
    );
    event Swap(
        address indexed sender,
        address indexed recipient,
        address indexed tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 protocolFee
    );
    event FeeUpdateProposed(uint256 feeBps, uint256 protocolFeeBps, uint64 executableAt);
    event FeeUpdateExecuted(uint256 feeBps, uint256 protocolFeeBps);
    event FeeUpdateCancelled(uint256 feeBps, uint256 protocolFeeBps);
    event TreasuryUpdated(address indexed oldTreasury, address indexed newTreasury);
    event GovernorTransferred(address indexed oldGovernor, address indexed newGovernor);

    error ZeroAddress();
    error IdenticalTokens();
    error InvalidToken(address token);
    error NotGovernor();
    error InsufficientInitialLiquidity();
    error InsufficientLiquidityBurned();
    error SlippageExceeded(uint256 actual, uint256 minimum);
    error InvariantViolation();
    error FeeTooHigh(uint256 feeBps, uint256 maxFeeBps);
    error ProtocolFeeTooHigh(uint256 protocolFeeBps, uint256 maxProtocolFeeBps);
    error NoPendingFeeUpdate();
    error TimelockNotElapsed(uint64 currentTimestamp, uint64 executableAt);
    error InvalidWindow();

    modifier onlyGovernor() {
        if (msg.sender != governor) revert NotGovernor();
        _;
    }

    constructor(
        address token0_,
        address token1_,
        string memory resourceKind_,
        address governor_,
        address treasury_
    )
        ERC20(string.concat("Hanzo HMM LP: ", resourceKind_), "HMM-LP")
    {
        if (token0_ == address(0) || token1_ == address(0) || governor_ == address(0) || treasury_ == address(0)) {
            revert ZeroAddress();
        }
        if (token0_ == token1_) revert IdenticalTokens();

        factory = msg.sender;
        token0 = token0_;
        token1 = token1_;
        resourceKind = resourceKind_;
        governor = governor_;
        treasury = treasury_;
        feeBps = HMMMath.GENESIS_FEE_BPS;
        protocolFeeBps = HMMMath.GENESIS_PROTOCOL_FEE_BPS;
        blockTimestampLast = uint64(block.timestamp);
    }

    /// @notice Adds balanced liquidity and mints LP shares.
    /// @dev First deposit permanently locks `MINIMUM_LIQUIDITY` shares to `DEAD_ADDRESS` to prevent
    ///      share-inflation attacks. Subsequent deposits pull optimal ratio-matched amounts.
    function addLiquidity(
        uint256 amount0,
        uint256 amount1,
        uint256 minLpOut
    )
        external
        nonReentrant
        returns (uint256 lpOut)
    {
        if (amount0 == 0 || amount1 == 0) revert HMMMath.ZeroAmount();

        uint256 supply = totalSupply();
        uint256 r0 = reserve0;
        uint256 r1 = reserve1;

        uint256 pull0 = amount0;
        uint256 pull1 = amount1;

        if (supply > 0) {
            uint256 amount1Optimal = Math.mulDiv(amount0, r1, r0, Math.Rounding.Ceil);
            if (amount1Optimal <= amount1) {
                pull1 = amount1Optimal;
            } else {
                uint256 amount0Optimal = Math.mulDiv(amount1, r0, r1, Math.Rounding.Ceil);
                pull0 = amount0Optimal;
            }
        }

        uint256 in0 = _pullToken(token0, msg.sender, pull0);
        uint256 in1 = _pullToken(token1, msg.sender, pull1);
        if (in0 == 0 || in1 == 0) revert HMMMath.ZeroAmount();

        if (supply == 0) {
            uint256 rootK = _sqrtProduct(in0, in1);
            if (rootK <= MINIMUM_LIQUIDITY) revert InsufficientInitialLiquidity();
            lpOut = rootK - MINIMUM_LIQUIDITY;
            if (lpOut < minLpOut) revert SlippageExceeded(lpOut, minLpOut);
            _mint(DEAD_ADDRESS, MINIMUM_LIQUIDITY);
            _mint(msg.sender, lpOut);
        } else {
            uint256 lp0 = Math.mulDiv(in0, supply, r0, Math.Rounding.Floor);
            uint256 lp1 = Math.mulDiv(in1, supply, r1, Math.Rounding.Floor);
            lpOut = Math.min(lp0, lp1);
            if (lpOut == 0 || lpOut < minLpOut) revert SlippageExceeded(lpOut, minLpOut);
            _mint(msg.sender, lpOut);
        }

        _update(r0 + in0, r1 + in1);
        emit LiquidityAdded(msg.sender, in0, in1, lpOut, reserve0, reserve1);
    }

    /// @notice Burns LP shares and withdraws proportional reserves.
    function removeLiquidity(
        uint256 lpAmount,
        uint256 minAmount0,
        uint256 minAmount1
    )
        external
        nonReentrant
        returns (uint256 amount0, uint256 amount1)
    {
        if (lpAmount == 0) revert HMMMath.ZeroAmount();

        uint256 supply = totalSupply();
        uint256 r0 = reserve0;
        uint256 r1 = reserve1;
        if (r0 == 0 || r1 == 0) revert HMMMath.ZeroReserves();

        amount0 = Math.mulDiv(lpAmount, r0, supply, Math.Rounding.Floor);
        amount1 = Math.mulDiv(lpAmount, r1, supply, Math.Rounding.Floor);
        if (amount0 == 0 || amount1 == 0) revert InsufficientLiquidityBurned();
        if (amount0 < minAmount0) revert SlippageExceeded(amount0, minAmount0);
        if (amount1 < minAmount1) revert SlippageExceeded(amount1, minAmount1);

        // Effects before interactions (CEI).
        _burn(msg.sender, lpAmount);
        _update(r0 - amount0, r1 - amount1);

        IERC20(token0).safeTransfer(msg.sender, amount0);
        IERC20(token1).safeTransfer(msg.sender, amount1);

        emit LiquidityRemoved(msg.sender, lpAmount, amount0, amount1, reserve0, reserve1);
    }

    /// @notice Swaps an exact input amount of `tokenIn` for the paired token, enforcing
    ///         `HMMMath.amountOut`, strict `x' * y' >= x * y` conservation, and TWAP updates.
    function swap(
        address tokenIn,
        uint256 amountIn,
        uint256 minAmountOut,
        address recipient
    )
        external
        nonReentrant
        returns (uint256 amountOut)
    {
        if (amountIn == 0) revert HMMMath.ZeroAmount();
        if (recipient == address(0)) revert ZeroAddress();

        bool zeroForOne;
        if (tokenIn == token0) {
            zeroForOne = true;
        } else if (tokenIn == token1) {
            zeroForOne = false;
        } else {
            revert InvalidToken(tokenIn);
        }

        uint256 rIn = zeroForOne ? reserve0 : reserve1;
        uint256 rOut = zeroForOne ? reserve1 : reserve0;
        if (rIn == 0 || rOut == 0) revert HMMMath.ZeroReserves();

        uint256 actualIn = _pullToken(tokenIn, msg.sender, amountIn);
        if (actualIn == 0) revert HMMMath.ZeroAmount();

        uint256 currentFeeBps = feeBps;
        amountOut = HMMMath.amountOutChecked(actualIn, rIn, rOut, currentFeeBps, minAmountOut);

        uint256 currentProtocolFeeBps = protocolFeeBps;
        uint256 protocolFee = currentProtocolFeeBps > 0
            ? Math.mulDiv(actualIn, currentProtocolFeeBps, HMMMath.BPS, Math.Rounding.Floor)
            : 0;
        uint256 poolIn = actualIn - protocolFee;

        uint256 newRIn = rIn + poolIn;
        uint256 newROut = rOut - amountOut;

        // Enforce both fee-adjusted Hamiltonian conservation and strict reserve product x' * y' >= x * y.
        if (!HMMMath.verifyInvariant(rIn, rOut, actualIn, amountOut, currentFeeBps)) {
            revert InvariantViolation();
        }
        if (!HMMMath.verifyReserveProduct(rIn, rOut, newRIn, newROut)) {
            revert InvariantViolation();
        }

        address tokenOut = zeroForOne ? token1 : token0;

        // Effects before outbound interactions (CEI).
        if (zeroForOne) {
            _update(newRIn, newROut);
        } else {
            _update(newROut, newRIn);
        }

        if (protocolFee > 0) {
            IERC20(tokenIn).safeTransfer(treasury, protocolFee);
        }
        IERC20(tokenOut).safeTransfer(recipient, amountOut);

        emit Swap(msg.sender, recipient, tokenIn, tokenOut, actualIn, amountOut, protocolFee);
    }

    /// @notice Proposes a fee update subject to the 48-hour `$SI` Governor Timelock.
    function proposeFeeUpdate(uint256 newFeeBps, uint256 newProtocolFeeBps) external onlyGovernor {
        if (newFeeBps > HMMMath.MAX_FEE_BPS) revert FeeTooHigh(newFeeBps, HMMMath.MAX_FEE_BPS);
        uint256 maxProtocol = newFeeBps / 2;
        if (newProtocolFeeBps > maxProtocol) revert ProtocolFeeTooHigh(newProtocolFeeBps, maxProtocol);

        uint64 executableAt = uint64(block.timestamp + HMMMath.GENESIS_DAO_TIMELOCK);
        pendingFeeUpdate = PendingFeeUpdate({
            feeBps: newFeeBps, protocolFeeBps: newProtocolFeeBps, executableAt: executableAt, pending: true
        });
        emit FeeUpdateProposed(newFeeBps, newProtocolFeeBps, executableAt);
    }

    /// @notice Executes a pending fee update after the 48-hour `$SI` timelock has elapsed.
    function executeFeeUpdate() external onlyGovernor {
        PendingFeeUpdate memory p = pendingFeeUpdate;
        if (!p.pending) revert NoPendingFeeUpdate();
        if (block.timestamp < p.executableAt) {
            revert TimelockNotElapsed(uint64(block.timestamp), p.executableAt);
        }

        delete pendingFeeUpdate;
        feeBps = p.feeBps;
        protocolFeeBps = p.protocolFeeBps;
        emit FeeUpdateExecuted(p.feeBps, p.protocolFeeBps);
    }

    /// @notice Cancels a pending fee update before execution.
    function cancelFeeUpdate() external onlyGovernor {
        PendingFeeUpdate memory p = pendingFeeUpdate;
        if (!p.pending) revert NoPendingFeeUpdate();
        delete pendingFeeUpdate;
        emit FeeUpdateCancelled(p.feeBps, p.protocolFeeBps);
    }

    /// @notice Updates the `$SI` protocol fee treasury address.
    function setTreasury(address newTreasury) external onlyGovernor {
        if (newTreasury == address(0)) revert ZeroAddress();
        address old = treasury;
        treasury = newTreasury;
        emit TreasuryUpdated(old, newTreasury);
    }

    /// @notice Transfers pool governance to a new `$SI` Timelock / Governor executor.
    function transferGovernor(address newGovernor) external onlyGovernor {
        if (newGovernor == address(0)) revert ZeroAddress();
        address old = governor;
        governor = newGovernor;
        emit GovernorTransferred(old, newGovernor);
    }

    /// @notice Quotes exact-input swap output at current pool reserves and fee.
    function quoteAmountOut(address tokenIn, uint256 amountIn) external view returns (uint256) {
        if (tokenIn == token0) return HMMMath.amountOut(amountIn, reserve0, reserve1, feeBps);
        if (tokenIn == token1) return HMMMath.amountOut(amountIn, reserve1, reserve0, feeBps);
        revert InvalidToken(tokenIn);
    }

    /// @notice Quotes exact-output required input at current pool reserves and fee.
    function quoteAmountIn(address tokenOut, uint256 amountOut) external view returns (uint256) {
        if (tokenOut == token1) return HMMMath.amountIn(amountOut, reserve0, reserve1, feeBps);
        if (tokenOut == token0) return HMMMath.amountIn(amountOut, reserve1, reserve0, feeBps);
        revert InvalidToken(tokenOut);
    }

    /// @notice Returns current pool reserves and last update timestamp.
    function getReserves() external view returns (uint256, uint256, uint64) {
        return (reserve0, reserve1, blockTimestampLast);
    }

    /// @notice Returns marginal spot prices (`token0` in `token1`, `token1` in `token0`), WAD-scaled.
    function spotPrices() external view returns (uint256 price0Wad, uint256 price1Wad) {
        price0Wad = HMMMath.spotPriceWad(reserve0, reserve1);
        price1Wad = HMMMath.spotPriceWad(reserve1, reserve0);
    }

    /// @notice Returns the 30-minute time-weighted average prices (`token0` in `token1`, `token1` in `token0`), WAD.
    function twap30m() external view returns (uint256 twap0Wad, uint256 twap1Wad) {
        return twap(HMMMath.GENESIS_TWAP_WINDOW);
    }

    /// @notice Returns the time-weighted average prices over `windowSeconds`, WAD-scaled.
    /// @dev Interpolates linearly between bracketing observations when `target = now - windowSeconds`
    ///      falls strictly between two stored checkpoints. If pool age is shorter than `windowSeconds`,
    ///      computes the exact elapsed TWAP since the earliest observation (or spot price at `dt == 0`).
    function twap(uint256 windowSeconds) public view returns (uint256 twap0Wad, uint256 twap1Wad) {
        if (windowSeconds == 0) revert InvalidWindow();
        if (reserve0 == 0 || reserve1 == 0) revert HMMMath.ZeroReserves();

        uint64 nowTs = uint64(block.timestamp);
        (uint256 nowCum0, uint256 nowCum1) = _currentCumulatives(nowTs);

        uint16 count = _obsCount;
        if (count == 0) {
            return (HMMMath.spotPriceWad(reserve0, reserve1), HMMMath.spotPriceWad(reserve1, reserve0));
        }

        uint64 target = nowTs > windowSeconds ? uint64(nowTs - windowSeconds) : 0;

        // Walk backwards from the latest stored observation to bracket `target`.
        uint256 rightTs = nowTs;
        uint256 rightCum0 = nowCum0;
        uint256 rightCum1 = nowCum1;

        // Include the virtual point at `blockTimestampLast` if newer than the latest stored observation.
        Observation memory latestObs = _observations[_obsIndex];
        if (blockTimestampLast > latestObs.timestamp) {
            if (target >= blockTimestampLast) {
                return _twapBetween(
                    blockTimestampLast, price0CumulativeLast, price1CumulativeLast, nowTs, nowCum0, nowCum1, target
                );
            }
            rightTs = blockTimestampLast;
            rightCum0 = price0CumulativeLast;
            rightCum1 = price1CumulativeLast;
        }

        uint16 idx = _obsIndex;
        for (uint16 i = 0; i < count; ++i) {
            Observation memory obs = _observations[idx];
            if (obs.timestamp <= target) {
                return _twapBetween(
                    obs.timestamp, obs.price0Cumulative, obs.price1Cumulative, rightTs, rightCum0, rightCum1, target
                );
            }
            rightTs = obs.timestamp;
            rightCum0 = obs.price0Cumulative;
            rightCum1 = obs.price1Cumulative;
            idx = idx == 0 ? OBSERVATION_CARDINALITY - 1 : idx - 1;
        }

        // Pool history is younger than `windowSeconds`; compute exact TWAP from earliest observation.
        if (nowTs == rightTs) {
            return (HMMMath.spotPriceWad(reserve0, reserve1), HMMMath.spotPriceWad(reserve1, reserve0));
        }
        uint256 elapsed = nowTs - rightTs;
        unchecked {
            twap0Wad = (nowCum0 - rightCum0) / elapsed;
            twap1Wad = (nowCum1 - rightCum1) / elapsed;
        }
    }

    /// @notice Returns the number of stored TWAP observations.
    function observationCount() external view returns (uint16) {
        return _obsCount;
    }

    function _twapBetween(
        uint256 leftTs,
        uint256 leftCum0,
        uint256 leftCum1,
        uint256 rightTs,
        uint256 rightCum0,
        uint256 rightCum1,
        uint256 target
    )
        internal
        view
        returns (uint256 twap0Wad, uint256 twap1Wad)
    {
        uint64 nowTs = uint64(block.timestamp);
        (uint256 nowCum0, uint256 nowCum1) = _currentCumulatives(nowTs);

        uint256 targetCum0;
        uint256 targetCum1;
        if (target == leftTs || rightTs == leftTs) {
            targetCum0 = leftCum0;
            targetCum1 = leftCum1;
        } else {
            uint256 span = rightTs - leftTs;
            uint256 offset = target - leftTs;
            unchecked {
                targetCum0 = leftCum0 + Math.mulDiv(rightCum0 - leftCum0, offset, span, Math.Rounding.Floor);
                targetCum1 = leftCum1 + Math.mulDiv(rightCum1 - leftCum1, offset, span, Math.Rounding.Floor);
            }
        }

        uint256 elapsed = nowTs - target;
        if (elapsed == 0) {
            return (HMMMath.spotPriceWad(reserve0, reserve1), HMMMath.spotPriceWad(reserve1, reserve0));
        }
        unchecked {
            twap0Wad = (nowCum0 - targetCum0) / elapsed;
            twap1Wad = (nowCum1 - targetCum1) / elapsed;
        }
    }

    function _currentCumulatives(uint64 nowTs) internal view returns (uint256 cum0, uint256 cum1) {
        cum0 = price0CumulativeLast;
        cum1 = price1CumulativeLast;
        uint64 elapsed = nowTs - blockTimestampLast;
        if (elapsed > 0 && reserve0 > 0 && reserve1 > 0) {
            unchecked {
                cum0 += HMMMath.spotPriceWad(reserve0, reserve1) * elapsed;
                cum1 += HMMMath.spotPriceWad(reserve1, reserve0) * elapsed;
            }
        }
    }

    function _update(uint256 newReserve0, uint256 newReserve1) internal {
        uint64 nowTs = uint64(block.timestamp);
        uint64 timeElapsed = nowTs - blockTimestampLast;

        if (timeElapsed > 0 && reserve0 > 0 && reserve1 > 0) {
            unchecked {
                price0CumulativeLast += HMMMath.spotPriceWad(reserve0, reserve1) * timeElapsed;
                price1CumulativeLast += HMMMath.spotPriceWad(reserve1, reserve0) * timeElapsed;
            }
        }

        reserve0 = newReserve0;
        reserve1 = newReserve1;
        blockTimestampLast = nowTs;

        if (_obsCount == 0) {
            _observations[0] = Observation({
                timestamp: nowTs, price0Cumulative: price0CumulativeLast, price1Cumulative: price1CumulativeLast
            });
            _obsIndex = 0;
            _obsCount = 1;
        } else {
            Observation memory last = _observations[_obsIndex];
            if (nowTs >= last.timestamp + OBSERVATION_MIN_INTERVAL) {
                uint16 nextIdx = (_obsIndex + 1) % OBSERVATION_CARDINALITY;
                _observations[nextIdx] = Observation({
                    timestamp: nowTs, price0Cumulative: price0CumulativeLast, price1Cumulative: price1CumulativeLast
                });
                _obsIndex = nextIdx;
                if (_obsCount < OBSERVATION_CARDINALITY) {
                    _obsCount += 1;
                }
            }
        }
    }

    function _pullToken(address token, address from, uint256 amount) internal returns (uint256 received) {
        uint256 balBefore = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(from, address(this), amount);
        received = IERC20(token).balanceOf(address(this)) - balBefore;
    }

    function _sqrtProduct(uint256 x, uint256 y) internal pure returns (uint256) {
        if (x == 0 || y == 0) return 0;
        if (x <= type(uint256).max / y) {
            return Math.sqrt(x * y);
        }
        return Math.sqrt(x) * Math.sqrt(y);
    }
}
