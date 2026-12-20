// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

/// @title HMMMath
/// @notice Pure integer arithmetic for the Hamiltonian Market Maker (HIP-0008).
/// @dev Enforces the symmetric constant-product logarithmic Hamiltonian
///      `H(x, y) = ln(x) + ln(y) = const <=> x * y = k` with checked wide-integer
///      (`Math.mulDiv`) math and conservative rounding:
///      - swap outputs round down (`Floor`),
///      - required swap inputs round up (`Ceil`),
///      - invariant conservation guarantees `(x * BPS + dx * (BPS - f)) * (y - dy) >= x * y * BPS`,
///        hence post-swap full-reserve product strictly satisfies `x' * y' >= x * y`.
///      HMM is pure price discovery and exchange: it never mints underlying assets.
library HMMMath {
    /// @notice Basis points denominator (100% = 10_000 bps).
    uint256 internal constant BPS = 10_000;

    /// @notice Fixed-point scalar for spot and TWAP price queries (1e18).
    uint256 internal constant WAD = 1e18;

    /// @notice Genesis swap fee in basis points (0.30%; 0 bps protocol / 30 bps LP).
    uint256 internal constant GENESIS_FEE_BPS = 30;

    /// @notice Genesis protocol fee share in basis points (0 bps at genesis).
    uint256 internal constant GENESIS_PROTOCOL_FEE_BPS = 0;

    /// @notice Genesis LP fee share in basis points (30 bps at genesis).
    uint256 internal constant GENESIS_LP_FEE_BPS = 30;

    /// @notice Maximum governable swap fee in basis points (1.00%).
    uint256 internal constant MAX_FEE_BPS = 100;

    /// @notice Genesis TWAP oracle observation window (30 minutes).
    uint256 internal constant GENESIS_TWAP_WINDOW = 30 minutes;

    /// @notice Genesis DAO governance timelock floor (48 hours).
    uint256 internal constant GENESIS_DAO_TIMELOCK = 48 hours;

    error ZeroAmount();
    error ZeroReserves();
    error InsufficientLiquidity();
    error InvalidFeeBps(uint256 feeBps);
    error SlippageExceeded(uint256 amountOut, uint256 minAmountOut);

    /// @notice Computes exact-input swap output using checked wide arithmetic, rounding down.
    /// @param amountIn_ Input token amount supplied to the pool (> 0).
    /// @param reserveIn Current pool reserve of the input token (> 0).
    /// @param reserveOut Current pool reserve of the output token (> 0).
    /// @param feeBps Swap fee in basis points (`0 <= feeBps < 10_000`).
    /// @return out Maximum integer output permitted by the constant-product invariant.
    function amountOut(
        uint256 amountIn_,
        uint256 reserveIn,
        uint256 reserveOut,
        uint256 feeBps
    )
        internal
        pure
        returns (uint256 out)
    {
        if (amountIn_ == 0) revert ZeroAmount();
        if (reserveIn == 0 || reserveOut == 0) revert ZeroReserves();
        if (feeBps >= BPS) revert InvalidFeeBps(feeBps);

        uint256 netFactor = BPS - feeBps;
        uint256 netIn = amountIn_ * netFactor;
        uint256 denom = reserveIn * BPS + netIn;
        out = Math.mulDiv(netIn, reserveOut, denom, Math.Rounding.Floor);
    }

    /// @notice Computes exact-input swap output and enforces `out >= minAmountOut`.
    function amountOutChecked(
        uint256 amountIn_,
        uint256 reserveIn,
        uint256 reserveOut,
        uint256 feeBps,
        uint256 minAmountOut
    )
        internal
        pure
        returns (uint256 out)
    {
        out = amountOut(amountIn_, reserveIn, reserveOut, feeBps);
        if (out < minAmountOut) revert SlippageExceeded(out, minAmountOut);
    }

    /// @notice Computes exact-output required input using checked wide arithmetic, rounding up.
    /// @param amountOut_ Desired output token amount (`0 < amountOut_ < reserveOut`).
    /// @param reserveIn Current pool reserve of the input token (> 0).
    /// @param reserveOut Current pool reserve of the output token (> 0).
    /// @param feeBps Swap fee in basis points (`0 <= feeBps < 10_000`).
    /// @return requiredIn Minimum integer input that preserves the constant-product invariant.
    function amountIn(
        uint256 amountOut_,
        uint256 reserveIn,
        uint256 reserveOut,
        uint256 feeBps
    )
        internal
        pure
        returns (uint256 requiredIn)
    {
        if (amountOut_ == 0) revert ZeroAmount();
        if (reserveIn == 0 || reserveOut == 0) revert ZeroReserves();
        if (amountOut_ >= reserveOut) revert InsufficientLiquidity();
        if (feeBps >= BPS) revert InvalidFeeBps(feeBps);

        uint256 netFactor = BPS - feeBps;
        uint256 numeratorFactor = reserveIn * BPS;
        uint256 denom = (reserveOut - amountOut_) * netFactor;
        requiredIn = Math.mulDiv(numeratorFactor, amountOut_, denom, Math.Rounding.Ceil);
    }

    /// @notice Marginal spot price `P = reserveY / reserveX` scaled by `WAD` (1e18).
    function spotPriceWad(uint256 reserveX, uint256 reserveY) internal pure returns (uint256 priceWad) {
        if (reserveX == 0 || reserveY == 0) revert ZeroReserves();
        priceWad = Math.mulDiv(reserveY, WAD, reserveX, Math.Rounding.Floor);
    }

    /// @notice Exact 512-bit verification that a swap conserves the fee-adjusted constant-product
    ///         invariant: `(reserveIn * BPS + amountIn * (BPS - feeBps)) * (reserveOut - amountOut)
    ///         >= reserveIn * reserveOut * BPS`.
    /// @dev Uses the exact integer equivalence `A * B >= C * D <=> floor(A * B / D) >= C` for all
    ///      positive integers A, B, C, D, avoiding 256-bit overflow while remaining bit-exact.
    function verifyInvariant(
        uint256 reserveIn,
        uint256 reserveOut,
        uint256 amountIn_,
        uint256 amountOut_,
        uint256 feeBps
    )
        internal
        pure
        returns (bool)
    {
        if (reserveIn == 0 || reserveOut == 0 || amountOut_ >= reserveOut || feeBps >= BPS) {
            return false;
        }
        uint256 netX = reserveIn * BPS + amountIn_ * (BPS - feeBps);
        uint256 newY = reserveOut - amountOut_;
        return Math.mulDiv(netX, newY, reserveOut, Math.Rounding.Floor) >= reserveIn * BPS;
    }

    /// @notice Exact 512-bit verification that post-swap reserves satisfy `x' * y' >= x * y`.
    function verifyReserveProduct(
        uint256 reserveXBefore,
        uint256 reserveYBefore,
        uint256 reserveXAfter,
        uint256 reserveYAfter
    )
        internal
        pure
        returns (bool)
    {
        if (reserveXBefore == 0 || reserveYBefore == 0 || reserveXAfter == 0 || reserveYAfter == 0) {
            return false;
        }
        return Math.mulDiv(reserveXAfter, reserveYAfter, reserveYBefore, Math.Rounding.Floor) >= reserveXBefore;
    }
}
