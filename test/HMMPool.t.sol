// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {HMMMath} from "../src/hmm/HMMMath.sol";
import {HMMPool} from "../src/hmm/HMMPool.sol";
import {HMMFactory} from "../src/hmm/HMMFactory.sol";
import {DeployHMM} from "../script/DeployHMM.s.sol";

contract MockERC20 is ERC20 {
    constructor(string memory name_, string memory symbol_) ERC20(name_, symbol_) {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract HMMPoolTest is Test {
    HMMFactory internal factory;
    HMMPool internal pool;
    MockERC20 internal tokenA;
    MockERC20 internal tokenB;
    MockERC20 internal tokenC;
    MockERC20 internal token0;
    MockERC20 internal token1;

    address internal governor = 0x940fDFaEF5707529f868C777352917850A5F7339; // Canonical Hanzo L1 Timelock
    address internal treasury = 0x2fF919BeF0B21DB5F727c8B3689b3ef4a1B9a7A3; // Canonical Hanzo L1 xSI vault
    address internal lp1 = makeAddr("lp1");
    address internal lp2 = makeAddr("lp2");
    address internal trader = makeAddr("trader");
    address internal attacker = makeAddr("attacker");

    function setUp() public {
        vm.warp(1_797_120_000);

        factory = new HMMFactory(governor, treasury, true);
        tokenA = new MockERC20("Wrapped AI", "WAI");
        tokenB = new MockERC20("Hanzo Compute GPU-hr", "GPUHR");
        tokenC = new MockERC20("HMEM Call Credits", "HMEMC");

        address poolAddr = factory.createPool(address(tokenA), address(tokenB), "compute:gpu-hr");
        pool = HMMPool(poolAddr);

        token0 = MockERC20(pool.token0());
        token1 = MockERC20(pool.token1());

        address[4] memory users = [lp1, lp2, trader, attacker];
        for (uint256 i = 0; i < users.length; ++i) {
            token0.mint(users[i], 10_000_000e18);
            token1.mint(users[i], 10_000_000e18);
            vm.startPrank(users[i]);
            token0.approve(address(pool), type(uint256).max);
            token1.approve(address(pool), type(uint256).max);
            vm.stopPrank();
        }
    }

    // -------------------------------------------------------------------------
    // Liquidity & Inflation-Attack Protection
    // -------------------------------------------------------------------------

    function test_addAndRemoveLiquidity() public {
        vm.prank(lp1);
        uint256 minted = pool.addLiquidity(100_000e18, 200_000e18, 1);

        uint256 expectedRoot = Math.sqrt(100_000e18 * 200_000e18);
        assertEq(minted, expectedRoot - pool.MINIMUM_LIQUIDITY());
        assertEq(pool.balanceOf(pool.DEAD_ADDRESS()), pool.MINIMUM_LIQUIDITY());
        assertEq(pool.balanceOf(lp1), minted);
        assertEq(pool.reserve0(), 100_000e18);
        assertEq(pool.reserve1(), 200_000e18);

        // Second LP deposits with excess token1; pool should pull exact optimal ratio.
        uint256 lp2Bal1Before = token1.balanceOf(lp2);
        vm.prank(lp2);
        uint256 minted2 = pool.addLiquidity(50_000e18, 150_000e18, 1);
        assertEq(lp2Bal1Before - token1.balanceOf(lp2), 100_000e18);
        assertEq(pool.reserve0(), 150_000e18);
        assertEq(pool.reserve1(), 300_000e18);
        assertGt(minted2, 0);

        // lp2 burns full LP position and recovers proportional reserves.
        uint256 lp2Bal0Pre = token0.balanceOf(lp2);
        uint256 lp2Bal1Pre = token1.balanceOf(lp2);
        vm.prank(lp2);
        (uint256 out0, uint256 out1) = pool.removeLiquidity(minted2, 49_999e18, 99_999e18);
        assertEq(token0.balanceOf(lp2) - lp2Bal0Pre, out0);
        assertEq(token1.balanceOf(lp2) - lp2Bal1Pre, out1);
        assertApproxEqAbs(out0, 50_000e18, 1e6);
        assertApproxEqAbs(out1, 100_000e18, 1e6);
    }

    function test_addRemoveLiquidityRevertsOnZeroAndSlippage() public {
        vm.prank(lp1);
        vm.expectRevert(HMMMath.ZeroAmount.selector);
        pool.addLiquidity(0, 100e18, 0);

        vm.prank(lp1);
        vm.expectRevert(HMMMath.ZeroAmount.selector);
        pool.addLiquidity(100e18, 0, 0);

        vm.prank(lp1);
        vm.expectRevert();
        pool.addLiquidity(100_000e18, 100_000e18, type(uint256).max);

        vm.prank(lp1);
        uint256 minted = pool.addLiquidity(100_000e18, 100_000e18, 1);

        vm.prank(lp1);
        vm.expectRevert(HMMMath.ZeroAmount.selector);
        pool.removeLiquidity(0, 0, 0);

        vm.prank(lp1);
        vm.expectRevert();
        pool.removeLiquidity(minted, 100_000e18 + 1, 0);
    }

    function test_inflationAttackProtection() public {
        // 1. Dust initial deposit <= MINIMUM_LIQUIDITY must revert.
        vm.prank(attacker);
        vm.expectRevert(HMMPool.InsufficientInitialLiquidity.selector);
        pool.addLiquidity(1000, 1000, 0);

        // 2. Attacker seeds minimal valid pool: 1_000 shares are permanently locked at DEAD_ADDRESS.
        vm.prank(attacker);
        uint256 attackerLp = pool.addLiquidity(1001, 1001, 1);
        assertEq(attackerLp, 1);
        assertEq(pool.balanceOf(pool.DEAD_ADDRESS()), 1000);

        // 3. Attacker directly donates huge ERC-20 balances trying to inflate share price.
        vm.startPrank(attacker);
        token0.transfer(address(pool), 1_000_000e18);
        token1.transfer(address(pool), 1_000_000e18);
        vm.stopPrank();

        // Internal reserves remain unaffected by unsolicited ERC-20 donations.
        assertEq(pool.reserve0(), 1001);
        assertEq(pool.reserve1(), 1001);

        // Victim deposits 100e18 of each token and receives fair proportional LP shares (not rounded to 0).
        vm.prank(lp1);
        uint256 victimLp = pool.addLiquidity(100e18, 100e18, 1);
        assertEq(victimLp, 100e18);

        // Victim withdraws and loses zero principal to attacker.
        vm.prank(lp1);
        (uint256 out0, uint256 out1) = pool.removeLiquidity(victimLp, 0, 0);
        assertEq(out0, 100e18);
        assertEq(out1, 100e18);
    }

    // -------------------------------------------------------------------------
    // Swap & Invariant Conservation
    // -------------------------------------------------------------------------

    function test_swapExactInvariantAndQuotes() public {
        vm.prank(lp1);
        pool.addLiquidity(100_000e18, 200_000e18, 1);

        uint256 amountIn0 = 10_000e18;
        uint256 quotedOut = pool.quoteAmountOut(address(token0), amountIn0);
        uint256 expectedOut = HMMMath.amountOut(amountIn0, 100_000e18, 200_000e18, HMMMath.GENESIS_FEE_BPS);
        assertEq(quotedOut, expectedOut);

        uint256 r0Before = pool.reserve0();
        uint256 r1Before = pool.reserve1();

        vm.prank(trader);
        uint256 actualOut = pool.swap(address(token0), amountIn0, quotedOut, trader);
        assertEq(actualOut, expectedOut);

        uint256 r0After = pool.reserve0();
        uint256 r1After = pool.reserve1();
        assertEq(r0After, r0Before + amountIn0);
        assertEq(r1After, r1Before - actualOut);
        assertTrue(HMMMath.verifyReserveProduct(r0Before, r1Before, r0After, r1After));
        assertTrue(HMMMath.verifyInvariant(r0Before, r1Before, amountIn0, actualOut, HMMMath.GENESIS_FEE_BPS));

        // Reverse direction swap (token1 -> token0) using quoteAmountIn roundtrip.
        uint256 desiredOut0 = 5000e18;
        uint256 reqIn1 = pool.quoteAmountIn(address(token0), desiredOut0);
        uint256 r0Pre2 = pool.reserve0();
        uint256 r1Pre2 = pool.reserve1();

        vm.prank(trader);
        uint256 out0 = pool.swap(address(token1), reqIn1, desiredOut0, trader);
        assertGe(out0, desiredOut0);
        assertTrue(HMMMath.verifyReserveProduct(r0Pre2, r1Pre2, pool.reserve0(), pool.reserve1()));
    }

    function test_swapRevertsOnSlippageZeroInvalidTokenAndZeroRecipient() public {
        vm.prank(lp1);
        pool.addLiquidity(100_000e18, 100_000e18, 1);

        uint256 quoted = pool.quoteAmountOut(address(token0), 1000e18);

        // Slippage exceeded
        vm.prank(trader);
        vm.expectRevert(abi.encodeWithSelector(HMMMath.SlippageExceeded.selector, quoted, quoted + 1));
        pool.swap(address(token0), 1000e18, quoted + 1, trader);

        // Zero amount
        vm.prank(trader);
        vm.expectRevert(HMMMath.ZeroAmount.selector);
        pool.swap(address(token0), 0, 0, trader);

        // Zero recipient
        vm.prank(trader);
        vm.expectRevert(HMMPool.ZeroAddress.selector);
        pool.swap(address(token0), 1000e18, 0, address(0));

        // Invalid token
        vm.prank(trader);
        vm.expectRevert(abi.encodeWithSelector(HMMPool.InvalidToken.selector, address(tokenC)));
        pool.swap(address(tokenC), 1000e18, 0, trader);
    }

    // -------------------------------------------------------------------------
    // 30-Minute TWAP Oracle
    // -------------------------------------------------------------------------

    function test_twap30mAccuracyAcrossMultiBlockSwaps() public {
        uint256 t = vm.getBlockTimestamp();

        // t = 0: Seed 100k : 100k => spot price0 = 1.0 WAD, price1 = 1.0 WAD.
        vm.prank(lp1);
        pool.addLiquidity(100_000e18, 100_000e18, 1);
        (uint256 p0Initial, uint256 p1Initial) = pool.spotPrices();
        assertEq(p0Initial, 1e18);
        assertEq(p1Initial, 1e18);

        // t = +10 minutes: execute swap shifting spot price to p0A.
        t += 10 minutes;
        vm.warp(t);
        vm.prank(trader);
        pool.swap(address(token0), 25_000e18, 0, trader);
        (uint256 p0AfterSwap1, uint256 p1AfterSwap1) = pool.spotPrices();
        assertLt(p0AfterSwap1, p0Initial);
        assertGt(p1AfterSwap1, p1Initial);

        // t = +20 minutes (10m after swap1): execute second swap shifting spot price to p0B.
        t += 10 minutes;
        vm.warp(t);
        vm.prank(trader);
        pool.swap(address(token1), 50_000e18, 0, trader);
        (uint256 p0AfterSwap2, uint256 p1AfterSwap2) = pool.spotPrices();
        assertGt(p0AfterSwap2, p0AfterSwap1);

        // t = +30 minutes (10m after swap2): full 30-minute window spans 10m@pInitial + 10m@pSwap1 + 10m@pSwap2.
        t += 10 minutes;
        vm.warp(t);
        (uint256 twap0, uint256 twap1) = pool.twap30m();

        uint256 expectedTwap0 = (p0Initial * 600 + p0AfterSwap1 * 600 + p0AfterSwap2 * 600) / 1800;
        uint256 expectedTwap1 = (p1Initial * 600 + p1AfterSwap1 * 600 + p1AfterSwap2 * 600) / 1800;
        assertEq(twap0, expectedTwap0);
        assertEq(twap1, expectedTwap1);

        // t = +45 minutes (25m after swap2): rolling 30m window spans [15m, 45m] = 5m@pSwap1 + 25m@pSwap2
        // (tests exact linear interpolation between t=10m and t=20m checkpoints!).
        t += 15 minutes;
        vm.warp(t);
        (uint256 twap0Rolled, uint256 twap1Rolled) = pool.twap30m();
        uint256 expectedRolled0 = (p0AfterSwap1 * 300 + p0AfterSwap2 * 1500) / 1800;
        uint256 expectedRolled1 = (p1AfterSwap1 * 300 + p1AfterSwap2 * 1500) / 1800;
        assertApproxEqAbs(twap0Rolled, expectedRolled0, 1);
        assertApproxEqAbs(twap1Rolled, expectedRolled1, 1);

        // t = +75 minutes (55m after swap2): old prices fully evicted, TWAP == current spot price.
        t += 30 minutes;
        vm.warp(t);
        (uint256 twap0Settled, uint256 twap1Settled) = pool.twap30m();
        assertEq(twap0Settled, p0AfterSwap2);
        assertEq(twap1Settled, p1AfterSwap2);
    }

    // -------------------------------------------------------------------------
    // 48-Hour $SI Governor Timelock
    // -------------------------------------------------------------------------

    function test_feeTimelockEnforcementAndTreasuryRouting() public {
        vm.prank(lp1);
        pool.addLiquidity(100_000e18, 100_000e18, 1);

        // Non-governor cannot propose.
        vm.prank(attacker);
        vm.expectRevert(HMMPool.NotGovernor.selector);
        pool.proposeFeeUpdate(40, 10);

        // Excessive fee (> 100 bps) reverts.
        vm.prank(governor);
        vm.expectRevert(abi.encodeWithSelector(HMMPool.FeeTooHigh.selector, 101, 100));
        pool.proposeFeeUpdate(101, 0);

        // Excessive protocol fee (> feeBps / 2) reverts.
        vm.prank(governor);
        vm.expectRevert(abi.encodeWithSelector(HMMPool.ProtocolFeeTooHigh.selector, 21, 20));
        pool.proposeFeeUpdate(40, 21);

        // Valid proposal: 40 bps total fee, 15 bps protocol share routed to $SI xSI treasury.
        uint64 proposedAt = uint64(block.timestamp);
        vm.prank(governor);
        pool.proposeFeeUpdate(40, 15);

        (uint256 pFee, uint256 pProto, uint64 execAt, bool isPending) = pool.pendingFeeUpdate();
        assertEq(pFee, 40);
        assertEq(pProto, 15);
        assertEq(execAt, proposedAt + uint64(HMMMath.GENESIS_DAO_TIMELOCK));
        assertTrue(isPending);

        // Reverts 1 second before 48-hour timelock elapses.
        vm.warp(execAt - 1);
        vm.prank(governor);
        vm.expectRevert(abi.encodeWithSelector(HMMPool.TimelockNotElapsed.selector, execAt - 1, execAt));
        pool.executeFeeUpdate();

        // Non-governor reverts even after timelock elapses.
        vm.warp(execAt);
        vm.prank(attacker);
        vm.expectRevert(HMMPool.NotGovernor.selector);
        pool.executeFeeUpdate();

        // Governor executes cleanly at 48 hours.
        vm.prank(governor);
        pool.executeFeeUpdate();
        assertEq(pool.feeBps(), 40);
        assertEq(pool.protocolFeeBps(), 15);

        // Swap routes exact 15 bps protocol fee to $SI treasury and preserves x' * y' >= x * y.
        uint256 treasuryBefore = token0.balanceOf(treasury);
        uint256 r0Before = pool.reserve0();
        uint256 r1Before = pool.reserve1();
        uint256 swapIn = 10_000e18;

        vm.prank(trader);
        pool.swap(address(token0), swapIn, 0, trader);

        uint256 expectedProtocolFee = Math.mulDiv(swapIn, 15, HMMMath.BPS, Math.Rounding.Floor);
        assertEq(token0.balanceOf(treasury) - treasuryBefore, expectedProtocolFee);
        assertEq(pool.reserve0(), r0Before + swapIn - expectedProtocolFee);
        assertTrue(HMMMath.verifyReserveProduct(r0Before, r1Before, pool.reserve0(), pool.reserve1()));
    }

    function test_cancelPendingFeeUpdate() public {
        vm.prank(governor);
        pool.proposeFeeUpdate(50, 20);

        vm.prank(governor);
        pool.cancelFeeUpdate();

        vm.warp(block.timestamp + 48 hours);
        vm.prank(governor);
        vm.expectRevert(HMMPool.NoPendingFeeUpdate.selector);
        pool.executeFeeUpdate();
    }

    // -------------------------------------------------------------------------
    // HMMFactory Canonical Deduplication & Enumeration
    // -------------------------------------------------------------------------

    function test_factoryCanonicalCreationDedupAndEnumeration() public {
        // Pool 0 already created in setUp ("compute:gpu-hr").
        assertEq(factory.poolCount(), 1);
        assertEq(factory.poolAt(0), address(pool));
        assertEq(factory.getPool(address(tokenA), address(tokenB)), address(pool));
        assertEq(factory.getPool(address(tokenB), address(tokenA)), address(pool));
        assertTrue(pool.token0() < pool.token1());
        assertEq(pool.resourceKind(), "compute:gpu-hr");

        // Duplicate creation in either order reverts.
        vm.expectRevert(abi.encodeWithSelector(HMMFactory.PoolAlreadyExists.selector, address(pool)));
        factory.createPool(address(tokenA), address(tokenB), "compute:gpu-hr");

        vm.expectRevert(abi.encodeWithSelector(HMMFactory.PoolAlreadyExists.selector, address(pool)));
        factory.createPool(address(tokenB), address(tokenA), "compute:gpu-hr");

        // Create .hmem call-credits pool and $AI/$SI pool.
        address hmemPool = factory.createPool(address(tokenA), address(tokenC), "hmem:call-credits");
        address aiSiPool = factory.createPool(address(tokenB), address(tokenC), "token:ai-si");

        assertEq(factory.poolCount(), 3);
        assertEq(factory.poolAt(1), hmemPool);
        assertEq(factory.poolAt(2), aiSiPool);
        assertEq(HMMPool(hmemPool).resourceKind(), "hmem:call-credits");
        assertEq(HMMPool(aiSiPool).resourceKind(), "token:ai-si");

        // Invalid creation arguments revert.
        vm.expectRevert(HMMFactory.IdenticalTokens.selector);
        factory.createPool(address(tokenA), address(tokenA), "token:ai-si");

        vm.expectRevert(HMMFactory.ZeroAddress.selector);
        factory.createPool(address(0), address(tokenA), "token:ai-si");

        vm.expectRevert(HMMFactory.EmptyResourceKind.selector);
        factory.createPool(address(tokenA), makeAddr("tokenD"), "");

        vm.expectRevert(abi.encodeWithSelector(HMMFactory.IndexOutOfBounds.selector, 3, 3));
        factory.poolAt(3);

        // Governor can restrict creation to governor-only.
        vm.prank(governor);
        factory.setPermissionlessCreation(false);
        address tokenD = makeAddr("tokenD");
        vm.prank(attacker);
        vm.expectRevert(HMMFactory.NotAuthorized.selector);
        factory.createPool(address(tokenA), tokenD, "compute:vram");

        vm.prank(governor);
        address vramPool = factory.createPool(address(tokenA), tokenD, "compute:vram");
        assertEq(factory.poolCount(), 4);
        assertEq(factory.poolAt(3), vramPool);
    }

    function test_deployHMMScriptDefaultsAndInitialPools() public {
        DeployHMM script = new DeployHMM();
        DeployHMM.DeployConfig memory cfg = DeployHMM.DeployConfig({
            governor: script.DEFAULT_TIMELOCK(),
            treasury: script.DEFAULT_X_SI(),
            siToken: script.DEFAULT_SI(),
            waiToken: script.DEFAULT_WAI(),
            computeGpuHrToken: address(tokenB),
            hmemCreditsToken: address(tokenC),
            permissionlessCreation: true,
            createInitialPools: true
        });

        DeployHMM.DeployResult memory res = script.deploy(cfg);
        assertEq(res.factory.governor(), 0x940fDFaEF5707529f868C777352917850A5F7339);
        assertEq(res.factory.treasury(), 0x2fF919BeF0B21DB5F727c8B3689b3ef4a1B9a7A3);
        assertEq(res.factory.poolCount(), 3);
        assertEq(res.factory.getPool(script.DEFAULT_WAI(), script.DEFAULT_SI()), res.aiSiPool);
        assertEq(res.factory.getPool(script.DEFAULT_WAI(), address(tokenB)), res.computePool);
        assertEq(res.factory.getPool(script.DEFAULT_WAI(), address(tokenC)), res.hmemPool);
        assertEq(HMMPool(res.aiSiPool).governor(), script.DEFAULT_TIMELOCK());
        assertEq(HMMPool(res.aiSiPool).treasury(), script.DEFAULT_X_SI());
    }

    // -------------------------------------------------------------------------
    // Fuzz: Exact Hamiltonian Invariant Conservation (256+ runs)
    // -------------------------------------------------------------------------

    function testFuzz_hmmSwapInvariantConservation(
        uint96 reserve0Raw,
        uint96 reserve1Raw,
        uint96 amountInRaw,
        bool zeroForOne,
        uint8 feeBpsRaw,
        uint8 protocolShareRaw
    )
        public
    {
        uint256 r0Init = bound(uint256(reserve0Raw), 1e12, 1e24);
        uint256 r1Init = bound(uint256(reserve1Raw), 1e12, 1e24);
        uint256 amountIn = bound(uint256(amountInRaw), 1e6, 1e22);
        uint256 newFeeBps = bound(uint256(feeBpsRaw), 0, HMMMath.MAX_FEE_BPS);
        uint256 newProtocolFeeBps = newFeeBps == 0 ? 0 : bound(uint256(protocolShareRaw), 0, newFeeBps / 2);

        MockERC20 fA = new MockERC20("FuzzA", "FA");
        MockERC20 fB = new MockERC20("FuzzB", "FB");
        HMMPool fPool = HMMPool(factory.createPool(address(fA), address(fB), "compute:tok-s"));
        MockERC20 f0 = MockERC20(fPool.token0());
        MockERC20 f1 = MockERC20(fPool.token1());

        f0.mint(lp1, r0Init);
        f1.mint(lp1, r1Init);
        vm.startPrank(lp1);
        f0.approve(address(fPool), r0Init);
        f1.approve(address(fPool), r1Init);
        fPool.addLiquidity(r0Init, r1Init, 1);
        vm.stopPrank();

        // Apply fuzzed fee & protocol fee via 48-hour timelock.
        if (newFeeBps != fPool.feeBps() || newProtocolFeeBps != fPool.protocolFeeBps()) {
            vm.prank(governor);
            fPool.proposeFeeUpdate(newFeeBps, newProtocolFeeBps);
            vm.warp(block.timestamp + HMMMath.GENESIS_DAO_TIMELOCK);
            vm.prank(governor);
            fPool.executeFeeUpdate();
        }

        MockERC20 tokenIn = zeroForOne ? f0 : f1;
        uint256 rInBefore = zeroForOne ? fPool.reserve0() : fPool.reserve1();
        uint256 rOutBefore = zeroForOne ? fPool.reserve1() : fPool.reserve0();

        tokenIn.mint(trader, amountIn);
        vm.startPrank(trader);
        tokenIn.approve(address(fPool), amountIn);

        uint256 expectedOut = HMMMath.amountOut(amountIn, rInBefore, rOutBefore, newFeeBps);
        uint256 treasuryBefore = tokenIn.balanceOf(treasury);
        uint256 actualOut = fPool.swap(address(tokenIn), amountIn, expectedOut, trader);
        vm.stopPrank();

        assertEq(actualOut, expectedOut);

        uint256 rInAfter = zeroForOne ? fPool.reserve0() : fPool.reserve1();
        uint256 rOutAfter = zeroForOne ? fPool.reserve1() : fPool.reserve0();

        // Strict Hamiltonian invariant conservation: both fee-adjusted and raw reserve product x' * y' >= x * y.
        assertTrue(HMMMath.verifyInvariant(rInBefore, rOutBefore, amountIn, actualOut, newFeeBps));
        assertTrue(HMMMath.verifyReserveProduct(rInBefore, rOutBefore, rInAfter, rOutAfter));

        // Exact protocol fee accounting to $SI xSI treasury.
        uint256 expectedProtocolFee = Math.mulDiv(amountIn, newProtocolFeeBps, HMMMath.BPS, Math.Rounding.Floor);
        assertEq(tokenIn.balanceOf(treasury) - treasuryBefore, expectedProtocolFee);
        assertEq(rInAfter, rInBefore + amountIn - expectedProtocolFee);
        assertEq(rOutAfter, rOutBefore - actualOut);
    }
}
