// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {AutoVeLockFactory} from "../src/governance/AutoVeLockFactory.sol";
import {VeLocker} from "../src/governance/VeLocker.sol";

import {WLUX} from "@luxfi/tokens/WLUX.sol";
import {GovToken} from "@luxfi/governance/GovToken.sol";
import {GovMinter} from "@luxfi/governance/GovMinter.sol";
import {LiquidLUX} from "@luxfi/liquid/LiquidLUX.sol";
import {VeVotes} from "@luxfi/governance/VeVotes.sol";

// =============================================================================
// Realistic Mocks of Hanzo 36963 Stack
// =============================================================================

contract MockWAI is ERC20("Wrapped AI", "WAI") {
    function deposit() public payable {
        _mint(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external {
        _burn(msg.sender, amount);
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        require(ok, "ETH transfer failed");
    }

    receive() external payable {
        deposit();
    }
}

contract MockSI is ERC20("SI", "SI") {
    address public minter;

    constructor() {
        minter = msg.sender;
    }

    function setMinter(address minter_) external {
        minter = minter_;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == minter, "only minter");
        _mint(to, amount);
    }

    function burnFrom(address account, uint256 amount) external {
        _spendAllowance(account, msg.sender, amount);
        _burn(account, amount);
    }
}

contract MockGovMinter {
    uint256 public constant MIN_COLLATERAL_HOLD = 1 days;
    uint256 public constant MIN_DAILY_MINT = 10_000 ether;
    uint16 public constant MINT_CAP_BPS = 500; // 5%

    struct CollateralInfo {
        uint256 amount;
        uint256 govMinted;
        uint256 depositTime;
    }

    MockSI public immutable si;
    MockWAI public immutable wai;

    mapping(address => CollateralInfo) public collateral;

    uint256 public capDay;
    uint256 public capMinted;
    uint256 public capBurned;
    uint256 public capSupply;

    error ZeroAmount();
    error MintCapExceeded(uint256 requested, uint256 remaining);
    error InsufficientCollateral();
    error CollateralLocked();

    constructor(address si_, address wai_) {
        si = MockSI(si_);
        wai = MockWAI(payable(wai_));
    }

    function mintCapRemaining() public view returns (uint256) {
        bool today = block.timestamp / 1 days == capDay;
        uint256 supply = today ? capSupply : si.totalSupply();
        uint256 cap = (supply * MINT_CAP_BPS) / 10_000;
        if (cap < MIN_DAILY_MINT) cap = MIN_DAILY_MINT;
        uint256 room = today ? cap + capBurned : cap;
        uint256 minted = today ? capMinted : 0;
        return room > minted ? room - minted : 0;
    }

    function _rollDay() internal {
        uint256 day = block.timestamp / 1 days;
        if (day != capDay) {
            capDay = day;
            capMinted = 0;
            capBurned = 0;
            capSupply = si.totalSupply();
        }
    }

    function depositCollateral(uint256 waiAmount) external returns (uint256 siMinted) {
        if (waiAmount == 0) revert ZeroAmount();
        _rollDay();
        uint256 remaining = mintCapRemaining();
        if (waiAmount > remaining) revert MintCapExceeded(waiAmount, remaining);

        require(wai.transferFrom(msg.sender, address(this), waiAmount), "WAI transferFrom failed");
        capMinted += waiAmount;

        CollateralInfo storage info = collateral[msg.sender];
        info.amount += waiAmount;
        info.govMinted += waiAmount;
        info.depositTime = block.timestamp;

        si.mint(msg.sender, waiAmount);
        return waiAmount;
    }

    function withdrawCollateral(uint256 siAmount) external returns (uint256 waiReturned) {
        if (siAmount == 0) revert ZeroAmount();
        CollateralInfo storage info = collateral[msg.sender];
        if (siAmount > info.govMinted) revert InsufficientCollateral();
        if (block.timestamp < info.depositTime + MIN_COLLATERAL_HOLD) revert CollateralLocked();

        waiReturned = (siAmount * info.amount) / info.govMinted;
        info.amount -= waiReturned;
        info.govMinted -= siAmount;

        _rollDay();
        si.burnFrom(msg.sender, siAmount);
        capBurned += siAmount;

        require(wai.transfer(msg.sender, waiReturned), "WAI transfer failed");
    }
}

contract MockXSI is ERC20("Liquid SI", "xSI") {
    IERC20 public immutable underlying;

    constructor(address si_) {
        underlying = IERC20(si_);
    }

    function deposit(uint256 amount) external returns (uint256 shares) {
        require(amount > 0, "zero");
        uint256 supply = totalSupply();
        uint256 assets = underlying.balanceOf(address(this));
        shares = (supply == 0 || assets == 0) ? amount : (amount * supply) / assets;
        require(underlying.transferFrom(msg.sender, address(this), amount), "transferFrom failed");
        _mint(msg.sender, shares);
    }

    function withdraw(uint256 shares) external returns (uint256 amount) {
        require(shares > 0, "zero");
        amount = (shares * underlying.balanceOf(address(this))) / totalSupply();
        _burn(msg.sender, shares);
        require(underlying.transfer(msg.sender, amount), "transfer failed");
    }

    /// @notice Test helper to simulate fee accrual into the xSI vault.
    function simulateFeeYield(address from, uint256 amount) external {
        require(underlying.transferFrom(from, address(this), amount), "yield transfer failed");
    }
}

contract MockVeSI {
    uint256 public constant WEEK = 7 days;
    uint256 public constant MIN_LOCK = 1 weeks;
    uint256 public constant MAX_LOCK = 208 weeks;
    uint256 public constant WARMUP = 30 days;

    struct Lock {
        uint128 amount;
        uint48 end;
    }

    struct Tranche {
        uint128 amount;
        uint48 start;
        bool settled;
    }

    IERC20 public immutable underlying;

    mapping(address => Lock) public locks;
    mapping(address => address) public delegates;
    mapping(address => Tranche[]) internal _tranches;
    address[] internal _lockers;
    mapping(address => bool) internal _seen;

    error ZeroAmount();
    error NoLock();
    error LockActive();
    error DurationTooShort();
    error DurationTooLong();

    constructor(address si_) {
        underlying = IERC20(si_);
    }

    function lock(uint256 amount, uint256 duration) external {
        Lock memory old = locks[msg.sender];

        uint256 end = old.end;
        if (duration != 0) {
            if (duration > MAX_LOCK) revert DurationTooLong();
            uint256 target = ((block.timestamp + duration) / WEEK) * WEEK;
            if (target > end) end = target;
        }
        if (end < block.timestamp + MIN_LOCK) revert DurationTooShort();

        uint256 total = uint256(old.amount) + amount;
        if (total == 0) revert ZeroAmount();

        if (!_seen[msg.sender]) {
            _seen[msg.sender] = true;
            _lockers.push(msg.sender);
        }

        // Preserve existing tranches on pure extension (`amount == 0`) or active top-up;
        // reset only if starting fresh or re-locking after expiry.
        if (old.amount == 0 || old.end <= block.timestamp) {
            delete _tranches[msg.sender];
            _tranches[msg.sender].push(
                Tranche({amount: uint128(total), start: uint48(block.timestamp), settled: false})
            );
        } else {
            Tranche[] storage ts = _tranches[msg.sender];
            for (uint256 i; i < ts.length; ++i) {
                if (!ts[i].settled && block.timestamp >= uint256(ts[i].start) + WARMUP) {
                    ts[i].settled = true;
                }
            }
            if (amount > 0) {
                ts.push(Tranche({amount: uint128(amount), start: uint48(block.timestamp), settled: false}));
            }
        }

        locks[msg.sender] = Lock({amount: uint128(total), end: uint48(end)});
        if (amount > 0) {
            require(underlying.transferFrom(msg.sender, address(this), amount), "transferFrom failed");
        }
    }

    function withdraw() external {
        Lock memory l = locks[msg.sender];
        if (l.amount == 0) revert NoLock();
        if (block.timestamp < l.end) revert LockActive();

        delete locks[msg.sender];
        delete _tranches[msg.sender];
        require(underlying.transfer(msg.sender, l.amount), "transfer failed");
    }

    function delegate(address delegatee) external {
        delegates[msg.sender] = delegatee;
    }

    function balanceOf(address account) public view returns (uint256) {
        Lock memory l = locks[account];
        if (l.amount == 0 || l.end <= block.timestamp) return 0;
        return (uint256(l.amount) / MAX_LOCK) * (uint256(l.end) - block.timestamp);
    }

    function warmedBalanceOf(address account) public view returns (uint256 bias) {
        Lock memory l = locks[account];
        if (l.amount == 0 || l.end <= block.timestamp) return 0;
        uint256 rem = uint256(l.end) - block.timestamp;
        Tranche[] storage ts = _tranches[account];
        for (uint256 i; i < ts.length; ++i) {
            uint256 fullSlope = uint256(ts[i].amount) / MAX_LOCK;
            if (ts[i].settled || block.timestamp >= uint256(ts[i].start) + WARMUP) {
                bias += fullSlope * rem;
            } else {
                uint256 elapsed = block.timestamp - uint256(ts[i].start);
                bias += ((fullSlope * elapsed) / WARMUP) * rem;
            }
        }
    }

    function getVotes(address delegatee) external view returns (uint256 votes) {
        if (delegatee == address(0)) return 0;
        for (uint256 i; i < _lockers.length; ++i) {
            address acct = _lockers[i];
            if (delegates[acct] == delegatee) {
                votes += warmedBalanceOf(acct);
            }
        }
    }

    function totalLocked() external view returns (uint256) {
        return underlying.balanceOf(address(this));
    }
}

/// @notice Minimal smart-wallet mock representing Hanzo's 0x9011 Safe (0xf20a4A55...).
contract MockSafe {
    address public immutable owner;

    constructor(address owner_) {
        owner = owner_;
    }

    function exec(address target, uint256 value, bytes calldata data) external returns (bytes memory ret) {
        require(msg.sender == owner, "not safe owner");
        bool ok;
        (ok, ret) = target.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    receive() external payable {}
}

/// @notice Malicious owner contract attempting reentrancy during native AI withdrawal.
contract ReentrantOwner {
    AutoVeLockFactory public immutable factory;
    VeLocker public locker;
    uint8 public attackMode; // 0 = none, 1 = withdrawAndUnwrap, 2 = sweep, 3 = roll, 4 = withdrawQueuedWAI, 5 = withdrawNativeAI
    bool public reentrancyBlocked;

    constructor(AutoVeLockFactory factory_) {
        factory = factory_;
    }

    function stake(uint16 xSIBps, bool autoRoll) external payable returns (address) {
        address l = factory.stakeAndLock{value: msg.value}(address(this), xSIBps, autoRoll);
        locker = VeLocker(payable(l));
        return l;
    }

    function setAutoRoll(bool enabled) external {
        locker.setAutoRoll(enabled);
    }

    function triggerWithdrawAndUnwrap(uint8 mode) external {
        attackMode = mode;
        reentrancyBlocked = false;
        locker.withdrawAndUnwrap();
    }

    function triggerWithdrawNativeAI(uint8 mode) external {
        attackMode = mode;
        reentrancyBlocked = false;
        locker.withdrawNativeAI();
    }

    receive() external payable {
        if (attackMode == 0) return;
        uint8 mode = attackMode;
        attackMode = 0;

        if (mode == 1) {
            try locker.withdrawAndUnwrap() {}
            catch (bytes memory reason) {
                reentrancyBlocked = bytes4(reason) == VeLocker.Reentrancy.selector;
            }
        } else if (mode == 2) {
            try locker.sweep() {}
            catch (bytes memory reason) {
                reentrancyBlocked = bytes4(reason) == VeLocker.Reentrancy.selector;
            }
        } else if (mode == 3) {
            try locker.roll() {}
            catch (bytes memory reason) {
                reentrancyBlocked = bytes4(reason) == VeLocker.Reentrancy.selector;
            }
        } else if (mode == 4) {
            try locker.withdrawQueuedWAI() {}
            catch (bytes memory reason) {
                reentrancyBlocked = bytes4(reason) == VeLocker.Reentrancy.selector;
            }
        } else if (mode == 5) {
            try locker.withdrawNativeAI() {}
            catch (bytes memory reason) {
                reentrancyBlocked = bytes4(reason) == VeLocker.Reentrancy.selector;
            }
        }
    }
}

// =============================================================================
// Foundry Test Suite
// =============================================================================

contract AutoVeLockFactoryTest is Test {
    // Canonical Hanzo 36963 addresses from deployments/hanzo-genesis-addresses-36963.json
    address internal constant SAFE_ADDR = 0xf20a4A55C634F793CB69173768Dd948B15A65915;
    address internal constant SAFE_OWNER = 0x9011E888251AB053B7bD1cdB598Db4f9DEd94714;
    uint256 internal constant GENESIS_TS = 1_797_120_000; // 2026-12-13T00:00:00Z
    uint256 internal constant REPLAY_TOTAL = 81_314 ether;

    MockWAI internal wai;
    MockSI internal si;
    MockGovMinter internal minter;
    MockXSI internal xSI;
    MockVeSI internal veSI;
    AutoVeLockFactory internal factory;
    MockSafe internal safe;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal keeper = makeAddr("hanzod-keeper");
    address internal attacker = makeAddr("attacker");

    function setUp() public {
        vm.warp(GENESIS_TS);

        wai = new MockWAI();
        si = new MockSI();
        minter = new MockGovMinter(address(si), address(wai));
        si.setMinter(address(minter));
        xSI = new MockXSI(address(si));
        veSI = new MockVeSI(address(si));

        factory = new AutoVeLockFactory(address(wai), address(minter), address(si), address(xSI), address(veSI));

        // Deploy MockSafe at the exact canonical Hanzo 36963 Safe address
        MockSafe impl = new MockSafe(SAFE_OWNER);
        vm.etch(SAFE_ADDR, address(impl).code);
        safe = MockSafe(payable(SAFE_ADDR));
    }

    // -------------------------------------------------------------------------
    // 1. 1-click stakeAndLock with 0x9011 Safe & independent user
    // -------------------------------------------------------------------------

    function test_1_oneClickStakeAndLock_SafeAndIndependentUser() public {
        vm.deal(SAFE_ADDR, 5000 ether);
        vm.deal(alice, 3000 ether);

        address predictedSafeLocker = factory.predictLocker(SAFE_ADDR);
        address predictedAliceLocker = factory.predictLocker(alice);
        assertTrue(predictedSafeLocker != predictedAliceLocker, "distinct deterministic salts");

        // Safe stakes 5,000 AI delegating explicitly to SAFE_OWNER (0x9011...)
        vm.prank(SAFE_OWNER);
        bytes memory ret =
            safe.exec(address(factory), 5000 ether, abi.encodeCall(factory.stakeAndLock, (SAFE_OWNER, 0, true)));
        address safeLockerAddr = abi.decode(ret, (address));
        assertEq(safeLockerAddr, predictedSafeLocker, "Safe CREATE2 match");
        assertEq(factory.lockers(SAFE_ADDR), safeLockerAddr);

        // Alice stakes 3,000 AI passing delegatee=address(0) -> defaults to alice
        vm.prank(alice);
        address aliceLockerAddr = factory.stakeAndLock{value: 3000 ether}(address(0), 0, true);
        assertEq(aliceLockerAddr, predictedAliceLocker, "Alice CREATE2 match");
        assertEq(factory.lockers(alice), aliceLockerAddr);
        assertTrue(safeLockerAddr != aliceLockerAddr, "isolated clones");

        VeLocker safeLocker = VeLocker(payable(safeLockerAddr));
        VeLocker aliceLocker = VeLocker(payable(aliceLockerAddr));

        assertEq(safeLocker.owner(), SAFE_ADDR);
        assertEq(aliceLocker.owner(), alice);
        assertEq(veSI.delegates(safeLockerAddr), SAFE_OWNER);
        assertEq(veSI.delegates(aliceLockerAddr), alice);

        (uint128 safeAmt, uint48 safeEnd) = veSI.locks(safeLockerAddr);
        (uint128 aliceAmt, uint48 aliceEnd) = veSI.locks(aliceLockerAddr);
        assertEq(safeAmt, 5000 ether);
        assertEq(aliceAmt, 3000 ether);
        uint48 expectedEnd = uint48(((block.timestamp + 208 weeks) / 7 days) * 7 days);
        assertEq(safeEnd, expectedEnd);
        assertEq(aliceEnd, expectedEnd);

        // Calling stakeAndLock a second time reuses the exact same clone
        vm.deal(alice, 1000 ether);
        vm.prank(alice);
        address aliceLockerAddr2 = factory.stakeAndLock{value: 1000 ether}(bob, 0, true);
        assertEq(aliceLockerAddr2, aliceLockerAddr, "reuses existing clone");
        assertEq(veSI.delegates(aliceLockerAddr), bob, "updates delegate");
        (uint128 aliceAmt2,) = veSI.locks(aliceLockerAddr);
        assertEq(aliceAmt2, 4000 ether);

        // After 30-day warmup, votes accrue independently to SAFE_OWNER and bob
        vm.warp(block.timestamp + 31 days);
        assertGt(veSI.getVotes(SAFE_OWNER), 4800 ether);
        assertGt(veSI.getVotes(bob), 3800 ether);
        assertEq(veSI.getVotes(alice), 0);
    }

    // -------------------------------------------------------------------------
    // 2. Daily cap overflow (81,314 AI across 9 days via permissionless sweep)
    // -------------------------------------------------------------------------

    function test_2_dailyCapOverflow_81314AI_acrossNineDays() public {
        vm.deal(SAFE_ADDR, REPLAY_TOTAL);

        // Day 0: Safe submits entire 81,314 AI in a single 1-click tx — zero revert!
        vm.prank(SAFE_OWNER);
        bytes memory ret =
            safe.exec(address(factory), REPLAY_TOTAL, abi.encodeCall(factory.stakeAndLock, (SAFE_OWNER, 0, true)));
        VeLocker locker = VeLocker(payable(abi.decode(ret, (address))));

        (uint128 locked0,) = veSI.locks(address(locker));
        assertEq(locked0, 10_000 ether, "Day 0: capped at 10,000 SI");
        assertEq(wai.balanceOf(address(locker)), 71_314 ether, "Day 0: 71,314 WAI safely queued");
        assertEq(minter.mintCapRemaining(), 0);

        // Repeated same-day permissionless sweep is a clean no-op (zero revert)
        vm.prank(keeper);
        (uint256 m0,,, uint256 q0) = locker.sweep();
        assertEq(m0, 0);
        assertEq(q0, 71_314 ether);

        // Days 1..8: permissionless keeper sweeps remaining 71,314 WAI (8 days total after Day 0 = 9 days)
        for (uint256 day = 1; day <= 8; ++day) {
            vm.warp(GENESIS_TS + day * 1 days);
            vm.prank(keeper);
            (uint256 minted,, uint256 veLocked, uint256 queued) = locker.sweep();
            if (day < 8) {
                assertEq(minted, 10_000 ether, "full daily cap minted");
                assertEq(veLocked, 10_000 ether, "full daily cap locked");
                assertEq(queued, REPLAY_TOTAL - (day + 1) * 10_000 ether);
            } else {
                assertEq(minted, 1314 ether, "Day 8: final 1,314 SI minted");
                assertEq(veLocked, 1314 ether, "Day 8: final 1,314 SI locked");
                assertEq(queued, 0, "100% queued WAI drained");
            }
        }

        (uint128 finalLocked,) = veSI.locks(address(locker));
        assertEq(finalLocked, REPLAY_TOTAL, "100% of 81,314 AI locked in veSI");
        assertEq(wai.balanceOf(address(locker)), 0);
        assertEq(address(locker).balance, 0);
    }

    // -------------------------------------------------------------------------
    // 3. Permissionless weekly roll keeping 4-year max weight without warmup reset
    // -------------------------------------------------------------------------

    function test_3_permissionlessWeeklyRoll_preservesWarmupAndPinsWeight() public {
        vm.deal(alice, 10_000 ether);
        vm.prank(alice);
        VeLocker locker = VeLocker(payable(factory.stakeAndLock{value: 10_000 ether}(alice, 0, true)));

        // Wait past 30-day warmup so initial tranche is settled
        vm.warp(GENESIS_TS + 35 days);
        assertEq(veSI.warmedBalanceOf(address(locker)), veSI.balanceOf(address(locker)), "fully warmed");

        // Roll immediately (35 days = 5 weeks ahead)
        assertTrue(locker.canRoll());
        vm.prank(keeper);
        uint48 endAfterFirstRoll = locker.roll();

        // Calling roll() again in the same week reverts with RollNotReady
        assertFalse(locker.canRoll());
        vm.prank(keeper);
        vm.expectRevert(abi.encodeWithSelector(VeLocker.RollNotReady.selector, endAfterFirstRoll, endAfterFirstRoll));
        locker.roll();

        // Roll weekly for 12 weeks: voting power stays pinned at 99.5% - 100% of 4-year max
        // and warmup is NEVER reset on settled tranches!
        uint48 prevEnd = endAfterFirstRoll;
        uint256 nowTs = GENESIS_TS + 35 days;
        for (uint256 w = 1; w <= 12; ++w) {
            nowTs += 7 days;
            vm.warp(nowTs);
            assertTrue(locker.canRoll(), "roll ready on new week");

            vm.prank(keeper);
            uint48 newEnd = locker.roll();
            assertEq(newEnd, prevEnd + 7 days, "unlock extended by 1 week");
            prevEnd = newEnd;

            uint256 raw = veSI.balanceOf(address(locker));
            uint256 warmed = veSI.warmedBalanceOf(address(locker));
            uint256 votes = veSI.getVotes(alice);

            // Settled tranche stayed 100% warmed immediately after roll()
            assertEq(warmed, raw, "warmup NOT reset by roll()");
            assertEq(votes, raw, "delegate receives full warmed power");
            // Pinned in [99.5%, 100%] of 10,000 ether
            assertGe(votes, 9950 ether, "weight >= 99.5% of 4-year max");
            assertLe(votes, 10_000 ether, "weight <= 100% of 4-year max");
        }
    }

    // -------------------------------------------------------------------------
    // 4. Optional xSIBps yield split + setAutoRoll(false) -> 4y unlock -> withdrawAndUnwrap
    // -------------------------------------------------------------------------

    function test_4_xSIBpsYieldSplit_and_cleanUnlockFullRecovery() public {
        vm.deal(alice, 10_000 ether);
        uint256 aliceStartBal = alice.balance;

        // Stake 10,000 AI with 20% (2,000 bps) routed into liquid xSI, 80% into veSI
        vm.prank(alice);
        VeLocker locker = VeLocker(payable(factory.stakeAndLock{value: 10_000 ether}(alice, 2000, true)));

        assertEq(xSI.balanceOf(alice), 2000 ether, "20% xSI shares sent directly to owner");
        assertEq(xSI.balanceOf(address(locker)), 0, "no xSI retained in locker");
        (uint128 lockedAmt, uint48 unlockEnd) = veSI.locks(address(locker));
        assertEq(lockedAmt, 8000 ether, "80% locked in veSI");

        // Simulate protocol fee yield into xSI (+500 SI -> 25% yield on xSI shares)
        vm.warp(block.timestamp + 1 days);
        vm.deal(bob, 500 ether);
        vm.startPrank(bob);
        wai.deposit{value: 500 ether}();
        wai.approve(address(minter), 500 ether);
        minter.depositCollateral(500 ether);
        si.approve(address(xSI), 500 ether);
        xSI.simulateFeeYield(bob, 500 ether);
        vm.stopPrank();

        // Owner disables autoRoll -> starts clean 4-year vesting unlock
        vm.prank(alice);
        locker.setAutoRoll(false);
        assertFalse(locker.autoRoll());
        assertFalse(locker.canRoll());

        // Keeper can no longer roll()
        vm.warp(block.timestamp + 14 days);
        vm.prank(keeper);
        vm.expectRevert(VeLocker.AutoRollDisabled.selector);
        locker.roll();

        // Even if an attacker sends 1 AI and calls sweep(), unlockEnd MUST NOT be extended!
        vm.deal(attacker, 1 ether);
        vm.prank(attacker);
        (bool sent,) = address(locker).call{value: 1 ether}("");
        assertTrue(sent);
        vm.prank(attacker);
        locker.sweep();
        (, uint48 unlockEndAfterDust) = veSI.locks(address(locker));
        assertEq(unlockEndAfterDust, unlockEnd, "unlockEnd cannot be extended when autoRoll=false");

        // Within final week before unlock, permissionless sweep() reverts so attacker cannot relock
        vm.warp(unlockEnd - 2 days);
        vm.deal(attacker, 1 ether);
        vm.prank(attacker);
        (sent,) = address(locker).call{value: 1 ether}("");
        assertTrue(sent);
        vm.prank(attacker);
        vm.expectRevert(VeLocker.AutoRollDisabled.selector);
        locker.sweep();

        // Before unlockEnd, withdrawAndUnwrap() reverts (LockActive)
        vm.prank(alice);
        vm.expectRevert(MockVeSI.LockActive.selector);
        locker.withdrawAndUnwrap();

        // Warp past unlockEnd (4 years): full withdrawal & unwrap
        vm.warp(unlockEnd + 1);
        uint256 balBefore = alice.balance;
        vm.prank(alice);
        uint256 aiReturned = locker.withdrawAndUnwrap();
        // 8,000 AI from original veSI + 0.8 AI from attacker's earlier dust sweep + 1 AI unwrapped native dust
        assertEq(aiReturned, 8001.8 ether, "veSI SI burned to WAI, unwrapped, returned as native AI");
        assertEq(alice.balance - balBefore, 8001.8 ether);

        // Alice also redeems her liquid xSI shares (2,000.2 SI principal + 500 SI fee yield)
        // and sends SI to her locker to burn the remaining 2,000.2 WAI collateral + keep the 500 SI yield!
        uint256 aliceXSI = xSI.balanceOf(alice);
        vm.startPrank(alice);
        uint256 redeemedSI = xSI.withdraw(aliceXSI);
        assertApproxEqAbs(redeemedSI, 2500.2 ether, 1e6, "principal + 500 SI fee yield");
        si.transfer(address(locker), redeemedSI);
        uint256 aiRecoveredFromXSI = locker.withdrawAndUnwrap();
        vm.stopPrank();

        assertEq(aiRecoveredFromXSI, 2000.2 ether, "remaining collateral unwrapped to native AI");
        assertGe(alice.balance, aliceStartBal, "100% of 10,000 AI principal recovered");
        assertApproxEqAbs(si.balanceOf(alice), 500 ether, 1e6, "500 SI yield forwarded cleanly to owner");
    }

    // -------------------------------------------------------------------------
    // 5. Access control & reentrancy guards
    // -------------------------------------------------------------------------

    function test_5_accessControl_and_reentrancyGuards() public {
        vm.deal(alice, 15_000 ether);
        vm.prank(alice);
        VeLocker locker = VeLocker(payable(factory.stakeAndLock{value: 15_000 ether}(alice, 0, true)));

        // Non-owner cannot mutate config or withdraw
        vm.startPrank(attacker);
        vm.expectRevert(VeLocker.OnlyOwner.selector);
        locker.setAutoRoll(false);

        vm.expectRevert(VeLocker.OnlyOwner.selector);
        locker.setDelegate(attacker);

        vm.expectRevert(VeLocker.OnlyOwner.selector);
        locker.setXSIBps(5000);

        vm.expectRevert(VeLocker.OnlyOwner.selector);
        locker.withdrawAndUnwrap();

        vm.expectRevert(VeLocker.OnlyOwner.selector);
        locker.withdrawQueuedWAI();

        vm.expectRevert(VeLocker.OnlyOwner.selector);
        locker.withdrawNativeAI();

        // Non-factory cannot call initialize or stakeFromFactory
        vm.expectRevert(VeLocker.OnlyFactory.selector);
        locker.initialize(attacker, attacker, 0, true);

        vm.expectRevert(VeLocker.OnlyFactory.selector);
        locker.stakeFromFactory(attacker, 0, true);

        // Implementation contract is locked against direct initialization
        VeLocker impl = VeLocker(payable(factory.implementation()));
        vm.expectRevert(VeLocker.OnlyFactory.selector);
        impl.initialize(attacker, attacker, 0, true);
        vm.stopPrank();

        // Owner cannot set invalid xSIBps (> 10_000)
        vm.prank(alice);
        vm.expectRevert(VeLocker.InvalidBps.selector);
        locker.setXSIBps(10_001);

        // Owner CAN withdraw queued WAI (5,000 WAI excess from Day 0)
        vm.prank(alice);
        uint256 waiOut = locker.withdrawQueuedWAI();
        assertEq(waiOut, 5000 ether);
        assertEq(wai.balanceOf(alice), 5000 ether);

        // Reentrancy guard tests via malicious owner contract across all entrypoints
        ReentrantOwner evil = new ReentrantOwner(factory);
        vm.deal(address(evil), 1000 ether);
        vm.warp(block.timestamp + 1 days);
        address evilLockerAddr = evil.stake{value: 1000 ether}(0, false);
        (, uint48 unlockEnd) = veSI.locks(evilLockerAddr);

        // Mode 1: re-enter withdrawAndUnwrap during withdrawAndUnwrap
        vm.warp(unlockEnd + 1);
        evil.triggerWithdrawAndUnwrap(1);
        assertTrue(evil.reentrancyBlocked(), "reentrancy into withdrawAndUnwrap blocked");

        // Modes 2-5: re-enter sweep / roll / withdrawQueuedWAI / withdrawNativeAI during withdrawNativeAI
        for (uint8 mode = 2; mode <= 5; ++mode) {
            vm.deal(evilLockerAddr, 1 ether);
            evil.triggerWithdrawNativeAI(mode);
            assertTrue(evil.reentrancyBlocked(), "reentrancy blocked across all entrypoints");
        }
    }

    // -------------------------------------------------------------------------
    // 6. Direct PoAI receive() + Counterfactual CREATE2 pre-funding + 1-day hold
    // -------------------------------------------------------------------------

    function test_6_counterfactualPreFunding_PoAIReceive_and_minCollateralHold() public {
        address operator = makeAddr("poai-operator");
        address predicted = factory.predictLocker(operator);

        // PoAI precompile / settlement streams 500 AI to predicted locker BEFORE deployment
        vm.deal(address(this), 1000 ether);
        (bool ok,) = predicted.call{value: 500 ether}("");
        assertTrue(ok);
        assertEq(predicted.balance, 500 ether);

        // Operator calls 1-click stakeAndLock with msg.value = 0 -> sweeps pre-funded 500 AI!
        vm.prank(operator);
        address deployed = factory.stakeAndLock{value: 0}(operator, 0, true);
        assertEq(deployed, predicted);
        (uint128 amt1,) = veSI.locks(deployed);
        assertEq(amt1, 500 ether, "counterfactual PoAI rewards swept on deploy");

        // Ongoing PoAI rewards sent directly via receive() are swept permissionlessly by hanzod
        (ok,) = deployed.call{value: 250 ether}("");
        assertTrue(ok);
        vm.prank(keeper);
        VeLocker(payable(deployed)).sweep();
        (uint128 amt2,) = veSI.locks(deployed);
        assertEq(amt2, 750 ether, "ongoing PoAI rewards auto-staked via permissionless sweep");

        // Verify 1-day MIN_COLLATERAL_HOLD enforcement on direct SI redemption
        vm.deal(bob, 100 ether);
        vm.prank(bob);
        VeLocker bobLocker = VeLocker(payable(factory.stakeAndLock{value: 100 ether}(bob, 10_000, false)));
        // Redeem xSI to SI and send back to bobLocker within < 1 day -> reverts CollateralLocked
        vm.startPrank(bob);
        uint256 bobSI = xSI.withdraw(xSI.balanceOf(bob));
        si.transfer(address(bobLocker), bobSI);
        vm.expectRevert(MockGovMinter.CollateralLocked.selector);
        bobLocker.withdrawAndUnwrap();

        // After 1 day hold elapses -> succeeds cleanly!
        vm.warp(block.timestamp + 1 days);
        uint256 returnedAI = bobLocker.withdrawAndUnwrap();
        vm.stopPrank();
        assertEq(returnedAI, 100 ether);
    }

    // -------------------------------------------------------------------------
    // 7. Live 36963 Standard Contracts Integration (WLUX, GovToken, GovMinter, LiquidLUX, VeVotes)
    // -------------------------------------------------------------------------

    function test_7_live36963StandardStackIntegration() public {
        address dao = makeAddr("timelock");
        WLUX liveWai = new WLUX("Wrapped AI", "WAI");
        GovToken liveSi = new GovToken("SI", "SI", address(this));
        GovMinter liveMinter = new GovMinter(address(liveSi), address(liveWai), dao, address(this), dao, address(0));
        liveSi.grantRole(liveSi.MINTER_ROLE(), address(liveMinter));
        LiquidLUX liveXsi = new LiquidLUX(address(liveSi), dao, dao, "Liquid SI", "xSI");
        VeVotes liveVesi = new VeVotes(IERC20(address(liveSi)), "Vote-Escrowed SI", "veSI");

        AutoVeLockFactory liveFactory = new AutoVeLockFactory(
            address(liveWai), address(liveMinter), address(liveSi), address(liveXsi), address(liveVesi)
        );

        // Stake 25,000 AI with 10% xSI split and autoRoll = true (exceeds 10,000 SI/day bootstrap cap)
        vm.deal(alice, 25_000 ether);
        vm.prank(alice);
        VeLocker liveLocker = VeLocker(payable(liveFactory.stakeAndLock{value: 25_000 ether}(alice, 1000, true)));

        // Day 0: 10,000 SI minted -> 1,000 SI to xSI (minus MINIMUM_LIQUIDITY=1e6 on first deposit), 9,000 SI to veSI, 15,000 WAI queued
        assertEq(liveWai.balanceOf(address(liveLocker)), 15_000 ether);
        assertEq(liveXsi.balanceOf(alice), 1000 ether - liveXsi.MINIMUM_LIQUIDITY());
        (uint128 locked0,) = liveVesi.locks(address(liveLocker));
        assertEq(locked0, 9000 ether);

        // Day 1 & Day 2: permissionless keeper sweeps remaining 15,000 WAI
        vm.warp(GENESIS_TS + 1 days);
        vm.prank(keeper);
        liveLocker.sweep();
        vm.warp(GENESIS_TS + 2 days);
        vm.prank(keeper);
        liveLocker.sweep();

        assertEq(liveWai.balanceOf(address(liveLocker)), 0);
        (uint128 lockedFinal, uint48 end0) = liveVesi.locks(address(liveLocker));
        assertEq(lockedFinal, 22_500 ether, "90% of 25,000 AI locked in live VeVotes");

        // Warmup over 6 weeks -> full warmed voting power; weekly roll() preserves warmup!
        vm.warp(GENESIS_TS + 6 weeks);
        uint256 votesBeforeRoll = liveVesi.getVotes(alice);
        assertEq(votesBeforeRoll, liveVesi.balanceOf(address(liveLocker)), "live VeVotes fully warmed");

        assertTrue(liveLocker.canRoll());
        vm.prank(keeper);
        uint48 end1 = liveLocker.roll();
        assertGt(end1, end0);
        assertEq(
            liveVesi.warmedBalanceOf(address(liveLocker)),
            liveVesi.balanceOf(address(liveLocker)),
            "live VeVotes warmup preserved on roll()"
        );
        assertGt(liveVesi.getVotes(alice), votesBeforeRoll, "live VeVotes power increased back to 4y max");

        // Disable autoRoll -> warp past unlock -> withdrawAndUnwrap returns 22,500 native AI
        vm.prank(alice);
        liveLocker.setAutoRoll(false);
        vm.warp(uint256(end1) + 1);
        vm.prank(alice);
        uint256 aiOut = liveLocker.withdrawAndUnwrap();
        assertEq(aiOut, 22_500 ether, "full 22,500 AI recovered from live 36963 stack");
    }
}
