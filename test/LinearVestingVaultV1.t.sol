// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {WLUX} from "@luxfi/tokens/WLUX.sol";
import {GovToken} from "@luxfi/governance/GovToken.sol";
import {GovMinter} from "@luxfi/governance/GovMinter.sol";
import {LiquidLUX} from "@luxfi/liquid/LiquidLUX.sol";
import {VeVotes} from "@luxfi/governance/VeVotes.sol";
import {AutoVeLockFactory} from "../src/governance/AutoVeLockFactory.sol";
import {VeLocker} from "../src/governance/VeLocker.sol";
import {HanzoTokenomics2T, IVeLocker, LinearVestingVaultV1} from "../src/governance/LinearVestingVaultV1.sol";
import {DeployGovernanceParamsAndVesting} from "../script/DeployGovernanceParamsAndVesting.s.sol";

contract MockERC20 is ERC20 {
    constructor() ERC20("Mock Token", "MOCK") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract ReentrantBeneficiary {
    LinearVestingVaultV1 public vault;
    bool public attempted;
    bool public reenterSucceeded;

    function setVault(LinearVestingVaultV1 vault_) external {
        vault = vault_;
    }

    receive() external payable {
        if (!attempted) {
            attempted = true;
            (bool ok,) = address(vault).call(abi.encodeWithSignature("release()"));
            reenterSucceeded = ok;
        }
    }
}

contract LinearVestingVaultV1Test is Test {
    uint64 internal constant START = 1_800_000_000;
    address internal constant KEEPER = address(0xBEEF);

    function test_2T_SupplySplitExactMath() public pure {
        assertEq(HanzoTokenomics2T.DAO_ALLOCATION, 1_000_000_000_000 ether);
        assertEq(HanzoTokenomics2T.COMPANY_ALLOCATION, 100_000_000_000 ether);
        assertEq(HanzoTokenomics2T.POAI_POOL, 900_000_000_000 ether);
        assertEq(HanzoTokenomics2T.HARD_CAP, 2_000_000_000_000 ether);

        // Exact hard cap sum: 1T + 100B + 900B == 2T
        assertEq(
            HanzoTokenomics2T.DAO_ALLOCATION + HanzoTokenomics2T.COMPANY_ALLOCATION + HanzoTokenomics2T.POAI_POOL,
            HanzoTokenomics2T.HARD_CAP
        );

        // Duration presets: VEST_4Y, VEST_10Y, VEST_100Y
        assertEq(HanzoTokenomics2T.VEST_4Y, 126_230_400);
        assertEq(HanzoTokenomics2T.VEST_4Y, 4 * HanzoTokenomics2T.YEAR_SECONDS);
        assertEq(HanzoTokenomics2T.VEST_10Y, 315_576_000);
        assertEq(HanzoTokenomics2T.VEST_10Y, 10 * HanzoTokenomics2T.YEAR_SECONDS);
        assertEq(HanzoTokenomics2T.VEST_100Y, 3_155_760_000);
        assertEq(HanzoTokenomics2T.VEST_100Y, 25 * HanzoTokenomics2T.VEST_4Y);

        // 4-year halving series: Era 0 = 450B, asymptotic sum across 64 eras <= 900B
        uint256 sum;
        for (uint256 k = 0; k < 64; ++k) {
            sum += HanzoTokenomics2T.POAI_POOL >> (k + 1);
        }
        assertEq(HanzoTokenomics2T.POAI_POOL >> 1, HanzoTokenomics2T.POAI_ERA0_CAP);
        assertEq(HanzoTokenomics2T.POAI_ERA0_CAP, 450_000_000_000 ether);
        assertLe(sum, HanzoTokenomics2T.POAI_POOL);
        assertGt(sum, HanzoTokenomics2T.POAI_POOL - 1 ether);
    }

    function test_DAO_100YearVault_Halving4YAnnualStepSchedule() public {
        address daoSafe = HanzoTokenomics2T.HANZO_DAO_TIMELOCK;
        uint64 yr = HanzoTokenomics2T.YEAR_SECONDS;
        vm.warp(START - 10 days);

        LinearVestingVaultV1 vault = new LinearVestingVaultV1(
            daoSafe, START, HanzoTokenomics2T.VEST_100Y, 0, LinearVestingVaultV1.Curve.HALVING_4Y_ANNUAL_STEP
        );
        vm.deal(address(vault), HanzoTokenomics2T.DAO_ALLOCATION);

        assertEq(uint8(vault.CURVE()), uint8(LinearVestingVaultV1.Curve.HALVING_4Y_ANNUAL_STEP));
        assertEq(
            uint256(vault.ANNUAL_STEP_Y0_BPS()) + vault.ANNUAL_STEP_Y1_BPS() + vault.ANNUAL_STEP_Y2_BPS()
                + vault.ANNUAL_STEP_Y3_BPS(),
            vault.WEIGHT_BPS_DENOMINATOR()
        );

        // Before start and at start: 0
        assertEq(vault.vestedAmount(START - 1), 0);
        assertEq(vault.vestedAmount(START), 0);

        // Year 1: exact 15.91% = 159.1B AI
        assertEq(vault.vestedAmount(START + 1 * yr), 159_100_000_000 ether);

        // Year 2: 15.91% + 13.38% = 29.29% = 292.9B AI
        assertEq(vault.vestedAmount(START + 2 * yr), 292_900_000_000 ether);

        // Year 3: 29.29% + 11.25% = 40.54% = 405.4B AI
        assertEq(vault.vestedAmount(START + 3 * yr), 405_400_000_000 ether);

        // Year 4 (end of Era 0): 40.54% + 9.46% = exact 50.00% = 500B AI
        assertEq(vault.vestedAmount(START + 4 * yr), 500_000_000_000 ether);

        // Year 5 (Era 1, Year 1): 50% + 7.955% (exact 0.5x Year 1) = 57.955% = 579.55B AI
        assertEq(vault.vestedAmount(START + 5 * yr), 579_550_000_000 ether);
        assertEq(
            vault.vestedAmount(START + 5 * yr) - vault.vestedAmount(START + 4 * yr),
            vault.vestedAmount(START + 1 * yr) / 2
        );

        // Year 8 (end of Era 1): exact 75.00% = 750B AI
        assertEq(vault.vestedAmount(START + 8 * yr), 750_000_000_000 ether);

        // Year 12 (end of Era 2): exact 87.50% = 875B AI
        assertEq(vault.vestedAmount(START + 12 * yr), 875_000_000_000 ether);

        // Year 16 (end of Era 3): exact 93.75% = 937.5B AI
        assertEq(vault.vestedAmount(START + 16 * yr), 937_500_000_000 ether);

        // Year 100 (25 four-year super-cycles): exact 100.00% = 1T AI (residual dust cleanly released)
        assertEq(vault.vestedAmount(START + 100 * yr), 1_000_000_000_000 ether);
        assertEq(vault.vestedAmount(START + 150 * yr), 1_000_000_000_000 ether);

        // Permissionless releases across Year 1, Year 4, Year 5, Year 8, Year 100
        vm.warp(START + 1 * yr);
        uint256 balBefore = daoSafe.balance;
        vm.prank(KEEPER);
        assertEq(vault.release(), 159_100_000_000 ether);
        assertEq(daoSafe.balance - balBefore, 159_100_000_000 ether);

        vm.warp(START + 4 * yr);
        vm.prank(KEEPER);
        assertEq(vault.release(), 340_900_000_000 ether);

        vm.warp(START + 5 * yr);
        vm.prank(KEEPER);
        assertEq(vault.release(), 79_550_000_000 ether);

        vm.warp(START + 8 * yr);
        vm.prank(KEEPER);
        assertEq(vault.release(), 170_450_000_000 ether);

        vm.warp(START + 100 * yr);
        vm.prank(KEEPER);
        assertEq(vault.release(), 250_000_000_000 ether);

        assertEq(vault.released(), HanzoTokenomics2T.DAO_ALLOCATION);
        assertEq(address(vault).balance, 0);
        vm.expectRevert(LinearVestingVaultV1.NothingToRelease.selector);
        vault.release();
    }

    function test_DAO_100YearVault_Halving4YSchedule() public {
        address daoSafe = HanzoTokenomics2T.HANZO_DAO_TIMELOCK;
        uint64 era = HanzoTokenomics2T.VEST_4Y;
        vm.warp(START - 10 days);

        LinearVestingVaultV1 vault = new LinearVestingVaultV1(
            daoSafe, START, HanzoTokenomics2T.VEST_100Y, 0, LinearVestingVaultV1.Curve.HALVING_4Y
        );
        vm.deal(address(vault), HanzoTokenomics2T.DAO_ALLOCATION);

        assertEq(vault.beneficiary(), daoSafe);
        assertEq(uint8(vault.CURVE()), uint8(LinearVestingVaultV1.Curve.HALVING_4Y));
        assertEq(vault.DURATION(), 3_155_760_000);

        // Before start and at start: 0 vested
        assertEq(vault.vestedAmount(START - 1), 0);
        assertEq(vault.vestedAmount(START), 0);
        vm.expectRevert(LinearVestingVaultV1.NothingToRelease.selector);
        vault.release();

        // Mid-Era 0 (Year 2): 25% = 250B AI
        assertEq(vault.vestedAmount(START + era / 2), 250_000_000_000 ether);

        // End of Era 0 (Year 4): exact 50% = 500B AI
        assertEq(vault.vestedAmount(START + era), 500_000_000_000 ether);

        // End of Era 1 (Year 8): exact 75% = 750B AI
        assertEq(vault.vestedAmount(START + 2 * era), 750_000_000_000 ether);

        // End of Era 2 (Year 12): exact 87.5% = 875B AI
        assertEq(vault.vestedAmount(START + 3 * era), 875_000_000_000 ether);

        // End of Era 3 (Year 16): exact 93.75% = 937.5B AI
        assertEq(vault.vestedAmount(START + 4 * era), 937_500_000_000 ether);

        // Just before 100y completion: strictly < 1T, residual ~1T / 2^25
        uint256 almostEnd = vault.vestedAmount(START + HanzoTokenomics2T.VEST_100Y - 1);
        assertLt(almostEnd, HanzoTokenomics2T.DAO_ALLOCATION);
        assertGt(almostEnd, HanzoTokenomics2T.DAO_ALLOCATION - 30_000 ether);

        // At 100y completion (25 eras): exact 100% = 1T AI (residual dust released cleanly)
        assertEq(vault.vestedAmount(START + HanzoTokenomics2T.VEST_100Y), 1_000_000_000_000 ether);
        assertEq(vault.vestedAmount(START + 150 * HanzoTokenomics2T.YEAR_SECONDS), 1_000_000_000_000 ether);
    }

    function test_Halving1Y_TenYearAndLux100YearSchedule() public {
        address luxDaoSafe = address(0x51284Dc20000000000000000000000000000CCE2);
        uint64 luxStart = HanzoTokenomics2T.LUX_GENESIS_START; // 2020-01-01T00:00:00Z (1577836800)
        uint64 yr = HanzoTokenomics2T.YEAR_SECONDS;

        // 10-year Annual-Halving vault (VEST_10Y = 315,576,000s)
        LinearVestingVaultV1 vault10y = new LinearVestingVaultV1(
            luxDaoSafe, luxStart, HanzoTokenomics2T.VEST_10Y, 0, LinearVestingVaultV1.Curve.HALVING_1Y
        );
        vm.deal(address(vault10y), HanzoTokenomics2T.DAO_ALLOCATION);

        assertEq(vault10y.VEST_10Y(), 315_576_000);
        assertEq(vault10y.vestedAmount(luxStart), 0);
        // Year 1 = 50%
        assertEq(vault10y.vestedAmount(luxStart + 1 * yr), 500_000_000_000 ether);
        // Year 2 = 75%
        assertEq(vault10y.vestedAmount(luxStart + 2 * yr), 750_000_000_000 ether);
        // Year 3 = 87.5%
        assertEq(vault10y.vestedAmount(luxStart + 3 * yr), 875_000_000_000 ether);
        // Year 4 = 93.75%
        assertEq(vault10y.vestedAmount(luxStart + 4 * yr), 937_500_000_000 ether);
        // Year 7 (LUX 2020-01-01 -> 2027-01-01): exact 99.21875% = 992,187,500,000
        assertEq(vault10y.vestedAmount(luxStart + 7 * yr), 992_187_500_000 ether);
        // Just before Year 10: residual is ~1/1024 (976,562,500)
        uint256 before10y = vault10y.vestedAmount(luxStart + HanzoTokenomics2T.VEST_10Y - 1);
        assertLt(before10y, HanzoTokenomics2T.DAO_ALLOCATION);
        assertGt(before10y, HanzoTokenomics2T.DAO_ALLOCATION - 976_562_600 ether);
        // At Year 10: exact 100.00% (final 1/1024 = 0.0977% dust cleanly released)
        assertEq(vault10y.vestedAmount(luxStart + HanzoTokenomics2T.VEST_10Y), 1_000_000_000_000 ether);

        // LUX 100-year Annual-Halving vault anchored at 2020-01-01T00:00:00Z
        LinearVestingVaultV1 vaultLux100y = new LinearVestingVaultV1(
            luxDaoSafe, luxStart, HanzoTokenomics2T.VEST_100Y, 0, LinearVestingVaultV1.Curve.HALVING_1Y
        );
        vm.deal(address(vaultLux100y), HanzoTokenomics2T.DAO_ALLOCATION);

        // At 2026-12-26 (~7y into LUX's 100y schedule): between Year 6 (98.4375%) and Year 7 (99.21875%)
        uint64 dec26_2026 = 1_798_243_200;
        uint256 vestedDec26 = vaultLux100y.vestedAmount(dec26_2026);
        assertGt(vestedDec26, 984_375_000_000 ether);
        assertLt(vestedDec26, 992_187_500_000 ether);
        // At Year 100: exact 100.00%
        assertEq(vaultLux100y.vestedAmount(luxStart + HanzoTokenomics2T.VEST_100Y), 1_000_000_000_000 ether);

        // Permissionless release on 10y vault at Year 7 and Year 10
        vm.warp(luxStart + 7 * yr);
        vm.prank(KEEPER);
        assertEq(vault10y.release(), 992_187_500_000 ether);

        vm.warp(luxStart + HanzoTokenomics2T.VEST_10Y);
        vm.prank(KEEPER);
        assertEq(vault10y.release(), 7_812_500_000 ether);
        assertEq(vault10y.released(), HanzoTokenomics2T.DAO_ALLOCATION);
    }

    function test_DAO_100YearVault_LinearModeAlsoSupported() public {
        address daoBeneficiary = HanzoTokenomics2T.HANZO_DAO_TIMELOCK;
        vm.warp(START);

        LinearVestingVaultV1 vault = new LinearVestingVaultV1(
            daoBeneficiary, START, HanzoTokenomics2T.VEST_100Y, 0, LinearVestingVaultV1.Curve.LINEAR
        );
        vm.deal(address(vault), HanzoTokenomics2T.DAO_ALLOCATION);

        assertEq(vault.vestedAmount(START + HanzoTokenomics2T.YEAR_SECONDS), 10_000_000_000 ether);
        assertEq(vault.vestedAmount(START + 25 * HanzoTokenomics2T.YEAR_SECONDS), 250_000_000_000 ether);
        assertEq(vault.vestedAmount(START + 50 * HanzoTokenomics2T.YEAR_SECONDS), 500_000_000_000 ether);
        assertEq(vault.vestedAmount(START + HanzoTokenomics2T.VEST_100Y), 1_000_000_000_000 ether);
    }

    function test_Company_4YearVault_ExactLinearScheduleAndRealVeLockerAutoStake() public {
        address corpSafe = HanzoTokenomics2T.HANZO_CORP_SAFE;
        vm.warp(START);

        LinearVestingVaultV1 vault =
            new LinearVestingVaultV1(corpSafe, START, HanzoTokenomics2T.VEST_4Y, 0, LinearVestingVaultV1.Curve.LINEAR);
        vm.deal(address(vault), HanzoTokenomics2T.COMPANY_ALLOCATION);

        // Check exact 1y / 2y / 4y milestones
        uint64 y1 = START + HanzoTokenomics2T.YEAR_SECONDS;
        uint64 y2 = START + 2 * HanzoTokenomics2T.YEAR_SECONDS;
        uint64 y4 = START + HanzoTokenomics2T.VEST_4Y;

        assertEq(vault.vestedAmount(y1), 25_000_000_000 ether);
        assertEq(vault.vestedAmount(y2), 50_000_000_000 ether);
        assertEq(vault.vestedAmount(y4), 100_000_000_000 ether);
        assertEq(vault.vestedAmount(y4 + 365 days), 100_000_000_000 ether);

        // Deploy real Hanzo AutoVeLockFactory + VeLocker stack from origin/main
        WLUX wai = new WLUX("Wrapped AI", "WAI");
        GovToken si = new GovToken("SI", "SI", address(this));
        LiquidLUX xsi = new LiquidLUX(address(si), address(this), address(this), "xSI", "xSI");
        VeVotes vesi = new VeVotes(IERC20(address(si)), "veSI", "veSI");
        GovMinter minter =
            new GovMinter(address(si), address(wai), address(this), address(this), address(this), address(0));
        si.grantRole(si.MINTER_ROLE(), address(minter));

        AutoVeLockFactory factory =
            new AutoVeLockFactory(address(wai), address(minter), address(si), address(xsi), address(vesi));

        // Corp Safe deploys its personal ERC-1167 VeLocker clone (100% veSI, autoRoll=true)
        vm.prank(corpSafe);
        address lockerAddr = factory.stakeAndLock(corpSafe, 0, true);
        VeLocker locker = VeLocker(payable(lockerAddr));

        // Year 1: non-beneficiary cannot call releaseAndAutoStake
        vm.warp(y1);
        vm.prank(KEEPER);
        vm.expectRevert(LinearVestingVaultV1.NotBeneficiary.selector);
        vault.releaseAndAutoStake(IVeLocker(lockerAddr));

        // Zero locker rejected
        vm.prank(corpSafe);
        vm.expectRevert(LinearVestingVaultV1.ZeroAddress.selector);
        vault.releaseAndAutoStake(IVeLocker(address(0)));

        // Beneficiary 1-click claim -> real VeLocker.sweep():
        // Wraps all 25B AI -> WAI, mints up to GovMinter daily cap into 4y rolling veSI, queues remainder in WAI cleanly!
        vm.prank(corpSafe);
        uint256 claimed1 = vault.releaseAndAutoStake(IVeLocker(lockerAddr));
        assertEq(claimed1, 25_000_000_000 ether);
        assertEq(vault.released(), 25_000_000_000 ether);
        assertEq(lockerAddr.balance, 0);
        // 10,000 SI minted on day 1 (bootstrap cap) + remaining WAI queued safely inside VeLocker
        assertEq(vesi.totalLocked(), 10_000 ether);
        assertEq(wai.balanceOf(lockerAddr), 25_000_000_000 ether - 10_000 ether);
        assertEq(vesi.delegates(lockerAddr), corpSafe);

        // Year 2: release next 25B directly via auto-stake (mints next daily cap + queues WAI)
        vm.warp(y2);
        vm.prank(corpSafe);
        uint256 claimed2 = vault.releaseAndAutoStake(IVeLocker(lockerAddr));
        assertEq(claimed2, 25_000_000_000 ether);
        assertEq(vesi.totalLocked(), 20_000 ether);

        // Year 4: permissionless release of final 50B AI directly to corpSafe
        vm.warp(y4);
        uint256 safeBalBefore = corpSafe.balance;
        vm.prank(KEEPER);
        uint256 rel4 = vault.release();
        assertEq(rel4, 50_000_000_000 ether);
        assertEq(corpSafe.balance - safeBalBefore, 50_000_000_000 ether);
        assertEq(vault.released(), HanzoTokenomics2T.COMPANY_ALLOCATION);
        assertEq(address(vault).balance, 0);
        assertEq(locker.owner(), corpSafe);
    }

    function test_TransferBeneficiary_SafeRotation() public {
        address bootstrapDaoSafe = address(0x1111);
        address foundationDaoSafe = address(0x2222);
        vm.warp(START);

        LinearVestingVaultV1 vault =
            new LinearVestingVaultV1(bootstrapDaoSafe, START, 4 * 365 days, 0, LinearVestingVaultV1.Curve.LINEAR);
        vm.deal(address(vault), 400 ether);

        // Non-beneficiary rejected
        vm.prank(KEEPER);
        vm.expectRevert(LinearVestingVaultV1.NotBeneficiary.selector);
        vault.transferBeneficiary(foundationDaoSafe);

        // Zero address rejected
        vm.prank(bootstrapDaoSafe);
        vm.expectRevert(LinearVestingVaultV1.ZeroAddress.selector);
        vault.transferBeneficiary(address(0));

        // Rotate bootstrap 1/1 0x9011 Safe -> Zoo Labs Foundation Inc / DAO Safe
        vm.prank(bootstrapDaoSafe);
        vault.transferBeneficiary(foundationDaoSafe);
        assertEq(vault.beneficiary(), foundationDaoSafe);

        // Old beneficiary rejected
        vm.prank(bootstrapDaoSafe);
        vm.expectRevert(LinearVestingVaultV1.NotBeneficiary.selector);
        vault.transferBeneficiary(bootstrapDaoSafe);

        // Release goes to new beneficiary
        vm.warp(START + 2 * 365 days);
        vm.prank(KEEPER);
        uint256 amount = vault.release();
        assertEq(amount, 200 ether);
        assertEq(foundationDaoSafe.balance, 200 ether);
        assertEq(bootstrapDaoSafe.balance, 0);
    }

    function test_ReentrancyBlockedOnRelease() public {
        ReentrantBeneficiary attacker = new ReentrantBeneficiary();
        vm.warp(START);

        LinearVestingVaultV1 vault =
            new LinearVestingVaultV1(address(attacker), START, 100 days, 0, LinearVestingVaultV1.Curve.LINEAR);
        attacker.setVault(vault);
        vm.deal(address(vault), 100 ether);

        vm.warp(START + 50 days);
        vault.release();

        assertTrue(attacker.attempted());
        assertFalse(attacker.reenterSucceeded());
        assertEq(address(attacker).balance, 50 ether);
        assertEq(vault.released(), 50 ether);
    }

    function test_OptionalCliffAndERC20Vesting() public {
        address ben = address(0xCAFE);
        uint64 cliff = 365 days;
        uint64 duration = 4 * 365 days;
        vm.warp(START);

        LinearVestingVaultV1 vault =
            new LinearVestingVaultV1(ben, START, duration, cliff, LinearVestingVaultV1.Curve.LINEAR);
        MockERC20 token = new MockERC20();
        token.mint(address(vault), 4000 ether);

        assertEq(vault.cliffEnd(), uint256(START) + cliff);

        // Just before cliff: 0 vested
        vm.warp(START + cliff - 1);
        assertEq(vault.vestedAmount(address(token), uint64(block.timestamp)), 0);
        assertEq(vault.releasable(address(token)), 0);
        vm.expectRevert(LinearVestingVaultV1.NothingToRelease.selector);
        vault.release(address(token));

        // At cliff: 25% unlocked immediately
        vm.warp(START + cliff);
        assertEq(vault.releasable(address(token)), 1000 ether);
        vm.prank(KEEPER);
        uint256 rel = vault.release(address(token));
        assertEq(rel, 1000 ether);
        assertEq(token.balanceOf(ben), 1000 ether);

        // At end: 100% unlocked
        vm.warp(START + duration);
        vm.prank(KEEPER);
        assertEq(vault.release(address(token)), 3000 ether);
        assertEq(token.balanceOf(ben), 4000 ether);
    }

    function test_ConstructorValidation() public {
        vm.expectRevert(LinearVestingVaultV1.ZeroAddress.selector);
        new LinearVestingVaultV1(address(0), START, 100 days, 0, LinearVestingVaultV1.Curve.LINEAR);

        vm.expectRevert(LinearVestingVaultV1.ZeroDuration.selector);
        new LinearVestingVaultV1(address(0x1), START, 0, 0, LinearVestingVaultV1.Curve.LINEAR);

        vm.expectRevert(abi.encodeWithSelector(LinearVestingVaultV1.CliffExceedsDuration.selector, 101 days, 100 days));
        new LinearVestingVaultV1(
            address(0x1), START, 100 days, 101 days, LinearVestingVaultV1.Curve.HALVING_4Y_ANNUAL_STEP
        );
    }

    function test_DeployScriptPresets() public {
        DeployGovernanceParamsAndVesting script = new DeployGovernanceParamsAndVesting();
        DeployGovernanceParamsAndVesting.Deployment memory d = script.deployHanzo(
            START,
            HanzoTokenomics2T.HANZO_DAO_TIMELOCK,
            HanzoTokenomics2T.HANZO_CORP_SAFE,
            HanzoTokenomics2T.HANZO_DAO_TIMELOCK,
            address(0x9999)
        );
        assertEq(d.daoVault.DURATION(), HanzoTokenomics2T.VEST_100Y);
        assertEq(uint8(d.daoVault.CURVE()), uint8(LinearVestingVaultV1.Curve.HALVING_4Y_ANNUAL_STEP));
        assertEq(d.companyVault.DURATION(), HanzoTokenomics2T.VEST_4Y);
        assertEq(uint8(d.companyVault.CURVE()), uint8(LinearVestingVaultV1.Curve.LINEAR));
        assertEq(d.daoVault.beneficiary(), HanzoTokenomics2T.HANZO_DAO_TIMELOCK);
        assertEq(d.companyVault.beneficiary(), HanzoTokenomics2T.HANZO_CORP_SAFE);
        assertEq(d.networkParams.NETWORK_ID(), 36_963);
        assertEq(d.networkParams.activePoAI().era0Cap, HanzoTokenomics2T.POAI_ERA0_CAP);
    }

    function testFuzz_MonotonicLinearVesting(uint64 dt1, uint64 dt2) public {
        dt1 = uint64(bound(dt1, 0, HanzoTokenomics2T.VEST_100Y + 365 days));
        dt2 = uint64(bound(dt2, dt1, HanzoTokenomics2T.VEST_100Y + 365 days));

        LinearVestingVaultV1 vault = new LinearVestingVaultV1(
            address(0x1234), START, HanzoTokenomics2T.VEST_100Y, 0, LinearVestingVaultV1.Curve.LINEAR
        );
        vm.deal(address(vault), HanzoTokenomics2T.DAO_ALLOCATION);

        uint256 v1 = vault.vestedAmount(START + dt1);
        uint256 v2 = vault.vestedAmount(START + dt2);
        assertLe(v1, v2);
        assertLe(v2, HanzoTokenomics2T.DAO_ALLOCATION);
    }

    function testFuzz_MonotonicHalving4YVesting(uint64 dt1, uint64 dt2) public {
        dt1 = uint64(bound(dt1, 0, HanzoTokenomics2T.VEST_100Y + 365 days));
        dt2 = uint64(bound(dt2, dt1, HanzoTokenomics2T.VEST_100Y + 365 days));

        LinearVestingVaultV1 vault = new LinearVestingVaultV1(
            address(0x1234), START, HanzoTokenomics2T.VEST_100Y, 0, LinearVestingVaultV1.Curve.HALVING_4Y
        );
        vm.deal(address(vault), HanzoTokenomics2T.DAO_ALLOCATION);

        uint256 v1 = vault.vestedAmount(START + dt1);
        uint256 v2 = vault.vestedAmount(START + dt2);
        assertLe(v1, v2);
        assertLe(v2, HanzoTokenomics2T.DAO_ALLOCATION);
    }

    function testFuzz_MonotonicHalving1YVesting(uint64 dt1, uint64 dt2) public {
        dt1 = uint64(bound(dt1, 0, HanzoTokenomics2T.VEST_10Y + 365 days));
        dt2 = uint64(bound(dt2, dt1, HanzoTokenomics2T.VEST_10Y + 365 days));

        LinearVestingVaultV1 vault = new LinearVestingVaultV1(
            address(0x1234), START, HanzoTokenomics2T.VEST_10Y, 0, LinearVestingVaultV1.Curve.HALVING_1Y
        );
        vm.deal(address(vault), HanzoTokenomics2T.DAO_ALLOCATION);

        uint256 v1 = vault.vestedAmount(START + dt1);
        uint256 v2 = vault.vestedAmount(START + dt2);
        assertLe(v1, v2);
        assertLe(v2, HanzoTokenomics2T.DAO_ALLOCATION);
    }

    function testFuzz_MonotonicHalving4YAnnualStepVesting(uint64 dt1, uint64 dt2) public {
        dt1 = uint64(bound(dt1, 0, HanzoTokenomics2T.VEST_100Y + 365 days));
        dt2 = uint64(bound(dt2, dt1, HanzoTokenomics2T.VEST_100Y + 365 days));

        LinearVestingVaultV1 vault = new LinearVestingVaultV1(
            address(0x1234), START, HanzoTokenomics2T.VEST_100Y, 0, LinearVestingVaultV1.Curve.HALVING_4Y_ANNUAL_STEP
        );
        vm.deal(address(vault), HanzoTokenomics2T.DAO_ALLOCATION);

        uint256 v1 = vault.vestedAmount(START + dt1);
        uint256 v2 = vault.vestedAmount(START + dt2);
        assertLe(v1, v2);
        assertLe(v2, HanzoTokenomics2T.DAO_ALLOCATION);
    }
}
