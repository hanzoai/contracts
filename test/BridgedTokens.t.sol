// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {LRC20B} from "@luxfi/bridge/LRC20B.sol";
import {DeployBridged} from "../script/DeployBridged.s.sol";

contract BridgedTokensTest is Test {
    DeployBridged d;
    DeployBridged.Tokens t;
    address timelock = makeAddr("timelock");
    address bridge = makeAddr("bridge");
    address user = makeAddr("user");
    address attacker = makeAddr("attacker");

    function setUp() public {
        d = new DeployBridged();
        t = d.deploy(timelock, bridge, address(d));
    }

    function _all() internal view returns (LRC20B[4] memory a) {
        a = [t.lux, LRC20B(address(t.lusd)), LRC20B(address(t.eth)), LRC20B(address(t.btc))];
    }

    function test_metadata() public view {
        assertEq(t.lux.symbol(), "LUX");
        assertEq(t.lusd.symbol(), "LUSD");
        assertEq(t.eth.symbol(), "ETH");
        assertEq(t.btc.symbol(), "BTC");
        assertEq(t.btc.decimals(), 8);
        assertEq(t.eth.decimals(), 18);
    }

    function test_supplyStartsAtZero() public view {
        LRC20B[4] memory a = _all();
        for (uint256 i; i < 4; ++i) {
            assertEq(a[i].totalSupply(), 0);
        }
    }

    function test_deployerKeepsNothing() public view {
        LRC20B[4] memory a = _all();
        for (uint256 i; i < 4; ++i) {
            assertFalse(a[i].hasRole(a[i].DEFAULT_ADMIN_ROLE(), address(d)));
            assertFalse(a[i].hasRole(a[i].MINTER_ROLE(), address(d)));
            assertEq(a[i].owner(), timelock);
        }
    }

    function test_timelockAdminsAndBridgeMints() public view {
        LRC20B[4] memory a = _all();
        for (uint256 i; i < 4; ++i) {
            assertTrue(a[i].hasRole(a[i].DEFAULT_ADMIN_ROLE(), timelock));
            assertTrue(a[i].hasRole(a[i].DEFAULT_ADMIN_ROLE(), bridge));
            assertTrue(a[i].hasRole(a[i].MINTER_ROLE(), bridge));
            assertFalse(a[i].hasRole(a[i].MINTER_ROLE(), timelock)); // the DAO grants it by proposal
        }
    }

    function test_bridgeMintsAndBurns() public {
        LRC20B[4] memory a = _all();
        for (uint256 i; i < 4; ++i) {
            vm.prank(bridge);
            a[i].bridgeMint(user, 5e8);
            assertEq(a[i].balanceOf(user), 5e8);

            vm.prank(user);
            a[i].approve(bridge, 2e8);
            vm.prank(bridge);
            a[i].bridgeBurn(user, 2e8);
            assertEq(a[i].balanceOf(user), 3e8);
            assertEq(a[i].totalSupply(), 3e8);
        }
    }

    function test_burnNeedsAllowance() public {
        vm.prank(bridge);
        t.lux.bridgeMint(user, 10);
        vm.prank(bridge);
        vm.expectRevert(LRC20B.InsufficientAllowance.selector);
        t.lux.bridgeBurn(user, 10);
    }

    function test_nobodyElseMintsOrBurns() public {
        LRC20B[4] memory a = _all();
        for (uint256 i; i < 4; ++i) {
            vm.startPrank(attacker);
            vm.expectRevert();
            a[i].bridgeMint(attacker, 1);
            vm.expectRevert();
            a[i].bridgeBurn(user, 1);
            vm.expectRevert();
            a[i].grantMinter(attacker);
            vm.expectRevert();
            a[i].grantAdmin(attacker);
            vm.stopPrank();
            // the DAO's address alone cannot mint either: admin is not minter
            vm.prank(timelock);
            vm.expectRevert();
            a[i].bridgeMint(timelock, 1);
        }
    }

    function test_wrappersMintAndBurnThroughTheSameRoles() public {
        vm.prank(bridge);
        t.eth.mint(user, 9);
        assertEq(t.eth.balanceOf(user), 9);
        vm.expectRevert();
        vm.prank(attacker);
        t.btc.mint(attacker, 1);
    }

    function test_daoRevokesTheBridge() public {
        vm.prank(timelock);
        t.lusd.revokeMinter(bridge);
        vm.prank(bridge);
        vm.expectRevert();
        t.lusd.bridgeMint(user, 1);
    }

    function test_dailyMintLimitIsDaoSet() public {
        vm.prank(timelock);
        t.lux.setDailyMintLimit(100);
        vm.startPrank(bridge);
        t.lux.bridgeMint(user, 100);
        vm.expectRevert(LRC20B.MintLimitExceeded.selector);
        t.lux.bridgeMint(user, 1);
        vm.warp(block.timestamp + 1 days);
        t.lux.bridgeMint(user, 100);
        vm.stopPrank();
    }
}
