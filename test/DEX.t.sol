// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {AMMV3Factory} from "@luxfi/amm/AMMV3Factory.sol";
import {DeployDEX} from "../script/DeployDEX.s.sol";
import {ListPool} from "../script/ListPool.s.sol";

contract DEXTest is Test {
    AMMV3Factory factory;
    ListPool lister;
    address timelock = makeAddr("timelock");
    address wai = address(0x1111);
    address lusd = address(0x2222);
    uint160 constant ONE = 2 ** 96; // price 1

    function setUp() public {
        factory = new DeployDEX().deploy(timelock);
        lister = new ListPool();
    }

    function test_factoryBelongsToTheDao() public {
        assertEq(factory.owner(), timelock);
        vm.expectRevert();
        factory.enableFeeAmount(250, 5);
        vm.prank(timelock);
        factory.enableFeeAmount(250, 5);
        assertEq(factory.feeAmountTickSpacing(250), 5);
    }

    function test_listCreatesAndPricesInOneCall() public {
        address pool = lister.list(factory, wai, lusd, 3000, ONE);
        assertEq(factory.getPool(wai, lusd, 3000), pool);
        assertEq(factory.getPool(lusd, wai, 3000), pool);
        assertEq(factory.allPoolsLength(), 1);
        assertEq(pool, factory.computeAddress(wai, lusd, 3000));
    }

    function test_cannotListTwiceOrAtAnUnlistedFee() public {
        lister.list(factory, wai, lusd, 3000, ONE);
        vm.expectRevert();
        lister.list(factory, lusd, wai, 3000, ONE);
        vm.expectRevert();
        lister.list(factory, wai, lusd, 1234, ONE);
    }
}
