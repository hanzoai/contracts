// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {HanzoGenesis} from "../script/HanzoGenesis.s.sol";
import {SafeMigrate, ISafe} from "../script/SafeMigrate.s.sol";

/// The migration to a real multisig, run on the generated genesis state: the owner's own execTransaction adds an
/// owner and raises the threshold. The owner signs by approving the hash, so no key is used and nothing is executed
/// anywhere but in this test's memory.
contract SafeMigrateTest is Test {
    HanzoGenesis g;
    SafeMigrate m;
    ISafe safe;
    address owner;
    address newOwner;

    function setUp() public {
        g = new HanzoGenesis();
        m = new SafeMigrate();
        bytes32[5] memory none;
        HanzoGenesis.Stack memory s = g.deploy(1_789_776_000, 1_797_120_000, 36_962, none);
        safe = ISafe(s.safe);
        owner = g.SAFE_OWNER();
        newOwner = makeAddr("second-owner");
    }

    function _exec(bytes memory data) internal returns (bool) {
        uint256 n = safe.nonce();
        bytes32 h = m.safeTxHash(safe, data, n);
        assertEq(h, safe.getTransactionHash(address(safe), 0, data, 0, 0, 0, 0, address(0), address(0), n));
        vm.prank(owner);
        safe.approveHash(h);
        bytes memory sig = abi.encodePacked(bytes32(uint256(uint160(owner))), bytes32(0), uint8(1));
        vm.prank(owner);
        return safe.execTransaction(address(safe), 0, data, 0, 0, 0, 0, address(0), payable(address(0)), sig);
    }

    function test_addOwnerThenRaiseTheThresholdMovesNoFunds() public {
        uint256 bal = address(safe).balance;
        assertEq(bal, g.REPLAY_TOTAL());
        assertEq(safe.getThreshold(), 1);

        assertTrue(_exec(m.addOwnerData(newOwner)));
        address[] memory o = safe.getOwners();
        assertEq(o.length, 2);
        assertEq(safe.getThreshold(), 1);

        assertTrue(_exec(m.changeThresholdData(2)));
        assertEq(safe.getThreshold(), 2);
        assertEq(safe.nonce(), 2);
        assertEq(address(safe).balance, bal, "no fund moved");

        // with threshold 2 the old sole owner cannot act alone any more
        bytes memory data = m.changeThresholdData(1);
        bytes32 h = m.safeTxHash(safe, data, safe.nonce());
        vm.prank(owner);
        safe.approveHash(h);
        bytes memory sig = abi.encodePacked(bytes32(uint256(uint160(owner))), bytes32(0), uint8(1));
        vm.prank(owner);
        vm.expectRevert(bytes("GS020")); // signatures too short for two owners
        safe.execTransaction(address(safe), 0, data, 0, 0, 0, 0, address(0), payable(address(0)), sig);
    }

    function test_onlyTheOwnerCanStart() public {
        bytes memory data = m.addOwnerData(newOwner);
        bytes memory sig = abi.encodePacked(bytes32(uint256(uint160(newOwner))), bytes32(0), uint8(1));
        vm.prank(newOwner);
        vm.expectRevert(bytes("GS026")); // signer is not an owner
        safe.execTransaction(address(safe), 0, data, 0, 0, 0, 0, address(0), payable(address(0)), sig);
    }
}
