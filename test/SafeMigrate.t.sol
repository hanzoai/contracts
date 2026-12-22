// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {HanzoGenesis} from "../script/HanzoGenesis.s.sol";
import {SafeMigrate, ISafe} from "../script/SafeMigrate.s.sol";

/// The migration to a real multisig, run on the generated genesis state. Owners "sign" by approving the hash from
/// their own address, so no key is used and nothing is executed anywhere but in this test's memory.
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
        HanzoGenesis.Stack memory s = g.deploy(
            1_789_776_000,
            1_797_120_000,
            36_962,
            address(0x7e57000000000000000000000000000000000001),
            address(0x7e57000000000000000000000000000000000002),
            none
        );
        safe = ISafe(s.safe);
        owner = address(0x7e57000000000000000000000000000000000001);
        newOwner = makeAddr("second-owner");
    }

    /// `who` approves the transaction hash from its own address and executes it with that approval.
    function _exec(address who, bytes memory data) internal returns (bytes32 h) {
        uint256 n = safe.nonce();
        h = m.safeTxHash(safe, data, n);
        assertEq(h, safe.getTransactionHash(address(safe), 0, data, 0, 0, 0, 0, address(0), address(0), n));
        vm.startPrank(who);
        safe.approveHash(h);
        bytes memory sig = abi.encodePacked(bytes32(uint256(uint160(who))), bytes32(0), uint8(1));
        assertTrue(safe.execTransaction(address(safe), 0, data, 0, 0, 0, 0, address(0), payable(address(0)), sig));
        vm.stopPrank();
    }

    function _tryExec(address who, bytes memory data) internal returns (bool ok) {
        uint256 n = safe.nonce();
        bytes32 h = m.safeTxHash(safe, data, n);
        vm.startPrank(who);
        safe.approveHash(h);
        bytes memory sig = abi.encodePacked(bytes32(uint256(uint160(who))), bytes32(0), uint8(1));
        try safe.execTransaction(address(safe), 0, data, 0, 0, 0, 0, address(0), payable(address(0)), sig) returns (
            bool success
        ) {
            ok = success;
        } catch {
            ok = false;
        }
        vm.stopPrank();
    }

    /// Red's typo-lock: add an address nobody controls, then raise the threshold to 2. No second signature can ever
    /// exist, and the genesis owner alone can no longer act: the treasury is locked for good. Raw calldata, no guards.
    function test_migrationTypoLocksTheTreasuryForever() public {
        address typo = address(0xDeAd0000000000000000000000000000000dEad1); // no key, no code
        uint256 bal = address(safe).balance;
        _exec(owner, abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)", typo, 1));
        _exec(owner, abi.encodeWithSignature("changeThreshold(uint256)", 2));
        assertEq(safe.getThreshold(), 2);
        // the genesis owner cannot move anything, undo the threshold or send the balance out
        assertFalse(_tryExec(owner, abi.encodeWithSignature("changeThreshold(uint256)", 1)), "owner alone is refused");
        assertEq(address(safe).balance, bal, "funds are stuck");
    }

    /// The same mistake through the script is stopped: the typo never proves control, so phase 3 cannot be planned.
    function test_scriptGuardsStopTheTypoLock() public {
        address typo = address(0xDeAd0000000000000000000000000000000dEad1);
        _exec(owner, m.addOwnerData(safe, typo));
        assertEq(safe.getThreshold(), 1, "phase 1 leaves the threshold at 1");
        bytes32 proofHash = m.safeTxHash(safe, m.proofData(), safe.nonce());
        // nobody can approve for the typo address, so there is no proof and phase 3 refuses
        vm.expectRevert(bytes("threshold above the owners that proved control"));
        m.changeThresholdData(safe, typo, 2, proofHash);
        // and the treasury is still under the genesis owner
        assertTrue(
            _tryExec(owner, abi.encodeWithSignature("removeOwner(address,address,uint256)", address(1), typo, 1))
        );
        // the 3 args are (prevOwner, owner, threshold): the list is [typo, genesisOwner], so prev of typo is the sentinel
        assertEq(safe.getThreshold(), 1);
    }

    function test_scriptRefusesBadNewOwners() public {
        vm.expectRevert(bytes("new owner: zero"));
        m.addOwnerData(safe, address(0));
        vm.expectRevert(bytes("new owner: the Safe itself"));
        m.addOwnerData(safe, address(safe));
        vm.expectRevert(bytes("new owner: sentinel"));
        m.addOwnerData(safe, address(1));
        vm.expectRevert(bytes("new owner: already an owner"));
        m.addOwnerData(safe, owner);
    }

    function test_scriptRefusesBadThresholds() public {
        _exec(owner, m.addOwnerData(safe, newOwner));
        bytes32 proofHash = m.safeTxHash(safe, m.proofData(), safe.nonce());
        vm.expectRevert(bytes("threshold below 1"));
        m.changeThresholdData(safe, newOwner, 0, proofHash);
        vm.expectRevert(bytes("threshold above the owner count"));
        m.changeThresholdData(safe, newOwner, 3, proofHash);
        vm.expectRevert(bytes("phase 1 has not executed"));
        m.changeThresholdData(safe, makeAddr("stranger"), 1, proofHash);
    }

    /// The full plan: add, prove with the new owner's own execution, then raise the threshold. The balance is
    /// unchanged and afterwards both owners are needed.
    function test_twoPhasePlanSucceedsAndKeepsTheBalance() public {
        uint256 bal = address(safe).balance;
        assertEq(bal, g.REPLAY_TOTAL());
        assertEq(safe.getThreshold(), 1);

        _exec(owner, m.addOwnerData(safe, newOwner)); // phase 1
        assertEq(safe.getThreshold(), 1);
        assertTrue(safe.isOwner(newOwner));

        bytes32 proofHash = _exec(newOwner, m.proofData()); // phase 2: the NEW owner executes the no-op
        assertGt(safe.approvedHashes(newOwner, proofHash), 0, "the new owner's approval is on-chain");

        _exec(owner, m.changeThresholdData(safe, newOwner, 2, proofHash)); // phase 3
        assertEq(safe.getThreshold(), 2);
        assertEq(safe.nonce(), 3);
        assertEq(address(safe).balance, bal, "no fund moved");

        // with threshold 2 the genesis owner alone is refused
        assertFalse(_tryExec(owner, abi.encodeWithSignature("changeThreshold(uint256)", 1)));
    }

    function test_domainSeparatorAndChainIdArePrinted() public view {
        // the Safe's domain separator binds this chain id and the Safe address (EIP-712)
        bytes32 want = keccak256(
            abi.encode(
                keccak256("EIP712Domain(uint256 chainId,address verifyingContract)"), block.chainid, address(safe)
            )
        );
        assertEq(safe.domainSeparator(), want);
        assertEq(block.chainid, 36_962);
    }
}
