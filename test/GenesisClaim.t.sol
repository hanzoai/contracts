// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {GenesisClaim, IReplaySink} from "../src/genesis/GenesisClaim.sol";

contract Sink is IReplaySink {
    mapping(address => uint256) public credited;
    uint256 public total;

    function credit(address to, uint256 amount) external {
        credited[to] += amount;
        total += amount;
    }
}

contract GenesisClaimTest is Test {
    GenesisClaim claim;
    Sink sink;
    address timelock = makeAddr("timelock");
    uint256 signerKey = 0xA11CE;
    address signer;
    address alice = makeAddr("alice");
    address mallory = makeAddr("mallory");

    bytes32[4] keys;
    uint256[4] amounts = [uint256(100 ether), 7 ether, 42 ether, 1 ether];
    bytes32[4] leaves;
    bytes32 root;

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function setUp() public {
        signer = vm.addr(signerKey);
        for (uint256 i; i < 4; ++i) {
            keys[i] = keccak256(abi.encodePacked("iam-identity", i));
            leaves[i] = keccak256(abi.encodePacked(keys[i], amounts[i]));
        }
        root = _pair(_pair(leaves[0], leaves[1]), _pair(leaves[2], leaves[3]));
        sink = new Sink();
        claim = new GenesisClaim(root, sink, timelock, signer);
    }

    function _proof(uint256 i) internal view returns (bytes32[] memory p) {
        p = new bytes32[](2);
        p[0] = leaves[i ^ 1];
        p[1] = _pair(leaves[(i ^ 2) & 2], leaves[((i ^ 2) & 2) + 1]);
    }

    function _attest(
        uint256 pk,
        bytes32 key,
        address to,
        uint256 amount,
        uint256 deadline
    )
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                claim.domainSeparator(),
                keccak256(abi.encode(claim.CLAIM_TYPEHASH(), key, to, amount, deadline))
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _claim(uint256 i, address to) internal {
        uint256 dl = block.timestamp + 1 hours;
        claim.claim(keys[i], amounts[i], _proof(i), to, dl, _attest(signerKey, keys[i], to, amounts[i], dl));
    }

    function test_leafFormat() public view {
        assertEq(leaves[0], keccak256(abi.encodePacked(keys[0], amounts[0])));
    }

    function test_claimEveryLeaf() public {
        for (uint256 i; i < 4; ++i) {
            _claim(i, address(uint160(0x1000 + i)));
            assertEq(sink.credited(address(uint160(0x1000 + i))), amounts[i]);
            assertTrue(claim.claimed(keys[i]));
        }
        assertEq(sink.total(), 150 ether);
    }

    function test_doubleClaimReverts() public {
        _claim(0, alice);
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attest(signerKey, keys[0], alice, amounts[0], dl);
        bytes32[] memory p = _proof(0);
        vm.expectRevert(GenesisClaim.AlreadyClaimed.selector);
        claim.claim(keys[0], amounts[0], p, alice, dl, att);
        // a fresh attestation to another address does not reopen it
        att = _attest(signerKey, keys[0], mallory, amounts[0], dl);
        vm.expectRevert(GenesisClaim.AlreadyClaimed.selector);
        claim.claim(keys[0], amounts[0], p, mallory, dl, att);
        assertEq(sink.total(), amounts[0]);
    }

    function test_wrongAmountOrProofReverts() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes32[] memory p = _proof(0);
        bytes memory att = _attest(signerKey, keys[0], alice, amounts[0] + 1, dl);
        vm.expectRevert(GenesisClaim.BadProof.selector);
        claim.claim(keys[0], amounts[0] + 1, p, alice, dl, att);

        att = _attest(signerKey, keys[1], alice, amounts[1], dl);
        vm.expectRevert(GenesisClaim.BadProof.selector);
        claim.claim(keys[1], amounts[1], p, alice, dl, att); // proof of leaf 0
    }

    function test_attestationMustBeIAMs() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes32[] memory p = _proof(0);
        bytes memory att = _attest(0xBAD, keys[0], alice, amounts[0], dl);
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        claim.claim(keys[0], amounts[0], p, alice, dl, att);
    }

    function test_attestationBindsRecipient() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attest(signerKey, keys[0], alice, amounts[0], dl);
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        claim.claim(keys[0], amounts[0], _proof(0), mallory, dl, att); // relayer cannot redirect
        // but anyone may relay it to the bound payee
        vm.prank(mallory);
        claim.claim(keys[0], amounts[0], _proof(0), alice, dl, att);
        assertEq(sink.credited(alice), amounts[0]);
    }

    function test_attestationBindsKeyAndAmount() public {
        uint256 dl = block.timestamp + 1 hours;
        // IAM attested identity 1; it cannot be spent on identity 0
        bytes memory att = _attest(signerKey, keys[1], alice, amounts[1], dl);
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        claim.claim(keys[0], amounts[0], _proof(0), alice, dl, att);
    }

    function test_attestationDeadlineBindsOnlyTheSignature() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attest(signerKey, keys[0], alice, amounts[0], dl);
        bytes32[] memory p = _proof(0);
        vm.warp(dl + 1);
        vm.expectRevert(GenesisClaim.AttestationExpired.selector);
        claim.claim(keys[0], amounts[0], p, alice, dl, att);
        // the claim itself never expires: years later, a fresh attestation still redeems it
        vm.warp(block.timestamp + 5 * 365 days);
        _claim(0, alice);
        assertEq(sink.credited(alice), amounts[0]);
    }

    function test_malformedSignatureReverts() public {
        uint256 dl = block.timestamp + 1 hours;
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        claim.claim(keys[0], amounts[0], _proof(0), alice, dl, hex"1234");
    }

    function test_signerRotationIsTimelockOnly() public {
        address next = makeAddr("next");
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        claim.setSigner(next);
        vm.prank(timelock);
        vm.expectRevert(GenesisClaim.ZeroAddress.selector);
        claim.setSigner(address(0));
        vm.prank(timelock);
        claim.setSigner(next);
        assertEq(claim.signer(), next);

        // the old key no longer attests
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attest(signerKey, keys[0], alice, amounts[0], dl);
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        claim.claim(keys[0], amounts[0], _proof(0), alice, dl, att);
    }

    function test_constructorRejectsZero() public {
        vm.expectRevert(GenesisClaim.ZeroAddress.selector);
        new GenesisClaim(root, IReplaySink(address(0)), timelock, signer);
        vm.expectRevert(GenesisClaim.ZeroAddress.selector);
        new GenesisClaim(root, sink, address(0), signer);
        vm.expectRevert(GenesisClaim.ZeroAddress.selector);
        new GenesisClaim(root, sink, timelock, address(0));
    }

    function test_noWayToForfeit() public view {
        // no owner, no sweep, no root setter: the ABI is the whole story
        assertEq(claim.TIMELOCK(), timelock);
        assertEq(claim.ROOT(), root);
    }
}
