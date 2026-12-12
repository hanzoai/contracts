// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {GenesisClaim, IReplaySink} from "../src/genesis/GenesisClaim.sol";

/// Second red review (2026-12-12), ported to the current API. Each test is the attack; it passes when
/// the attack fails. R-HG1 (governance quorum floor) is open upstream in luxfi/standard and is not
/// ported until its fix lands.
contract RSink is IReplaySink {
    uint256 public total;

    function credit(address, uint256 amount) external {
        total += amount;
    }
}

contract RedClaim is Test {
    uint256 constant ANCHOR_CUM = 81_314 ether;
    uint256 constant CAP = 64_353.8 ether;
    uint256 iamKey = 0xA11CE;
    address eve = address(0xE7E);

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function _leaf(bytes32 key, uint256 amount) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(keccak256("hanzo/genesis-claim/leaf/v1"), block.chainid, key, amount));
    }

    function _att(GenesisClaim c, bytes32 key, address to, uint256 amt, uint256 dl) internal view returns (bytes memory) {
        bytes32 d = keccak256(
            abi.encodePacked(
                "\x19\x01", c.domainSeparator(), keccak256(abi.encode(c.CLAIM_TYPEHASH(), key, to, amt, dl))
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(iamKey, d);
        return abi.encodePacked(r, s, v);
    }

    // R-GC1: an internal node must not verify as a leaf.
    function test_internalNodeAsLeafFails() public {
        RSink sink = new RSink();
        bytes32[4] memory lf;
        for (uint256 i; i < 4; ++i) {
            lf[i] = _leaf(keccak256(abi.encodePacked("id", i)), 1 ether);
        }
        bytes32 n01 = _pair(lf[0], lf[1]);
        bytes32 n23 = _pair(lf[2], lf[3]);
        GenesisClaim c = new GenesisClaim(_pair(n01, n23), sink, address(0x71), vm.addr(iamKey), 4 ether);
        (bytes32 k, bytes32 a) = n01 < n23 ? (n01, n23) : (n23, n01);
        uint256 amt = uint256(a);
        uint256 dl = block.timestamp + 1;
        bytes memory att = _att(c, k, eve, amt, dl);
        vm.expectRevert(GenesisClaim.BadProof.selector);
        c.claim(k, amt, new bytes32[](0), eve, dl, att);
        assertEq(sink.total(), 0);
    }

    // R-GC2: a root whose leaves total more than the cap cannot pay past it.
    function test_rootTotalBoundByCap() public {
        RSink sink = new RSink();
        bytes32 k0 = keccak256("a");
        bytes32 k1 = keccak256("b");
        bytes32 l0 = _leaf(k0, ANCHOR_CUM);
        bytes32 l1 = _leaf(k1, ANCHOR_CUM);
        GenesisClaim c = new GenesisClaim(_pair(l0, l1), sink, address(0x71), vm.addr(iamKey), ANCHOR_CUM);
        bytes32[] memory p = new bytes32[](1);
        uint256 dl = block.timestamp + 1;
        p[0] = l1;
        c.claim(k0, ANCHOR_CUM, p, eve, dl, _att(c, k0, eve, ANCHOR_CUM, dl));
        p[0] = l0;
        bytes memory att = _att(c, k1, eve, ANCHOR_CUM, dl);
        vm.expectRevert(GenesisClaim.CapExceeded.selector);
        c.claim(k1, ANCHOR_CUM, p, eve, dl, att);
        assertEq(sink.total(), ANCHOR_CUM);
    }

    // R-GC3: the same root on a second chain pays no one.
    function test_sameRootTwoChainsPaysOnce() public {
        bytes32 k = keccak256("alice-iam");
        uint256 amt = 1000 ether;
        vm.chainId(36963);
        bytes32 leaf36963 = _leaf(k, amt);
        bytes32 other = keccak256("pad");
        bytes32 root = _pair(leaf36963, other);
        bytes32[] memory p = new bytes32[](1);
        p[0] = other;
        RSink s1 = new RSink();
        RSink s2 = new RSink();
        GenesisClaim c1 = new GenesisClaim(root, s1, address(0x71), vm.addr(iamKey), amt);
        uint256 dl = block.timestamp + 1;
        c1.claim(k, amt, p, eve, dl, _att(c1, k, eve, amt, dl));
        vm.chainId(96369);
        GenesisClaim c2 = new GenesisClaim(root, s2, address(0x71), vm.addr(iamKey), amt);
        bytes memory att = _att(c2, k, eve, amt, dl);
        vm.expectRevert(GenesisClaim.BadProof.selector);
        c2.claim(k, amt, p, eve, dl, att);
        assertEq(s1.total() + s2.total(), amt);
    }
}
