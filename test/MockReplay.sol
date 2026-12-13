// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {GenesisClaim} from "../src/genesis/GenesisClaim.sol";

/// The PoAI precompile's `claimReplay` (luxfi/precompile v0.19.29, selector 0x0f000000), as far as
/// GenesisClaim touches it: key(32) || amount(32) || proof(32*m); key = 12 zero bytes + recipient; leaf
/// keccak256(key || amount) under the OZ sorted-pair rule against an attested root; one-shot per key;
/// native credit; returns the amount. Errors mirror ErrNoAnchor, ErrShort, ErrRecipient, ErrReplayProof,
/// ErrAlreadyClaimed.
contract MockReplay {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    mapping(bytes32 root => bool) public attested;
    uint256 public anchors;
    mapping(bytes32 key => bool) public done;
    uint256 public lastGas;

    function attest(bytes32 root) external {
        attested[root] = true;
        anchors++;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        lastGas = gasleft();
        if (anchors == 0) revert("ErrNoAnchor");
        if (bytes4(input[:4]) != 0x0f000000) revert("ErrSelector");
        if (input.length < 68 || (input.length - 68) % 32 != 0 || (input.length - 68) / 32 > 64) revert("ErrShort");
        bytes32 key = bytes32(input[4:36]);
        uint256 amount = uint256(bytes32(input[36:68]));
        if (uint256(key) >> 160 != 0 || amount == 0) revert("ErrRecipient");
        bytes32[] memory proof = new bytes32[]((input.length - 68) / 32);
        for (uint256 i; i < proof.length; ++i) {
            proof[i] = bytes32(input[68 + 32 * i:100 + 32 * i]);
        }
        bytes32 leaf = keccak256(abi.encodePacked(key, amount));
        bool ok;
        ok = _anyRoot(proof, leaf);
        if (!ok) revert("ErrReplayProof");
        if (done[key]) revert("ErrAlreadyClaimed");
        done[key] = true;
        address to = address(uint160(uint256(key)));
        VM.deal(to, to.balance + amount);
        return abi.encode(amount);
    }

    // The real precompile holds one claims root per chain; the mock accepts any attested one.
    function _anyRoot(bytes32[] memory proof, bytes32 leaf) private view returns (bool) {
        bytes32 computed = MerkleProof.processProof(proof, leaf);
        return attested[computed];
    }
}

abstract contract Funding is Test {
    address internal constant PRE = 0x0300000000000000000000000000000000000000;

    function _precompile() internal {
        if (PRE.code.length == 0) vm.etch(PRE, type(MockReplay).runtimeCode);
    }

    /// Attest the one-leaf root for `c` (leaf = keccak256(pad32(c) || CAP), empty proof) and fund it.
    function _anchor(GenesisClaim c) internal {
        _precompile();
        MockReplay(PRE).attest(keccak256(abi.encodePacked(bytes32(uint256(uint160(address(c)))), c.CAP())));
    }

    function _fund(GenesisClaim c) internal {
        _anchor(c);
        c.fund(new bytes32[](0));
    }
}
