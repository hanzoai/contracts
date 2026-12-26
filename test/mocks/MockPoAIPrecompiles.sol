// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {AIMiningPrecompileLib, IAnchorPrecompile} from "../../src/poai/IPoAIPrecompiles.sol";

/**
 * @title MockAIMiningPrecompile
 * @notice Foundry `vm.etch` mock for `0x0300000000000000000000000000000000000000`
 *         matching `lux/precompile/ai/module.go` wire format byte-for-byte:
 *         - `0x01000000 || u32be(pkLen) || pk || u32be(msgLen) || msg || u32be(sigLen) || sig`
 *         - `0x03000000 || u32be(receiptLen) || receipt || u32be(sigLen) || sig`
 *
 *         A valid mock ML-DSA-65 signature (3309 bytes) has its first 32 bytes equal to
 *         `sha256(abi.encodePacked("MOCK-MLDSA65-SIG:", pubkey, message))`.
 *         A valid mock NVTrust TEE signature (64 bytes) has its first 32 bytes equal to
 *         `sha256(abi.encodePacked("MOCK-NVTRUST-SIG:", receipt))`.
 *         NEVER deploy outside local Foundry tests.
 */
contract MockAIMiningPrecompile {
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length < 4) revert("input too short");
        bytes4 sel = bytes4(input[0:4]);

        if (sel == AIMiningPrecompileLib.SELECTOR_VERIFY_MLDSA) {
            return _handleVerifyMLDSA(input[4:]);
        }
        if (sel == AIMiningPrecompileLib.SELECTOR_VERIFY_TEE) {
            return _handleVerifyTEE(input[4:]);
        }
        revert("unknown method selector");
    }

    function _handleVerifyMLDSA(bytes calldata data) internal pure returns (bytes memory) {
        (bytes calldata pubkey, uint256 off1) = _readBlob(data, 0);
        (bytes calldata message, uint256 off2) = _readBlob(data, off1);
        (bytes calldata sig,) = _readBlob(data, off2);

        if (
            pubkey.length != AIMiningPrecompileLib.MLDSA65_PUBKEY_LEN
                || sig.length != AIMiningPrecompileLib.MLDSA65_SIG_LEN
        ) {
            revert("invalid ML-DSA-65 key or signature size");
        }

        bytes32 expectedTag = sha256(abi.encodePacked("MOCK-MLDSA65-SIG:", pubkey, message));
        bytes32 actualTag = bytes32(sig[0:32]);
        bool valid = (actualTag == expectedTag);
        return abi.encode(valid);
    }

    function _handleVerifyTEE(bytes calldata data) internal pure returns (bytes memory) {
        (bytes calldata receipt, uint256 off1) = _readBlob(data, 0);
        (bytes calldata sig,) = _readBlob(data, off1);

        if (receipt.length < AIMiningPrecompileLib.TEE_RECEIPT_MIN_LEN || sig.length < 32) {
            revert("invalid TEE attestation receipt");
        }

        bytes32 expectedTag = sha256(abi.encodePacked("MOCK-NVTRUST-SIG:", receipt));
        bytes32 actualTag = bytes32(sig[0:32]);
        bool valid = (actualTag == expectedTag);
        return abi.encode(valid);
    }

    function _readBlob(
        bytes calldata data,
        uint256 offset
    )
        internal
        pure
        returns (bytes calldata blob, uint256 nextOffset)
    {
        if (offset + 4 > data.length) revert("input too short");
        uint32 len = uint32(bytes4(data[offset:offset + 4]));
        uint256 start = offset + 4;
        nextOffset = start + uint256(len);
        if (nextOffset > data.length) revert("input too short");
        blob = data[start:nextOffset];
    }
}

/**
 * @title MockAnchorPrecompile
 * @notice Foundry `vm.etch` mock for `0x0700000000000000000000000000000000000010`
 *         matching `lux/precompile/anchor/contract.go` byte-for-byte.
 */
contract MockAnchorPrecompile is IAnchorPrecompile {
    mapping(bytes32 => mapping(uint64 => bytes32)) private _roots;
    mapping(bytes32 => uint64) private _latest;
    mapping(bytes32 => bool) private _initialized;

    function submit(bytes32 appID, uint64 height, bytes32 root) external override returns (uint64) {
        if (_initialized[appID] && height <= _latest[appID]) {
            revert("anchor: height must exceed latest");
        }
        _roots[appID][height] = root;
        _latest[appID] = height;
        _initialized[appID] = true;
        return height;
    }

    function get(bytes32 appID, uint64 height) external view override returns (bytes32) {
        bytes32 root = _roots[appID][height];
        if (root == bytes32(0)) {
            revert("anchor: not found");
        }
        return root;
    }

    function getLatest(bytes32 appID) external view override returns (uint64) {
        return _latest[appID];
    }

    function list(bytes32 appID, uint64 from, uint64 to) external view override returns (bytes32[] memory out) {
        if (to <= from) revert("anchor: input too short");
        uint64 count = to - from;
        if (count > 256) revert("anchor: range exceeds 256 entries");
        out = new bytes32[](count);
        for (uint64 i = 0; i < count; ++i) {
            out[i] = _roots[appID][from + i];
        }
    }
}

/**
 * @title MockPoAICryptoHelpers
 * @notice Deterministic ML-DSA-65 & NVTrust mock artifact generators for Foundry tests.
 */
library MockPoAICryptoHelpers {
    /// @notice Construct a deterministic 1952-byte ML-DSA-65 mock public key from a seed.
    function mockPubkey(string memory seed) internal pure returns (bytes memory pk) {
        pk = new bytes(AIMiningPrecompileLib.MLDSA65_PUBKEY_LEN);
        bytes32 h = sha256(bytes(seed));
        for (uint256 i = 0; i < 32; ++i) {
            pk[i] = h[i];
        }
        pk[pk.length - 1] = h[31];
    }

    /// @notice Construct a deterministic 3309-byte valid mock ML-DSA-65 signature.
    function mockSignMLDSA65(bytes memory pubkey, bytes memory message) internal pure returns (bytes memory sig) {
        sig = new bytes(AIMiningPrecompileLib.MLDSA65_SIG_LEN);
        bytes32 tag = sha256(abi.encodePacked("MOCK-MLDSA65-SIG:", pubkey, message));
        for (uint256 i = 0; i < 32; ++i) {
            sig[i] = tag[i];
        }
    }

    /// @notice Construct a deterministic valid mock NVTrust TEE receipt (>= 48 bytes) and signature.
    function mockTEEReceiptAndSig(
        bytes32 deviceId,
        uint64 timestamp,
        uint64 nonce
    )
        internal
        pure
        returns (bytes memory receipt, bytes memory sig)
    {
        receipt = abi.encodePacked(deviceId, timestamp, nonce, "MOCK-NVIDIA-H100-NVTRUST-CERT-CHAIN");
        sig = new bytes(64);
        bytes32 tag = sha256(abi.encodePacked("MOCK-NVTRUST-SIG:", receipt));
        for (uint256 i = 0; i < 32; ++i) {
            sig[i] = tag[i];
        }
    }
}
