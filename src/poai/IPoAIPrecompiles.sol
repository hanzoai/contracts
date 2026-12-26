// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

/**
 * @title IAnchorPrecompile
 * @author Hanzo AI
 * @notice Canonical Solidity interface for the Lux/Hanzo Anchor precompile at
 *         `0x0700000000000000000000000000000000000010` (`lux/precompile/anchor/contract.go`).
 * @dev Exact 4-byte Solidity ABI selectors matching `anchor/contract.go`:
 *      - `submit(bytes32,uint64,bytes32)` -> stores root & enforces strict height monotonicity per appID
 *      - `get(bytes32,uint64)`            -> returns root at (appID, height) or reverts if absent
 *      - `getLatest(bytes32)`             -> returns latest anchored height for appID (0 if none)
 *      - `list(bytes32,uint64,uint64)`    -> returns roots for heights [from, to) (max 256)
 */
interface IAnchorPrecompile {
    /// @notice Store an anchored Merkle root at `(appID, height)`. Reverts if `height <= latestHeight`.
    function submit(bytes32 appID, uint64 height, bytes32 root) external returns (uint64);

    /// @notice Retrieve the anchored Merkle root at `(appID, height)`. Reverts if not found.
    function get(bytes32 appID, uint64 height) external view returns (bytes32);

    /// @notice Retrieve the latest anchored height for `appID` (`0` if uninitialized).
    function getLatest(bytes32 appID) external view returns (uint64);

    /// @notice Retrieve anchored roots for heights in `[from, to)` (max 256 entries).
    function list(bytes32 appID, uint64 from, uint64 to) external view returns (bytes32[] memory);
}

/**
 * @title IAIMiningPrecompile
 * @author Hanzo AI
 * @notice Reference interface for the Lux/Hanzo AI Mining precompile at
 *         `0x0300000000000000000000000000000000000000` (`lux/precompile/ai/module.go`).
 * @dev IMPORTANT: The Go precompile dispatches on fixed 4-byte big-endian selectors
 *      (`0x01000000` verifyMLDSA, `0x03000000` verifyTEE) with `uint32` big-endian
 *      length-prefixed `blobs()` framing rather than Solidity ABI encoding. Always invoke
 *      it through {AIMiningPrecompileLib} to guarantee byte-for-byte wire compatibility.
 */
interface IAIMiningPrecompile {
    function verifyMLDSA(
        bytes calldata pubkey,
        bytes calldata message,
        bytes calldata signature
    )
        external
        view
        returns (bool);

    function verifyTEE(bytes calldata receipt, bytes calldata signature) external view returns (bool);
}

/**
 * @title AIMiningPrecompileLib
 * @author Hanzo AI
 * @notice Exact byte-for-byte wire encoder for the native AI Mining precompile at
 *         `0x0300000000000000000000000000000000000000` (`lux/precompile/ai/module.go`) and
 *         canonical Hanzo v1 receipt/identity helpers.
 */
library AIMiningPrecompileLib {
    /// @notice Native AI Mining precompile address (`lux/precompile/ai/module.go::ContractAddress`).
    address internal constant AI_MINING_PRECOMPILE = 0x0300000000000000000000000000000000000000;

    /// @notice Native Anchor precompile address (`lux/precompile/anchor/contract.go::ContractAddress`).
    address internal constant ANCHOR_PRECOMPILE = 0x0700000000000000000000000000000000000010;

    /// @notice Precompile selector `SelectorVerifyMLDSA` (`module.go`).
    bytes4 internal constant SELECTOR_VERIFY_MLDSA = 0x01000000;

    /// @notice Precompile selector `SelectorVerifyTEE` (`module.go`).
    bytes4 internal constant SELECTOR_VERIFY_TEE = 0x03000000;

    /// @notice NIST FIPS 204 ML-DSA-65 (Level 3) public key size in bytes.
    uint256 internal constant MLDSA65_PUBKEY_LEN = 1952;

    /// @notice NIST FIPS 204 ML-DSA-65 (Level 3) signature size in bytes.
    uint256 internal constant MLDSA65_SIG_LEN = 3309;

    /// @notice Minimum TEE attestation receipt length (`ai_mining.go::NVTrustMinQuoteSize`).
    uint256 internal constant TEE_RECEIPT_MIN_LEN = 48;

    /// @notice Canonical v1 receipt signing domain prefix.
    bytes internal constant RECEIPT_V1_PREFIX = "hanzo-receipt-v1:";

    bytes16 private constant _HEX_LOWER = "0123456789abcdef";

    /// @notice Verify an ML-DSA signature via `0x0300...00` using exact `module.go` framing:
    ///         `0x01000000 || u32be(pkLen) || pk || u32be(msgLen) || msg || u32be(sigLen) || sig`.
    function verifyMLDSA(
        bytes memory pubkey,
        bytes memory message,
        bytes memory signature
    )
        internal
        view
        returns (bool)
    {
        if (pubkey.length == 0 || signature.length == 0) {
            return false;
        }
        bytes memory payload = abi.encodePacked(
            SELECTOR_VERIFY_MLDSA,
            uint32(pubkey.length),
            pubkey,
            uint32(message.length),
            message,
            uint32(signature.length),
            signature
        );
        (bool ok, bytes memory ret) = AI_MINING_PRECOMPILE.staticcall(payload);
        return ok && ret.length == 32 && uint256(bytes32(ret)) == 1;
    }

    /// @notice Verify a NIST FIPS 204 ML-DSA-65 signature (enforcing 1952B pubkey, 3309B sig).
    function verifyMLDSA65(
        bytes memory pubkey,
        bytes memory message,
        bytes memory signature
    )
        internal
        view
        returns (bool)
    {
        if (pubkey.length != MLDSA65_PUBKEY_LEN || signature.length != MLDSA65_SIG_LEN) {
            return false;
        }
        return verifyMLDSA(pubkey, message, signature);
    }

    /// @notice Verify an NVTrust / hardware TEE attestation via `0x0300...00` using exact `module.go` framing:
    ///         `0x03000000 || u32be(receiptLen) || receipt || u32be(sigLen) || sig`.
    function verifyTEE(bytes memory receipt, bytes memory signature) internal view returns (bool) {
        if (receipt.length < TEE_RECEIPT_MIN_LEN) {
            return false;
        }
        bytes memory payload =
            abi.encodePacked(SELECTOR_VERIFY_TEE, uint32(receipt.length), receipt, uint32(signature.length), signature);
        (bool ok, bytes memory ret) = AI_MINING_PRECOMPILE.staticcall(payload);
        return ok && ret.length == 32 && uint256(bytes32(ret)) == 1;
    }

    /// @notice Derive the canonical 8-byte `nodeId` as `sha256(pubkey)[:8]`.
    function deriveNodeId(bytes memory pubkey) internal pure returns (bytes8) {
        return bytes8(sha256(pubkey));
    }

    /// @notice Encode a 32-byte digest as 64 lowercase ASCII hex bytes.
    function toLowerHex64(bytes32 value) internal pure returns (bytes memory out) {
        out = new bytes(64);
        for (uint256 i = 0; i < 32; ++i) {
            uint8 b = uint8(value[i]);
            out[i * 2] = _HEX_LOWER[b >> 4];
            out[i * 2 + 1] = _HEX_LOWER[b & 0x0f];
        }
    }

    /// @notice Build the canonical v1 receipt signing message: `"hanzo-receipt-v1:" || hex(payloadSha256)`.
    function receiptSigningMessage(bytes32 payloadSha256) internal pure returns (bytes memory) {
        return abi.encodePacked(RECEIPT_V1_PREFIX, toLowerHex64(payloadSha256));
    }
}
