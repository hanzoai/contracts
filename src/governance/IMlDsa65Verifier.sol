// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/**
 * @title IMlDsa65Verifier
 * @author Hanzo AI Research & Zoo Labs Foundation
 * @notice Interface for post-quantum NIST FIPS 204 ML-DSA-65 signature verification
 *         used across HIP-0312 / ZIP-0607 AI improvement attestations, canary/privacy
 *         violation proofs, optimistic epoch challenges, and retention checkpoints.
 * @dev Production deployments on Hanzo L1 (chainID 36963) and Zoo Network invoke the
 *      native Lux/Hanzo ACI ML-DSA precompile at `0x0000000000000000000000000000000000012202`
 *      using wire format `0x65 || publicKey(1952) || uint256(messageLen) || signature(3309) || message`
 *      under FIPS 204 context `"lux-evm-precompile-mldsa-v1"`.
 */
interface IMlDsa65Verifier {
    /// @notice Verify an ML-DSA-65 signature over an arbitrary byte message.
    function verify(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view returns (bool);

    /// @notice Verify an ML-DSA-65 signature over a 32-byte digest.
    function verifyDigest(
        bytes calldata publicKey,
        bytes32 digest,
        bytes calldata signature
    ) external view returns (bool);

    /// @notice Compute the canonical keccak256 identifier of an ML-DSA-65 public key.
    function publicKeyHash(bytes calldata publicKey) external pure returns (bytes32);
}

/**
 * @title LuxAciMlDsa65Verifier
 * @notice Production adapter to the Lux/Hanzo ACI native NIST FIPS 204 ML-DSA-65 precompile.
 * @dev Exact wire compatibility with `luxfi/standard` `MLDSALib` (`MLDSA_PRECOMPILE = 0x12202`).
 */
contract LuxAciMlDsa65Verifier is IMlDsa65Verifier {
    /// @notice Native Lux/Hanzo ACI C-Chain ML-DSA verification precompile address.
    address public constant MLDSA_PRECOMPILE = 0x0000000000000000000000000000000000012202;

    /// @notice FIPS 204 ML-DSA-65 mode byte.
    uint8 public constant MODE_ML_DSA_65 = 0x65;

    /// @notice Exact ML-DSA-65 public key length in bytes (NIST FIPS 204).
    uint256 public constant PUBLIC_KEY_SIZE = 1952;

    /// @notice Exact ML-DSA-65 signature length in bytes (NIST FIPS 204).
    uint256 public constant SIGNATURE_SIZE = 3309;

    /// @notice FIPS 204 signing context bound by the native precompile.
    string public constant SIGNING_CONTEXT = "lux-evm-precompile-mldsa-v1";

    /// @inheritdoc IMlDsa65Verifier
    function verify(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) public view override returns (bool) {
        if (publicKey.length != PUBLIC_KEY_SIZE || signature.length != SIGNATURE_SIZE) {
            return false;
        }
        (bool ok, bytes memory out) = MLDSA_PRECOMPILE.staticcall(
            abi.encodePacked(MODE_ML_DSA_65, publicKey, uint256(message.length), signature, message)
        );
        return ok && out.length == 32 && uint256(bytes32(out)) == 1;
    }

    /// @inheritdoc IMlDsa65Verifier
    function verifyDigest(
        bytes calldata publicKey,
        bytes32 digest,
        bytes calldata signature
    ) external view override returns (bool) {
        if (publicKey.length != PUBLIC_KEY_SIZE || signature.length != SIGNATURE_SIZE) {
            return false;
        }
        bytes memory msgBytes = abi.encodePacked(digest);
        (bool ok, bytes memory out) = MLDSA_PRECOMPILE.staticcall(
            abi.encodePacked(MODE_ML_DSA_65, publicKey, uint256(32), signature, msgBytes)
        );
        return ok && out.length == 32 && uint256(bytes32(out)) == 1;
    }

    /// @inheritdoc IMlDsa65Verifier
    function publicKeyHash(bytes calldata publicKey) external pure override returns (bytes32) {
        return keccak256(publicKey);
    }
}

/**
 * @title MockMlDsa65Verifier
 * @notice Deterministic local-test verifier for Foundry test suites where the native
 *         Lux/Hanzo ACI precompile at `0x12202` is not loaded into standard anvil/forge EVM.
 * @dev Valid mock signature for `(publicKey, message)` is
 *      `abi.encodePacked(keccak256(abi.encodePacked("ML-DSA-65-MOCK", publicKey, message)))`.
 *      NEVER deploy this contract to production networks.
 */
contract MockMlDsa65Verifier is IMlDsa65Verifier {
    /// @notice Optional test toggle to force verification failure for negative tests.
    bool public forceFail;

    function setForceFail(bool shouldFail) external {
        forceFail = shouldFail;
    }

    /// @notice Helper for tests to compute a deterministic valid mock signature over bytes.
    function signMock(
        bytes calldata publicKey,
        bytes calldata message
    ) external pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked("ML-DSA-65-MOCK", publicKey, message)));
    }

    /// @notice Helper for tests to compute a deterministic valid mock signature over a digest.
    function signDigestMock(
        bytes calldata publicKey,
        bytes32 digest
    ) external pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked("ML-DSA-65-MOCK", publicKey, digest)));
    }

    /// @inheritdoc IMlDsa65Verifier
    function verify(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view override returns (bool) {
        if (forceFail || publicKey.length == 0 || signature.length != 32) {
            return false;
        }
        bytes32 expected = keccak256(abi.encodePacked("ML-DSA-65-MOCK", publicKey, message));
        return bytes32(signature) == expected;
    }

    /// @inheritdoc IMlDsa65Verifier
    function verifyDigest(
        bytes calldata publicKey,
        bytes32 digest,
        bytes calldata signature
    ) external view override returns (bool) {
        if (forceFail || publicKey.length == 0 || signature.length != 32) {
            return false;
        }
        bytes32 expected = keccak256(abi.encodePacked("ML-DSA-65-MOCK", publicKey, digest));
        return bytes32(signature) == expected;
    }

    /// @inheritdoc IMlDsa65Verifier
    function publicKeyHash(bytes calldata publicKey) external pure override returns (bytes32) {
        return keccak256(publicKey);
    }
}
