// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/// @notice Where a verified claim is paid: the PoAI crediting path (HIP-0001). The replay is mined
/// by work, so the payout is a credit, never a transfer out of a pre-funded pool.
interface IReplaySink {
    function credit(address to, uint256 amount) external;
}

/// @title GenesisClaim
/// @notice Redeems the historic usage replay. An entry is a leaf
///   keccak256(abi.encodePacked(LEAF_TAG, uint256 chainId, bytes32 key, uint256 amount))
/// (128 bytes; an internal node is 64) in a sorted-pair keccak Merkle tree whose root is fixed at
/// deploy, one root per chain. `key` is the IAM identity the usage was earned under. The sum of
/// all payouts can never pass CAP, whatever the tree or the signer says. Holding a proof is not enough: Hanzo IAM must also attest, with an
/// EIP-712 signature from its signer key (held in KMS), that `key` is bound to `recipient`. See
/// specs/genesis-claim.md.
///
/// A claim never expires: there is no deadline on the entry, no sweep, no owner. The attestation
/// carries a short deadline so a leaked signature cannot be replayed later; a holder who missed it
/// asks IAM for a fresh one. What happens to entries nobody redeems is a DAO decision, taken by
/// proposal against the sink; this contract cannot forfeit them.
contract GenesisClaim is EIP712 {
    bytes32 public constant CLAIM_TYPEHASH =
        keccak256("Claim(bytes32 key,address recipient,uint256 amount,uint256 deadline)");

    /// @notice Domain tag of a leaf. A leaf is 128 bytes and an internal node 64, and the tag keeps
    /// the two preimage spaces apart even if a tree were built carelessly.
    bytes32 public constant LEAF_TAG = keccak256("hanzo/genesis-claim/leaf/v1");

    bytes32 public immutable ROOT;
    /// @notice Hard ceiling on the sum of everything this contract ever credits (wei).
    uint256 public immutable CAP;
    IReplaySink public immutable SINK;
    /// @notice The only account that may rotate the IAM signer: the DAO Timelock.
    address public immutable TIMELOCK;

    /// @notice Address of the KMS-held key IAM attests with. Zero until the DAO sets it: no claim can
    /// pass while it is zero.
    address public signer;
    /// @notice Wei credited so far; never above CAP.
    uint256 public paid;
    mapping(bytes32 key => bool) public claimed;

    event Claimed(bytes32 indexed key, address indexed recipient, uint256 amount);
    event SignerSet(address indexed signer);

    error ZeroAddress();
    error NotTimelock();
    error AlreadyClaimed();
    error AttestationExpired();
    error BadProof();
    error BadAttestation();
    error CapExceeded();

    /// @param signer_ the IAM attestation key; zero at genesis is allowed (claims stay closed until the DAO sets it).
    constructor(bytes32 root, IReplaySink sink, address timelock, address signer_, uint256 cap)
        EIP712("HanzoGenesisClaim", "1")
    {
        if (address(sink) == address(0) || timelock == address(0) || cap == 0) revert ZeroAddress();
        ROOT = root;
        SINK = sink;
        TIMELOCK = timelock;
        CAP = cap;
        signer = signer_;
        emit SignerSet(signer_);
    }

    /// @notice Redeem `key` for `amount`, paid to `recipient`. Anyone may submit; the attestation
    /// binds the payee, so a relayer cannot redirect it.
    function claim(
        bytes32 key,
        uint256 amount,
        bytes32[] calldata proof,
        address recipient,
        uint256 deadline,
        bytes calldata attestation
    )
        external
    {
        if (claimed[key]) revert AlreadyClaimed();
        if (block.timestamp > deadline) revert AttestationExpired();
        if (!MerkleProof.verifyCalldata(proof, ROOT, leaf(key, amount))) revert BadProof();
        if (amount > CAP - paid) revert CapExceeded();

        bytes32 digest = _hashTypedDataV4(keccak256(abi.encode(CLAIM_TYPEHASH, key, recipient, amount, deadline)));
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(digest, attestation);
        if (err != ECDSA.RecoverError.NoError || recovered != signer || signer == address(0)) revert BadAttestation();

        claimed[key] = true;
        paid += amount;
        SINK.credit(recipient, amount);
        emit Claimed(key, recipient, amount);
    }

    /// @notice The leaf of an entry on this chain.
    function leaf(bytes32 key, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encodePacked(LEAF_TAG, block.chainid, key, amount));
    }

    /// @notice The EIP-712 domain separator IAM signs under.
    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    /// @notice Rotate the IAM signer (KMS key rotation). DAO only.
    function setSigner(address signer_) external {
        if (msg.sender != TIMELOCK) revert NotTimelock();
        if (signer_ == address(0)) revert ZeroAddress();
        signer = signer_;
        emit SignerSet(signer_);
    }
}
