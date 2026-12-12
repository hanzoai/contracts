# Genesis claim: redeeming the historic usage replay

Status: DESIGN, flagged. No IAM spec for identity binding existed when this was written; the
attestation below is this repo's proposal and needs IAM's owner to confirm it.

## What is claimed

The replay of cloud usage before genesis is earned by work, so it is mined, not granted. Each entry
is a leaf in a sorted-pair keccak Merkle tree:

    leaf = keccak256(abi.encodePacked(bytes32 key, uint256 amount))

`key` names the IAM identity the usage belongs to. Internal nodes hash the two children in sorted
order, so a proof is a plain list of siblings (OpenZeppelin `MerkleProof`).

## How IAM binding is verified

A proof shows the entry exists. It does not show who may spend it. Hanzo IAM attests that `key` is
bound to a payee address after the user proves control of that identity to IAM (the same sign-in
as everywhere else; this contract never sees a password or token). The attestation is EIP-712:

    domain  : name "HanzoGenesisClaim", version "1", chainId, verifyingContract
    message : Claim(bytes32 key, address recipient, uint256 amount, uint256 deadline)

signed by one secp256k1 signer key held in Hanzo KMS (KMS path recorded by ops, never the value).
`claim()` checks, in order: not already claimed; `deadline` not past; the Merkle proof; the
signature recovers to `signer`. Then it marks `key` claimed and credits `recipient`.

- The signature binds `recipient`, so a relayer can submit but not redirect.
- `key` and `amount` are signed, so an attestation for one entry cannot redeem another.
- `deadline` bounds the signature only. It is not a claim TTL. A holder who misses it asks IAM for
  a fresh attestation; the entry is still there.
- Leaves and internal nodes are both `keccak(64 bytes)`, so a leaf can in principle be confused with
  an internal node. IAM signing only identities it issued closes that door: no one holds an
  attestation for a hash that is not an identity.
- The signer is rotated only by the DAO Timelock (`setSigner`), on KMS key rotation.

## No expiry, no sweep

Replay claims never expire. The contract has no owner, no sweep and no root setter, so it cannot
forfeit an entry. What the DAO does with entries nobody redeems is the DAO's decision, taken by
proposal against the sink; it is not a power of this contract.

## Open items for the owner

1. IAM must expose the attestation endpoint and confirm the signer-key model (one key, KMS-held).
2. The sink. `IReplaySink.credit(to, amount)` is the payout seam. $AI is native and the PoAI
   precompile is its only minter; the precompile has no replay-credit entry point yet. Until it
   does, the sink is whatever the A-chain/precompile exposes for replay crediting.
3. The Merkle root comes from the A-chain replay ledger and is fixed at deploy.
