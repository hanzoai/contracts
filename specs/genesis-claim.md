# Genesis claim: redeeming the historic usage replay

Status: DESIGN, flagged. No IAM spec for identity binding existed when this was written; the
attestation below is this repo's proposal and needs IAM's owner to confirm it.

## What is claimed

The replay of cloud usage before genesis is earned by work, so it is mined, not granted. Each entry
is a leaf in a sorted-pair keccak Merkle tree:

    leaf = keccak256(abi.encodePacked(LEAF_TAG, uint256 chainId, bytes32 key, uint256 amount))
    LEAF_TAG = keccak256("hanzo/genesis-claim/leaf/v1")

`key` names the IAM identity the usage belongs to. A leaf is 128 bytes and an internal node 64, so
a node can never verify as a leaf, and the tag keeps the two spaces apart by construction. The chain
id is in the leaf: each chain (36962, 36963, 36964) has its own root, and one chain's proof pays
nothing on another. Internal nodes hash the two children in sorted order, so a proof is a plain list
of siblings (OpenZeppelin `MerkleProof`). `script/claims_tree.py` builds the trees from the replay
ledger's `claims.csv`; `deployments/genesis-claim-roots.json` records the roots, the total and the
ledger's sha256.

## Cap

`CAP` is an immutable ceiling on everything the contract ever credits (the ledger's user total,
64,353.8 AI). `claim()` reverts `CapExceeded` past it, whatever the tree or the signer says. The
provider line of the ledger is a separate allocation and is not part of this contract.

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
- The signer is rotated only by the DAO Timelock (`setSigner`), on KMS key rotation. Genesis may ship
  with no signer (zero): every claim then reverts until the DAO sets one.

## No expiry, no sweep

Replay claims never expire. The contract has no owner, no sweep and no root setter, so it cannot
forfeit an entry. What the DAO does with entries nobody redeems is the DAO's decision, taken by
proposal against the sink; it is not a power of this contract.

## Open items for the owner

1. IAM must expose the attestation endpoint and confirm the signer-key model (one key, KMS-held).
2. The sink. `IReplaySink.credit(to, amount)` is the payout seam. $AI is native and the PoAI
   precompile is its only minter; at luxfi/precompile v0.19.28 it has no replay-credit entry point.
   Until it does, `HanzoGenesis` does not deploy GenesisClaim (a zero sink), and the contract never
   relies on a genesis balance: a funded account would sit outside the precompile's supply table.
3. The Merkle root comes from the A-chain replay ledger and is fixed at deploy.
