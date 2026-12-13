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
`claim()` checks, in order: funded; not already claimed; `deadline` not past; the Merkle proof; the
signature recovers to `signer`. Then it marks `key` claimed and pays `recipient` natively from the funded balance.

- The signature binds `recipient`, so a relayer can submit but not redirect.
- `key` and `amount` are signed, so an attestation for one entry cannot redeem another.
- `deadline` bounds the signature only. It is not a claim TTL. A holder who misses it asks IAM for
  a fresh attestation; the entry is still there.
- The signer is rotated only by the DAO Timelock (`setSigner`), on KMS key rotation. Genesis may ship
  with no signer (zero): every claim then reverts until the DAO sets one.

## Chain requirements

The contract uses PUSH0 and MCOPY (Shanghai and Cancun). The chain config must set `durangoTimestamp`
and `quasarTimestamp` to 0 or earlier, or every call burns its gas on an invalid opcode. `fund()` forwards
at most `FUND_GAS` (300,000) to the precompile: a failed `claimReplay` burns what it is given, so the
bound is in the contract. `fund()` before the anchor reverts `FundFailed`; the precompile has no cheap
anchor read to pre-check. Verified against the real precompile at luxfi/evm v1.104.60 by the host lane
(fund before the anchor reverts, after it credits exactly CAP, a second call reverts `AlreadyFunded`).

## Stated residuals

- `fund()` is balance-tolerant: the contract counts as funded once CAP is in its balance, however it got
  there (its own call, a third party's `claimReplay`, or plain coin). Anyone who sends CAP in plain coin
  makes `fund()` succeed without the precompile's one-shot credit being spent, so the anchor's bookkeeping
  and the contract's real funding can diverge. It costs the sender the whole CAP and gains them nothing.
  Coin above CAP is never paid: `paid` caps total payouts at CAP.

## No expiry, no sweep

Replay claims never expire. The contract has no owner, no sweep and no root setter, so it cannot
forfeit an entry. What the DAO does with entries nobody redeems is the DAO's decision, taken by
proposal against the sink; it is not a power of this contract.

## Open items for the owner

1. IAM must expose the attestation endpoint and confirm the signer-key model (one key, KMS-held).
2. The credit path. $AI is native and the PoAI precompile (0x0300…0000, luxfi/precompile v0.19.29) is its
   only minter. `fund(proof)` calls `claimReplay` (selector 0x0f000000, key(32) || amount(32) ||
   proof) once with key = pad32(address(this)) and amount = CAP; the precompile checks the leaf
   keccak256(key || amount) against the claims root the A-chain attested for the chain, and credits the
   contract natively. That attested root is the ONE-leaf root `keccak256(pad32(claim) || CAP)`
   (`HanzoGenesis.anchorRoot`), the same on every chain because the claim address is. The 1,254-leaf IAM
   tree below lives only inside this contract. The anchor's Cumulative stays 81,314 AI; only CAP is
   credited here, and the provider line is not claimable. No genesis balance, no external sink. Tested
   against a mock of the entry point, not the real precompile.
3. The IAM tree's roots come from the A-chain replay ledger and is fixed at deploy.

## Containment (round 5)

- Daily limit: `dailyLimit` wei per UTC day, default CAP/50 (2%, 1,287.076 AI on the 1254-leaf tree); `setDailyLimit` is Timelock-only. A leaf above the day's remaining limit is not refused: it becomes a pending claim (key marked claimed, amount reserved against CAP) that its recipient executes after `pendingDelay` (default 14 days, Timelock-settable, floor 7 days). Three leaves are that large (1,297.8; 1,512.0; 31,055.5 AI; 33,865.3 AI together, 52.6% of CAP). Executed pending claims count nothing against the daily limit; their control is the delay, the pause and `cancelPending`.
- Guardian pause: `guardianPause(sigs)` needs 3-of-5 ML-DSA via `Guardian.authorize(2, "", sigs)`; claims stop for 7 days, it lapses alone, cannot be extended, and the guardian waits 7 days after expiry before pausing again. The Timelock may `unpause`, and may `cancelPending(key)` (frees the key for a fresh attestation). A pause blocks `executePending`; its expiry does not cancel a pending claim. Pause moves no funds. `GUARDIAN` is an immutable set from the precomputed nonce-9 address (as in GovMinter), so there is no deployment cycle; zero means none.
- Guardian sunset: the fragment is state at `genesisStart`, so `Guardian.SUNSET` and `Governor.guardianUntil` equal `genesisStart + 365 days`. `genesisStart` must equal the genesis block timestamp; a later launch against an earlier `genesisStart` shortens the term. Tested in `test_guardianWiringWithFiveKeys`.
- Signer epoch: `setSigner` increments `signerEpoch` and releases every reservation. A pending claim filed under an older epoch never pays: `executePending` frees its key (so does a fresh `claim`), and the holder re-files with an attestation from the new key. One rotation ends a drain; honest pending claims re-file.
- Pause and maturity: `pauseStart` is the start of the latest guardian pause. A pending claim filed before it cannot execute until `pauseStart` + its own delay (a pause restarts the clock of everything already filed), and nothing executes during the pause. A guardian that pauses within the hour of a stolen-key drain therefore covers maturity even though it cannot pause again for `GUARDIAN_PAUSE_COOLDOWN`. `nextPauseAt` fixes the cooldown at pause time, so `unpause` does not erase it.
- Saturating limit: lowering `dailyLimit` below today's payouts sends further claims pending; it never reverts.

## Residuals

- Launch window (owner decision pending): a stolen signer key cannot be rotated by the DAO early. With the 30-day veSI warmup the earliest anyone holds the 100,000 warmed votes needed to propose is about day 32 of the chain (one entity splitting its locks) and about day 46 for a single lock, and a vote then takes 10 days (voting delay 1d + period 7d + timelock 2d). Until then only the Guardian pause stands between a thief and the pool. On the real 1254-leaf ledger, direct claims at CAP/50 per day reach 27.99% of CAP by day 14 and 47.38% (30,488 AI, every leaf at or under the limit) by day 24. Before a day-42 rotation, with the Guardian pausing optimally, the drain is 47.38% if the first pause lands at any non-midnight second, 41.98% if it lands at 00:00:00 UTC and the attacker loses the block ordering, and 43.98% if the attacker is ordered first in that block. The 52.6% in the three over-limit leaves stays held only while the Guardian re-pauses every 14 days. The mitigation for this window is pending the owner's decision; no contract behaviour was changed for it.
- Guardian runbook: pause at UTC midnight (the daily limit resets then, which minimises what a day's window can pay), and pre-sign the next pause at nonce+1 so it lands at `nextPauseAt`; any other Guardian action uses the nonce and voids that signature.
- Honest claims can stay locked up to the last pause + the claim's own delay + 1 hour, slightly beyond the Guardian's sunset: SUNSET + 14 days + 1 hour at the default delay, SUNSET + 60 days + 1 hour at the 60-day maximum.
- A captured Guardian can hold over-limit pending claims until its own sunset (genesisTimestamp + 365 days): every pause restarts the clock of earlier claims, so the bound is the sunset, not the cooldown. The Timelock can still `cancelPending` and `unpause`. It cannot move funds.
- Maturity margin: every claim filed before the guardian's next allowed pause (`nextPauseAt`), whether before the pause or in the cooldown after it, executes no earlier than `MATURITY_MARGIN` (1 hour) after `nextPauseAt`, so the guardian always lands its extension first, even at the 7-day delay floor; a batched execution cannot race it. A claim filed at or after `nextPauseAt` uses the plain delay, since the guardian can pause at once.
- Delay bounds: `setPendingDelay` accepts 7 to 60 days; a delay near 2^64 cannot wrap the uint64 `readyAt`.
- Committed state is verified in full: every account's code, balance, nonce and every storage slot, in both directions, for 36962, 36964 and the mainnet rehearsal. Tampering with the signer slot, `dailyLimit` or an extra slot in SI makes `test_committedStateMatchesBuild` fail.
- A signer rotation invalidates honest pending claims too; holders re-file with an attestation from the new key.

## Fragments and the genesis timestamp

`HanzoGenesis.run(genesisStart, genesisTimestamp, chainId, signer, keyHashes)` builds a fragment. `genesisStart` is era 0 of the PoAI schedule; `genesisTimestamp` is block 0, and the Guardian sunset and the Governor's guardian term are `genesisTimestamp + 365 days`. Zero is refused. `REHEARSAL_TIMESTAMP` (1800000000) is the placeholder: `run` logs REHEARSAL and labels the addresses JSON, and mainnet (`36963`) refuses it, so a placeholder cannot become the real sunset. The mainnet rehearsal is `rehearseMainnet`, written under `deployments/rehearsal/`. Guardian key hashes (public) are in `deployments/guardian-key-hashes.json`; five distinct nonzero hashes are required on every chain.

## Consumer notes (chain genesis builders)

- **Per network.** The state and addresses files are per network, because the Guardian's code carries that network's key hashes and sunset. One naming rule for every network: `deployments/hanzo-genesis-{state,addresses,chain-config}-<chainId>.json`, selected by chain id (36962, 36963, 36964). Mainnet's rehearsal pair lives under `deployments/rehearsal/` with the same names; the launch pair is written next to the other two, `deployments/hanzo-genesis-{state,addresses,chain-config}-36963.json`, and only with a real block-0 timestamp. Never load another network's pair.
- **Chain config beyond what Hanzo chains already carry.** Shanghai, Cancun and the EVM timestamp at 0 are already set. The one added key is `"mldsaConfig": {"blockTimestamp": 0}`. Without it the ML-DSA precompile (`0x…12202`) is absent and every Guardian verify reads invalid.
- **Go-EVM names.** `durangoTimestamp` and `quasarTimestamp` in `deployments/hanzo-chain-config*.json` are Go-EVM names (Shanghai/Cancun activation). They are not required for hanzo-chain; a parser that does not read them may ignore them.
- Fragments carry no balances: every genesis balance is zero (the claims pool arrives through `fund()` from the PoAI precompile, which `aiMiningConfig` enables).


## Trust roots

- `deployments/guardian-key-hashes.json`: keccak256 hashes of the ML-DSA-65 public keys per network. Check it out of band against KMS before launch (compare to the KMS-held public keys; never read private material).
- `deployments/genesis-claim-roots.json`: the per-chain claims roots, built from the replay ledger `emission-replay/ledger/claims.csv` (sha256 `9c6e5bef63e5400ac6b1ebc9696bcae6f92232755d699fb3aa88a79283c44aab`, 1254 leaves, 64,353.8 AI, native). Recompute with `script/claims_tree.py <claims.csv> > deployments/genesis-claim-roots.json` (hashing is `cast keccak`) and compare. The three roots, the ledger sha256 and the total are pinned in `test/HanzoGenesis.t.sol` (`ROOT_36962`, `ROOT_36963`, `ROOT_36964`, `LEDGER_SHA256`), which also checks the ROOT immutable in the committed GenesisClaim code.
- The signer addresses per network are pinned in the same test (`SIGNER_36962`, `SIGNER_36963`, `SIGNER_36964`); verify them against the KMS path before launch.

A change to any of these in the fragments alone fails the tests; a change to the pinned constants is a reviewed edit.
