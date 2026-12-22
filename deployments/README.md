# deployments

## Committed set
- `hanzo-genesis-{addresses,state}-36963.json`, `hanzo-chain-config-{36962,36963,36964}.json`: the mainnet launch fragment (block-0 timestamp 1797120000, passed to the script, never a default) and the chain-config requirements of every network.
- The test networks' state and addresses fragments (testnet 36962, devnet 36964) are not committed. Each needs two inputs that do not exist yet: its own Safe owner (a fresh key held in KMS, never the mainnet owner; the script refuses it) and its faucet account. Generate with `HanzoGenesis.run(genesisStart, genesisTimestamp, chainId, safeOwner, faucet, guardianKeyHashes)` once they are supplied.
- Naming: `hanzo-genesis-{state,addresses}-<chainId>.json`, `hanzo-chain-config-<chainId>.json`. Fragments from different commits must not be mixed: the Guardian now sits at CREATE nonce 8, the address the old claim contract held.

## Genesis supply
Mainnet: exactly 81,314 AI (64,353.8 user + 16,960.2 provider line), one native balance in the treasury Safe, no faucet. Test networks: the same plus a 10,000 AI faucet allocation (`FAUCET_ALLOCATION`) on its own account. Both are under the 1T cap. The script asserts it (`assertSupply`) and `script/verify_ledger.py` checks every committed fragment.

## Treasury Safe
Safe v1.5.0 (SafeL2 singleton, SafeProxyFactory, CompatibilityFallbackHandler) at Safe's canonical addresses, created through the Safe Singleton Factory (`0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7`) exactly as on a live chain; the proxy is created through `createProxyWithNonce` with salt `keccak("hanzo.safe.v1")`, owner = the network's owner, threshold 1, no modules, no guard.
- Source: the released v1.5.0 (git tag `v1.5.0` = `dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be`), bytecode from the published npm package `@safe-global/safe-smart-account@1.5.0`, compiled with solc 0.7.6+commit.7338295f, optimizer disabled (the package's build-info). Canonical addresses and code hashes are from `@safe-global/safe-deployments@1.37.68`; the singleton factory is `@safe-global/safe-singleton-factory@2.0.0`. Code hashes and addresses are pinned in `safe-predeploys.json`; the script checks each address and hash after creation.
- This differs from luxfi/genesis, whose Safe set is built from safe-smart-account commit `a2e19c6aa42a45ceec68057f3fa387f169c5b321` (31 commits past v1.5.0, in no release tag) and sits at other addresses. The Hanzo Safe address therefore differs from the Lux DAO and Z Safes.
- Moving to a real multisig: `script/SafeMigrate.s.sol`, three phases (add owner, new owner proves control, raise threshold); no fund moves.

## Ledger
`genesis-ledger.json` holds the root, leaf count and totals of the replay ledger. Per-key rows are never published here; `script/verify_ledger.py --claims <claims.csv> --attestations <attestations.json>` checks them for anyone holding the private file, and `script/write_ledger.py` is the only writer of the published values. Earlier commits of this repository contain nine sample (key, amount) rows in `genesis-claim-roots.json`; keys are salted hashes with a public salt, so those rows are pseudonymous only. No further rows are published, and history was not rewritten.
