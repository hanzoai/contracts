# hanzoai/contracts

Hanzo-network contract instantiations. Foundry, solc 0.8.31, evm cancun, `via_ir` (HanzoRegistry needs it).
Rule: generic contracts live in `luxfi/standard` (`lib/standard`, remapped `@luxfi/` = `lib/standard/contracts/`);
only org-specific wiring, parameters and deploy state live here. No contract source is copied from standard.

Chains: mainnet 36963, testnet 36962, devnet 36964 (network id = chain id).

## Layout
- `src/identity-registry/HanzoRegistry.sol`, `src/AIFaucet.sol` - identity (UUPS) and testnet faucet, priced in WAI
- `script/HanzoGenesis.s.sol` - genesis stack: Timelock, WAI, SI, xSI, veSI, Governor, PoAIParams, AI minter, Guardian (nonce 8), plus the treasury Safe (released Safe v1.5.0 at canonical addresses, `deployments/safe-predeploys.json`, see `deployments/README.md`) holding the 81,314 AI replay emission; test networks add a 10,000 AI faucet and take their own Safe owner
- `script/SafeMigrate.s.sol` - plan (no broadcast) to add owners and raise the threshold on the treasury Safe
- `script/verify_ledger.py` (read-only) - recomputes the ledger root and totals from the private claims file and checks every fragment (Safe address, storage, balances); `script/write_ledger.py` writes `deployments/genesis-ledger.json` (no per-key rows); `script/test_verify_ledger.py` mutation tests
- `script/DeployBridged.s.sol` - bridged LUX, LUSD, ETH, BTC from standard's `LRC20B`
- `script/DeployDEX.s.sol`, `script/ListPool.s.sol` - V3 factory (DAO-owned), one pool per call
- `script/DeployIdentity.s.sol` - registry + faucet (env `WAI`)
- `deployments/hanzo-genesis-{addresses,state}-<chainId>.json` - only the mainnet launch fragment is committed; `deployments/{mainnet,testnet,devnet}/` hold per-network deploy records (empty until deployed)
- `test/` - genesis invariants, claims, bridged roles, DEX

## Decisions encoded (owner, 2026-12-12)
AI: 1T hard cap, 100% fair-mined via PoAI, no premine, no DAO allocation, no ICO. Emission params live in
`PoAIParams` (standard), DAO-set by Timelock only. Genesis addresses are CREATE(`0x...A100`, nonce 0..8; Guardian last), identical
for any genesisStart. SI has no premine (minter role is a DAO grant). Fee burn only, never emission burn.

## Pin
`lib/standard` is pinned to luxfi/standard `poai-params` (09096429). Re-pin to the merge commit once it lands on main.
Changing any standard source changes genesis bytecode: run `make genesis` and commit the state; the test fails otherwise.

## History
The Truffle contracts (Blacklist, Proxy, Versioned, Whitelist) are on the `master` branch and in git history; nothing imports them.
`@hanzo/contracts` here is unrelated to the TS workspace package of the same name in app-unified-tokens/mobile.

## Release
CI: `.hanzo/workflows/ci.yml` (native runners). PRs publish nothing. A `v*` tag equal to `package.json` version publishes to pkg.hanzo.ai.

<!-- hanzo:makefile:start -->
Run `make help`. Targets: `install build test fmt fmt-check genesis abi clean status`.
<!-- hanzo:makefile:end -->
