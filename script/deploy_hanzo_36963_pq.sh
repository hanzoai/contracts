#!/usr/bin/env bash
# Hanzo Mainnet (chainId 36963) Native EIP-2718 0x50 Post-Quantum Deployment & Epoch 0 Kit
#
# Dry-run by default (EXECUTE=no). Never broadcasts to mainnet unless BOTH:
#   EXECUTE=yes
#   CONFIRM_MAINNET_36963=yes
# and a real funded ML-DSA-65 seed is provided via PQ_SEED_FILE (or PQ_SEED_HEX).
#
# Security: NEVER prints private keys, seeds, or mnemonics.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

RPC_URL="${RPC_URL:-https://api.hanzo.network/v1/bc/C/rpc}"
PLAN_FILE="${PLAN_FILE:-${REPO_ROOT}/deployments/mainnet/hanzo-36963-plan.json}"
EXECUTE="${EXECUTE:-no}"
CONFIRM_MAINNET_36963="${CONFIRM_MAINNET_36963:-no}"
MAX_PRIORITY_FEE_WEI="${MAX_PRIORITY_FEE_WEI:-1000000000}"   # 1 gwei
MAX_FEE_PER_GAS_WEI="${MAX_FEE_PER_GAS_WEI:-30000000000}"   # 30 gwei
SKIP_RPC="${SKIP_RPC:-no}"
REGENERATE_PLAN="${REGENERATE_PLAN:-no}"

EXPECTED_CHAIN_ID_HEX="0x9063"
EXPECTED_GENESIS_HASH="0x1ca1d0b12bba5894a57a6cbaf20f774e0659bafed4c2f2d1ddd6f1eed8ac3c9c"

log()  { printf '[hanzo-36963-pq] %s\n' "$*"; }
warn() { printf '[hanzo-36963-pq] WARN: %s\n' "$*" >&2; }
die()  { printf '[hanzo-36963-pq] ERROR: %s\n' "$*" >&2; exit 1; }

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

rpc_call() {
  local method="$1"
  local params="$2"
  curl -sS --fail --max-time 15 -X POST \
    -H "Content-Type: application/json" \
    -d "{\"jsonrpc\":\"2.0\",\"method\":\"${method}\",\"params\":${params},\"id\":1}" \
    "${RPC_URL}"
}

require_cmd go
require_cmd python3
if [[ "${SKIP_RPC}" != "yes" ]]; then
  require_cmd curl
fi

if [[ "${REGENERATE_PLAN}" == "yes" ]]; then
  require_cmd forge
  log "Regenerating ${PLAN_FILE} via Forge (read-only, no broadcast)..."
  (cd "${REPO_ROOT}" && FOUNDRY_DISABLE_NIGHTLY_WARNING=1 forge script script/DeployHanzo36963PQ.s.sol --sig 'writePlan()')
fi

[[ -f "${PLAN_FILE}" ]] || die "plan file not found: ${PLAN_FILE} (run with REGENERATE_PLAN=yes)"

# Build the Go 0x50 PQ signer CLI inside a repo-local cache dir (never writes to /tmp)
PQTX_BIN="${REPO_ROOT}/cache/pqtx-cli"
mkdir -p "${REPO_ROOT}/cache"
log "Building Go EIP-2718 0x50 ML-DSA-65 signer/verifier (${PQTX_BIN})..."
(cd "${REPO_ROOT}/script/pqtx" && go build -o "${PQTX_BIN}" ./cmd/pqtx)

# 1. Verify live Block-0 Hanzo Mainnet (36963) state via read-only RPC
if [[ "${SKIP_RPC}" != "yes" ]]; then
  log "Checking live Hanzo Mainnet (36963) RPC: ${RPC_URL}"
  python3 - "${RPC_URL}" "${PLAN_FILE}" "${EXPECTED_CHAIN_ID_HEX}" "${EXPECTED_GENESIS_HASH}" <<'PYEOF'
import json, subprocess, sys

rpc_url, plan_path, want_chain, want_genesis = sys.argv[1:5]

def rpc(method, params):
    payload = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1})
    out = subprocess.check_output(
        ["curl", "-sS", "--fail", "--max-time", "15", "-X", "POST",
         "-H", "Content-Type: application/json", "-d", payload, rpc_url]
    )
    resp = json.loads(out.decode())
    if "error" in resp:
        raise RuntimeError(f"RPC {method} error: {resp['error']}")
    return resp["result"]

chain_id = rpc("eth_chainId", []).lower()
if chain_id != want_chain:
    raise SystemExit(f"chainId mismatch: got {chain_id}, want {want_chain}")

blk_num = int(rpc("eth_blockNumber", []), 16)
blk0 = rpc("eth_getBlockByNumber", ["0x0", False])
blk0_hash = blk0["hash"].lower()
if blk0_hash != want_genesis:
    raise SystemExit(f"genesis hash mismatch: got {blk0_hash}, want {want_genesis}")

print(f"  chainId      : {int(chain_id, 16)} ({chain_id}) OK")
print(f"  blockNumber  : {blk_num}")
print(f"  genesisHash  : {blk0_hash} OK")

with open(plan_path) as f:
    plan = json.load(f)

print("  Live Block-0 Contract Verification:")
for name, addr in plan["liveBlock0"].items():
    code = rpc("eth_getCode", [addr, "latest"])
    nbytes = (len(code) - 2) // 2 if code.startswith("0x") else 0
    if nbytes == 0:
        raise SystemExit(f"FATAL: Block-0 contract {name} ({addr}) has empty bytecode!")
    extra = ""
    if name == "hanzoSafeV1":
        bal_wei = int(rpc("eth_getBalance", [addr, "latest"]), 16)
        extra = f"  balance={bal_wei / 1e18:.4f} AI"
    print(f"    [LIVE] {name:22s} {addr} ({nbytes}B){extra}")

print("  Wave-0 Predicted CREATE2 Target Status:")
for tx in plan["transactions"]:
    code = rpc("eth_getCode", [tx["predictedAddress"], "latest"])
    nbytes = (len(code) - 2) // 2 if code.startswith("0x") else 0
    status = "ALREADY_DEPLOYED" if nbytes > 0 else "PENDING"
    print(f"    [{status:16s}] #{tx['index']} {tx['name']:22s} -> {tx['predictedAddress']} (via {tx['to']})")
PYEOF
else
  log "SKIP_RPC=yes: skipping live RPC checks (offline staging mode)."
fi

# 2. Resolve signer mode (NEVER print seed!)
SEED_ARGS=()
DRY_RUN_EPHEMERAL="no"
if [[ -n "${PQ_SEED_FILE:-}" ]]; then
  [[ -f "${PQ_SEED_FILE}" ]] || die "PQ_SEED_FILE not found: ${PQ_SEED_FILE}"
  SEED_ARGS=(--seed-file "${PQ_SEED_FILE}")
elif [[ -n "${PQ_SEED_HEX:-}" ]]; then
  SEED_ARGS=()
else
  if [[ "${EXECUTE}" == "yes" ]]; then
    die "EXECUTE=yes requires PQ_SEED_FILE or PQ_SEED_HEX (refusing to use dry-run seed for mainnet)"
  fi
  # Deterministic simulation-only dry-run seed (same as lux-evm pq_tx.rs unit test; zero mainnet value)
  export PQ_SEED_HEX="1111111111111111111111111111111111111111111111111111111111111111"
  DRY_RUN_EPHEMERAL="yes"
fi

ADDR_JSON="$("${PQTX_BIN}" address "${SEED_ARGS[@]}")"
SENDER_ADDR="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["address"])' "${ADDR_JSON}")"
if [[ "${DRY_RUN_EPHEMERAL}" == "yes" ]]; then
  log "Signer mode  : DRY-RUN SIMULATION (HIP-0085 ML-DSA-65 sender ${SENDER_ADDR})"
else
  log "Signer mode  : OPERATOR ML-DSA-65 KEY (HIP-0085 sender ${SENDER_ADDR})"
fi

START_NONCE="${NONCE_OVERRIDE:-0}"
if [[ "${SKIP_RPC}" != "yes" && -z "${NONCE_OVERRIDE:-}" ]]; then
  NONCE_HEX="$(rpc_call "eth_getTransactionCount" "[\"${SENDER_ADDR}\",\"pending\"]" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"])')"
  START_NONCE="$(python3 -c 'import sys; print(int(sys.argv[1], 16))' "${NONCE_HEX}")"
  BAL_HEX="$(rpc_call "eth_getBalance" "[\"${SENDER_ADDR}\",\"latest\"]" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"])')"
  BAL_AI="$(python3 -c 'import sys; print(f"{int(sys.argv[1], 16)/1e18:.6f}")' "${BAL_HEX}")"
  log "Sender state : nonce=${START_NONCE}, balance=${BAL_AI} AI"
fi

# 3. Stage (and optionally broadcast) all 7 Wave-0 EIP-2718 0x50 transactions
if [[ "${EXECUTE}" == "yes" ]]; then
  [[ "${CONFIRM_MAINNET_36963}" == "yes" ]] || die "EXECUTE=yes requires CONFIRM_MAINNET_36963=yes"
  [[ "${SKIP_RPC}" != "yes" ]] || die "EXECUTE=yes cannot run with SKIP_RPC=yes"
  log "EXECUTE=yes + CONFIRM_MAINNET_36963=yes: broadcasting pending Wave-0 0x50 transactions..."
else
  log "EXECUTE=${EXECUTE} (dry-run): staging & self-verifying EIP-2718 0x50 envelopes (NO broadcast)..."
fi

python3 - "${PLAN_FILE}" "${PQTX_BIN}" "${RPC_URL}" "${EXECUTE}" "${SKIP_RPC}" "${START_NONCE}" "${MAX_PRIORITY_FEE_WEI}" "${MAX_FEE_PER_GAS_WEI}" "${PQ_SEED_FILE:-}" <<'PYEOF'
import json, os, subprocess, sys, time

plan_path, pqtx_bin, rpc_url, execute, skip_rpc, start_nonce, prio_fee, max_fee, seed_file = sys.argv[1:10]
nonce = int(start_nonce)

def rpc(method, params):
    payload = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1})
    out = subprocess.check_output(
        ["curl", "-sS", "--fail", "--max-time", "20", "-X", "POST",
         "-H", "Content-Type: application/json", "-d", payload, rpc_url]
    )
    resp = json.loads(out.decode())
    if "error" in resp:
        raise RuntimeError(f"RPC {method} error: {resp['error']}")
    return resp["result"]

with open(plan_path) as f:
    plan = json.load(f)

chain_id = str(plan["chainId"])
staged = 0
skipped = 0

for tx in plan["transactions"]:
    predicted = tx["predictedAddress"]
    if skip_rpc != "yes":
        code = rpc("eth_getCode", [predicted, "latest"])
        if len(code) > 2:
            print(f"  [SKIP] #{tx['index']} {tx['name']} already deployed at {predicted}")
            skipped += 1
            continue

    cmd = [
        pqtx_bin, "sign",
        "--chain-id", chain_id,
        "--nonce", str(nonce),
        "--to", tx["to"],
        "--value", str(tx["value"]),
        "--gas-limit", str(tx["gasLimit"]),
        "--max-priority-fee", prio_fee,
        "--max-fee-per-gas", max_fee,
        "--data", tx["data"],
    ]
    if seed_file:
        cmd += ["--seed-file", seed_file]

    signed = json.loads(subprocess.check_output(cmd).decode())

    # Cryptographically self-verify the EIP-2718 0x50 wire envelope before doing anything else
    verified = json.loads(subprocess.check_output([pqtx_bin, "verify", "--raw", signed["rawTx"]]).decode())
    assert verified["valid"] is True
    assert verified["txHash"] == signed["txHash"]
    assert verified["sender"] == signed["sender"]
    assert verified["type"] == "0x50"

    print(
        f"  [0x50 OK] #{tx['index']} {tx['name']:22s} nonce={nonce} "
        f"bytes={signed['rawByteLen']} txHash={signed['txHash']} -> {predicted}"
    )

    if execute == "yes":
        tx_hash = rpc("eth_sendRawTransaction", [signed["rawTx"]])
        print(f"    broadcasted: {tx_hash}")
        receipt = None
        for _ in range(60):
            receipt = rpc("eth_getTransactionReceipt", [tx_hash])
            if receipt is not None:
                break
            time.sleep(2)
        if receipt is None:
            raise SystemExit(f"timeout waiting for receipt {tx_hash}")
        if int(receipt["status"], 16) != 1:
            raise SystemExit(f"tx reverted: {tx_hash} status={receipt['status']}")
        deployed_code = rpc("eth_getCode", [predicted, "latest"])
        if len(deployed_code) <= 2:
            raise SystemExit(f"expected code at {predicted} after {tx_hash}, found empty!")
        print(f"    confirmed block={int(receipt['blockNumber'],16)} gasUsed={int(receipt['gasUsed'],16)} code={(len(deployed_code)-2)//2}B")

    nonce += 1
    staged += 1

mode_label = "EXECUTED" if execute == "yes" else "DRY-RUN STAGED (NO BROADCAST)"
print(f"\nSummary: {mode_label} — {staged} tx(s) signed & verified, {skipped} skipped.")
PYEOF
