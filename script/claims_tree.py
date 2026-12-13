#!/usr/bin/env python3
"""Per-chain claims trees for GenesisClaim from the replay ledger's claims.csv.

    script/claims_tree.py <claims.csv> [--proofs DIR]  >  deployments/genesis-claim-roots.json

leaf = keccak256(abi.encodePacked(LEAF_TAG, uint256 chainId, bytes32 key, uint256 amount))
node = keccak256(min(a,b) || max(a,b)); an odd node is promoted; leaves sorted by key.
Hashing is `cast keccak`, so there is one keccak in the toolchain. Integer wei, no clock.
"""
import csv, hashlib, json, subprocess, sys
from pathlib import Path

CHAINS = (36962, 36963, 36964)
TAG = "hanzo/genesis-claim/leaf/v1"


def keccak(data: bytes) -> bytes:
    out = subprocess.run(["cast", "keccak", "0x" + data.hex()], capture_output=True, text=True, check=True)
    return bytes.fromhex(out.stdout.strip()[2:])


def tree(leaves):
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur, nxt = levels[-1], []
        for i in range(0, len(cur), 2):
            if i + 1 == len(cur):
                nxt.append(cur[i])
            else:
                a, b = cur[i], cur[i + 1]
                nxt.append(keccak(min(a, b) + max(a, b)))
        levels.append(nxt)
    return levels


def proof(levels, i):
    p = []
    for lv in levels[:-1]:
        j = i ^ 1
        if j < len(lv):
            p.append("0x" + lv[j].hex())
        i //= 2
    return p


def main():
    src = Path(sys.argv[1])
    proofs_dir = Path(sys.argv[sys.argv.index("--proofs") + 1]) if "--proofs" in sys.argv else None
    rows = sorted((r["key"], int(r["amount_wei"])) for r in csv.DictReader(src.open()) if int(r["amount_wei"]) > 0)
    assert len({k for k, _ in rows}) == len(rows), "duplicate key"
    tag = keccak(TAG.encode())
    total = sum(a for _, a in rows)
    out = {"claims_csv_sha256": hashlib.sha256(src.read_bytes()).hexdigest(), "leaves": len(rows),
           "total_wei": str(total), "leaf": f"keccak256(abi.encodePacked(keccak256('{TAG}'), uint256 chainId, bytes32 key, uint256 amount))",
           "chains": {}}
    for cid in CHAINS:
        leaves = [keccak(tag + cid.to_bytes(32, "big") + bytes.fromhex(k[2:]) + a.to_bytes(32, "big")) for k, a in rows]
        lv = tree(leaves)
        sample = [{"key": rows[i][0], "amount_wei": str(rows[i][1]), "leaf": "0x" + leaves[i].hex(), "proof": proof(lv, i)}
                  for i in sorted({0, len(rows) // 2, len(rows) - 1})]
        out["chains"][str(cid)] = {"root": "0x" + lv[-1][0].hex(), "sample": sample}
        if proofs_dir:
            proofs_dir.mkdir(parents=True, exist_ok=True)
            (proofs_dir / f"proofs-{cid}.json").write_text(json.dumps(
                [{"key": k, "amount_wei": str(a), "proof": proof(lv, i)} for i, (k, a) in enumerate(rows)]) + "\n")
    print(json.dumps(out, indent=2))


main()
