#!/usr/bin/env python3
"""Recompute the replay ledger's root and totals and check them against the genesis fragments.

    script/verify_ledger.py --claims claims.csv [--attestations attestations.json] [--write]

The per-key rows are an input, never committed here: an auditor with the ledger file runs this; anyone else can read
deployments/genesis-ledger.json (the root, the leaf count and the totals) and the fragments. Checks:
  1. sha256(claims.csv) equals the published value
  2. leaf = keccak256(bytes32 key || uint256 amount_wei), sorted by key, node = keccak256(min(a,b) || max(a,b)),
     an odd node promoted: the recomputed root, leaf count and user total equal the published ones
  3. with --attestations: the 85 epoch rows sum to the same user total and to the provider line
  4. every fragment: the Safe named in its addresses file holds exactly user + provider, and the sum of all native
     balances in the state file is that same number (nothing else holds native AI)
Hashing is `cast keccak`, so there is one keccak in the toolchain. Integer wei, no clock.
"""
import argparse, csv, hashlib, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLISHED = ROOT / "deployments" / "genesis-ledger.json"
FRAGMENTS = [
    ("36962", "deployments/hanzo-genesis-{}-36962.json"),
    ("36963", "deployments/rehearsal/hanzo-genesis-{}-36963.json"),
    ("36964", "deployments/hanzo-genesis-{}-36964.json"),
]


def keccak(data: bytes) -> bytes:
    out = subprocess.run(["cast", "keccak", "0x" + data.hex()], capture_output=True, text=True, check=True)
    return bytes.fromhex(out.stdout.strip()[2:])


def merkle_root(rows):
    level = [keccak(bytes.fromhex(k[2:]) + a.to_bytes(32, "big")) for k, a in rows]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 == len(level):
                nxt.append(level[i])
            else:
                a, b = level[i], level[i + 1]
                nxt.append(keccak(min(a, b) + max(a, b)))
        level = nxt
    return "0x" + level[0].hex()


def ledger(claims: Path):
    rows = sorted((r["key"], int(r["amount_wei"])) for r in csv.DictReader(claims.open()) if int(r["amount_wei"]) > 0)
    assert len({k for k, _ in rows}) == len(rows), "duplicate key"
    return {
        "claims_csv_sha256": hashlib.sha256(claims.read_bytes()).hexdigest(),
        "merkle_root": merkle_root(rows),
        "leaves": len(rows),
        "user_wei": str(sum(a for _, a in rows)),
    }


def provider_wei(att: Path):
    rows = json.loads(att.read_text())
    return len(rows), sum(int(r["user_wei"]) for r in rows), sum(int(r["provider_wei"]) for r in rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--claims", required=True, type=Path)
    ap.add_argument("--attestations", type=Path)
    ap.add_argument("--write", action="store_true", help="write deployments/genesis-ledger.json from these inputs")
    a = ap.parse_args()

    got = ledger(a.claims)
    if a.attestations is None:
        sys.exit("--attestations is required: the provider line is only in the attestations")
    epochs, att_user, provider = provider_wei(a.attestations)
    got.update(
        epochs=epochs,
        provider_wei=str(provider),
        total_wei=str(int(got["user_wei"]) + provider),
        attestations_sha256=hashlib.sha256(a.attestations.read_bytes()).hexdigest(),
    )
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok &= bool(cond)
        print(("ok   " if cond else "FAIL ") + name + (" " + detail if detail else ""))

    check("attestations user total equals the ledger user total", att_user == int(got["user_wei"]))
    if a.write:
        PUBLISHED.write_text(json.dumps(got, indent=1) + "\n")
        print("wrote", PUBLISHED.relative_to(ROOT))
    pub = json.loads(PUBLISHED.read_text())
    for k in ("claims_csv_sha256", "merkle_root", "leaves", "user_wei", "epochs", "provider_wei", "total_wei",
              "attestations_sha256"):
        check(f"{k} matches the published value", got[k] == pub[k], f"{got[k]}")
    total = int(pub["total_wei"])
    for chain, pat in FRAGMENTS:
        st = json.loads((ROOT / pat.format("state")).read_text())
        ad = json.loads((ROOT / pat.format("addresses")).read_text())
        safe = ad["Safe"].lower()
        bal = {k.lower(): int(v["balance"], 16) for k, v in st.items()}
        check(f"{chain}: Safe holds the replay total", bal.get(safe) == total, f"{bal.get(safe)}")
        check(f"{chain}: no other account holds native AI", sum(bal.values()) == total, f"sum {sum(bal.values())}")
        check(f"{chain}: within the 1T ceiling", total <= 10**12 * 10**18)
    print("RESULT", "ok" if ok else "FAILED")
    sys.exit(0 if ok else 1)


main()
