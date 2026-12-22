#!/usr/bin/env python3
"""Check the replay ledger and the genesis fragments. Read-only: it never writes a published value.

    script/verify_ledger.py --claims claims.csv --attestations attestations.json   # ledger + fragments
    script/verify_ledger.py --fragments-only                                       # fragments only

The per-key rows are an input, never committed here: an auditor with the ledger file runs the first form; anyone
else can read deployments/genesis-ledger.json (root, leaf count, totals) and run the second. Checks:
  1. sha256(claims.csv) and sha256(attestations.json) equal the published values
  2. leaf = keccak256(bytes32 key || uint256 amount_wei), sorted by key, node = keccak256(min(a,b) || max(a,b)),
     an odd node promoted: the recomputed root, leaf count and user total equal the published ones
  3. the 85 epoch rows sum to the same user total and to the provider line
  4. every fragment, independent of the labels in its addresses file:
     - the Safe address is recomputed as CREATE2(factory, keccak(keccak(initializer) || salt), keccak(proxy
       creation code || singleton)) from deployments/safe-predeploys.json, the owner and the salt, and must equal the
       address the fragment names AND exist in the state
     - that account's storage is exactly the Safe v1.5.0 layout of a 1-of-1 Safe: singleton slot, owner linked list,
       owner count 1, threshold 1, the module sentinel (no modules), the fallback handler; no guard, nonce 0
     - it holds the whole replay total, and no other account holds native AI
     - the canonical singleton, factory, handler and the Safe Singleton Factory are present with their code hashes
Hashing is `cast keccak`, so there is one keccak in the toolchain. Integer wei, no clock.
"""
import argparse, csv, hashlib, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Mainnet is always committed. A test network (36962 testnet, 36964 devnet) is checked when its fragment exists: its
# Safe owner is its own key and a faucet account holds the test allocation on top of the replay credit.
FRAGMENTS = [
    ("36963", "deployments/hanzo-genesis-{}-36963.json", True),
    ("36962", "deployments/hanzo-genesis-{}-36962.json", False),
    ("36964", "deployments/hanzo-genesis-{}-36964.json", False),
]
MAINNET_OWNER = "0x9011E888251AB053B7bD1cdB598Db4f9DEd94714"
SALT_PREIMAGE = b"hanzo.safe.v1"
SENTINEL = "0x" + "00" * 31 + "01"
FALLBACK_SLOT = "fallback_manager.handler.address"
GUARD_SLOT = "guard_manager.guard.address"


def keccak(data: bytes) -> bytes:
    out = subprocess.run(["cast", "keccak", "0x" + data.hex()], capture_output=True, text=True, check=True)
    return bytes.fromhex(out.stdout.strip()[2:])


def word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def addr_word(a: str) -> bytes:
    return bytes(12) + bytes.fromhex(a[2:])


def h(b: bytes) -> str:
    return "0x" + b.hex()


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
    return h(level[0])


def ledger(claims: Path):
    rows = sorted((r["key"], int(r["amount_wei"])) for r in csv.DictReader(claims.open()) if int(r["amount_wei"]) > 0)
    assert len({k for k, _ in rows}) == len(rows), "duplicate key"
    return {
        "claims_csv_sha256": hashlib.sha256(claims.read_bytes()).hexdigest(),
        "merkle_root": merkle_root(rows),
        "leaves": len(rows),
        "user_wei": str(sum(a for _, a in rows)),
    }


def attestations(att: Path):
    rows = json.loads(att.read_text())
    return {
        "epochs": len(rows),
        "att_user": sum(int(r["user_wei"]) for r in rows),
        "provider_wei": str(sum(int(r["provider_wei"]) for r in rows)),
        "attestations_sha256": hashlib.sha256(att.read_bytes()).hexdigest(),
    }


def initializer(owner: str, handler: str) -> bytes:
    sig = "setup(address[],uint256,address,bytes,address,address,uint256,address)"
    sel = keccak(sig.encode())[:4]
    z = word(0)
    head = [word(8 * 32), word(1), z, word(8 * 32 + 64), addr_word(handler), z, z, z]
    return sel + b"".join(head) + word(1) + addr_word(owner) + word(0)


def derive_safe(pre: dict, owner: str) -> str:
    factory = bytes.fromhex(pre["safeProxyFactory"]["address"][2:])
    handler = pre["safeFallbackHandler"]["address"]
    salt = keccak(keccak(initializer(owner, handler)) + keccak(SALT_PREIMAGE))
    code = bytes.fromhex(pre["safeProxyCreationCode"][2:]) + word(int(pre["safeL2Singleton"]["address"], 16))
    return h(keccak(b"\xff" + factory + salt + keccak(code))[12:])


def expected_safe_storage(pre: dict, owner: str) -> dict:
    """The exact storage of a 1-of-1 Safe v1.5.0 proxy: singleton, owner list, owner count, threshold, the module
    sentinel and the fallback handler. Nothing else (no guard, nonce 0)."""
    sing = addr_word(pre["safeL2Singleton"]["address"])
    handler = addr_word(pre["safeFallbackHandler"]["address"])
    own = addr_word(owner)
    sent = bytes.fromhex(SENTINEL[2:])

    def slot(key: bytes, base: int) -> str:
        return h(keccak(key + word(base)))

    return {
        h(word(0)): h(sing),
        h(word(3)): h(word(1)),  # ownerCount
        h(word(4)): h(word(1)),  # threshold
        slot(sent, 1): SENTINEL,  # modules: sentinel -> sentinel, no module
        slot(sent, 2): h(own),  # owners: sentinel -> owner
        slot(own, 2): SENTINEL,  # owners: owner -> sentinel
        h(keccak(FALLBACK_SLOT.encode())): h(handler),
    }


def norm(d: dict) -> dict:
    return {k.lower(): "0x" + v[2:].rjust(64, "0").lower() for k, v in d.items()}


def check_fragments(root: Path, total: int, say) -> bool:
    pre = json.loads((root / "deployments/safe-predeploys.json").read_text())
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok &= bool(cond)
        say(("ok   " if cond else "FAIL ") + name + (" " + str(detail) if detail else ""))

    for chain, pat, required in FRAGMENTS:
        if not (root / pat.format("state")).exists():
            check(f"{chain}: fragment present", not required)
            continue
        st = json.loads((root / pat.format("state")).read_text())
        ad = json.loads((root / pat.format("addresses")).read_text())
        owner = ad["SafeOwner"]
        faucet = ad.get("Faucet", "0x" + "00" * 20).lower()
        faucet_wei = int(ad.get("FaucetBalanceWei", 0))
        if required:
            check(f"{chain}: mainnet owner is the fixed owner and there is no faucet",
                  owner.lower() == MAINNET_OWNER.lower() and int(faucet, 16) == 0 and faucet_wei == 0)
        else:
            check(f"{chain}: test owner is not the mainnet owner, and a faucet account holds the test allocation",
                  owner.lower() != MAINNET_OWNER.lower() and int(faucet, 16) != 0 and faucet_wei > 0)
        derived = derive_safe(pre, owner)
        state = {k.lower(): v for k, v in st.items()}
        check(f"{chain}: named Safe is the derived CREATE2 address", ad["Safe"].lower() == derived.lower(), derived)
        acct = state.get(derived.lower())
        check(f"{chain}: the derived Safe exists in the state", acct is not None)
        if acct is not None:
            store = norm(acct.get("storage", {}))
            want = norm(expected_safe_storage(pre, owner))
            check(f"{chain}: Safe storage is exactly the 1-of-1 layout", store == want,
                  "" if store == want else f"extra {sorted(set(store) - set(want))} missing {sorted(set(want) - set(store))} changed {sorted(k for k in store if k in want and store[k] != want[k])}")
            check(f"{chain}: Safe holds the replay total", int(acct["balance"], 16) == total, int(acct["balance"], 16))
            check(f"{chain}: Safe code is the pinned proxy runtime",
                  h(keccak(bytes.fromhex(acct["code"][2:]))) == pre["safeProxyRuntimeCodehash"])
        bal = sum(int(v["balance"], 16) for v in state.values())
        others = {k: int(v["balance"], 16) for k, v in state.items()
                  if k != derived.lower() and int(v["balance"], 16) != 0}
        check(f"{chain}: no account but the Safe (and the test faucet) holds native AI",
              set(others) <= ({faucet} if faucet_wei else set()) and others.get(faucet, 0) == faucet_wei, others)
        check(f"{chain}: genesis supply is the replay total plus the faucet allocation", bal == total + faucet_wei, f"sum {bal}")
        check(f"{chain}: within the 1T ceiling", bal <= 10**12 * 10**18)
        for name in ("safeSingletonFactory", "safeL2Singleton", "safeProxyFactory", "safeFallbackHandler"):
            p = pre[name]
            a = state.get(p["address"].lower())
            got = h(keccak(bytes.fromhex(a["code"][2:]))) if a else None
            check(f"{chain}: {name} present at its canonical address with its code hash", got == p["codehash"])
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--claims", type=Path)
    ap.add_argument("--attestations", type=Path)
    ap.add_argument("--fragments-only", action="store_true")
    a = ap.parse_args()
    pub = json.loads((ROOT / "deployments/genesis-ledger.json").read_text())
    ok = True

    def say(s):
        print(s)

    if not a.fragments_only:
        if a.claims is None or a.attestations is None:
            sys.exit("--claims and --attestations are required (or --fragments-only)")
        got = {**ledger(a.claims), **attestations(a.attestations)}
        got["total_wei"] = str(int(got["user_wei"]) + int(got["provider_wei"]))
        ok &= got["att_user"] == int(got["user_wei"])
        say(("ok   " if got["att_user"] == int(got["user_wei"]) else "FAIL ") + "attestations user total equals the ledger user total")
        for k in ("claims_csv_sha256", "merkle_root", "leaves", "user_wei", "epochs", "provider_wei", "total_wei",
                  "attestations_sha256"):
            good = got[k] == pub[k]
            ok &= good
            say(("ok   " if good else "FAIL ") + f"{k} matches the published value {got[k]}")
    ok &= check_fragments(ROOT, int(pub["total_wei"]), say)
    say("RESULT " + ("ok" if ok else "FAILED"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
