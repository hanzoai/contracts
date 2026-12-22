#!/usr/bin/env python3
"""Publish the ledger's root, leaf count and totals: deployments/genesis-ledger.json.

    script/write_ledger.py --claims claims.csv --attestations attestations.json

The only writer of that file. script/verify_ledger.py never writes; run that to check what this published.
"""
import argparse, json
from pathlib import Path

import verify_ledger as v

ap = argparse.ArgumentParser()
ap.add_argument("--claims", required=True, type=Path)
ap.add_argument("--attestations", required=True, type=Path)
a = ap.parse_args()
got = {**v.ledger(a.claims), **v.attestations(a.attestations)}
assert got.pop("att_user") == int(got["user_wei"]), "attestations and ledger disagree on the user total"
got["total_wei"] = str(int(got["user_wei"]) + int(got["provider_wei"]))
order = ["claims_csv_sha256", "merkle_root", "leaves", "user_wei", "epochs", "provider_wei", "total_wei", "attestations_sha256"]
out = v.ROOT / "deployments/genesis-ledger.json"
out.write_text(json.dumps({k: got[k] for k in order}, indent=1) + "\n")
print("wrote", out.relative_to(v.ROOT))
