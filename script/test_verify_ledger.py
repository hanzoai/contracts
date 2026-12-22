#!/usr/bin/env python3
"""Mutation tests for verify_ledger.check_fragments: a tampered fragment must fail, the committed ones must pass.

    python3 script/test_verify_ledger.py
"""
import json, shutil, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_ledger as v

TOTAL = int(json.loads((v.ROOT / "deployments/genesis-ledger.json").read_text())["total_wei"])
STATE = "deployments/hanzo-genesis-state-36963.json"
ADDR = "deployments/hanzo-genesis-addresses-36963.json"


class Mutations(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        shutil.copytree(v.ROOT / "deployments", self.tmp / "deployments")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_check(self) -> bool:
        return v.check_fragments(self.tmp, TOTAL, lambda s: None)

    def load(self, rel):
        return json.loads((self.tmp / rel).read_text())

    def save(self, rel, d):
        (self.tmp / rel).write_text(json.dumps(d))

    def test_committed_fragments_pass(self):
        self.assertTrue(self.run_check())

    def _move_balance_and_relabel(self, target):
        st, ad = self.load(STATE), self.load(ADDR)
        safe = next(k for k in st if k.lower() == ad["Safe"].lower())
        bal = st[safe]["balance"]
        st[safe]["balance"] = "0x0"
        key = next((k for k in st if k.lower() == target.lower()), target.lower())
        st.setdefault(key, {"code": "0x", "nonce": "0x0", "balance": "0x0"})["balance"] = bal
        ad["Safe"] = target
        self.save(STATE, st)
        self.save(ADDR, ad)

    def test_balance_moved_to_an_eoa_and_relabelled_fails(self):
        self._move_balance_and_relabel("0x00000000000000000000000000000000000000b1")
        self.assertFalse(self.run_check())

    def test_balance_moved_to_the_governor_and_relabelled_fails(self):
        ad = self.load(ADDR)
        self._move_balance_and_relabel(ad["Governor"])
        self.assertFalse(self.run_check())

    def test_balance_moved_without_relabel_fails(self):
        st, ad = self.load(STATE), self.load(ADDR)
        safe = next(k for k in st if k.lower() == ad["Safe"].lower())
        gov = next(k for k in st if k.lower() == ad["Governor"].lower())
        st[gov]["balance"], st[safe]["balance"] = st[safe]["balance"], "0x0"
        self.save(STATE, st)
        self.assertFalse(self.run_check())

    def test_swapped_owner_slot_fails(self):
        st, ad = self.load(STATE), self.load(ADDR)
        safe = next(k for k in st if k.lower() == ad["Safe"].lower())
        owner = ad["SafeOwner"]
        slot = v.h(v.keccak(v.addr_word(owner) + v.word(2)))
        store = st[safe]["storage"]
        k = next(k for k in store if k.lower() == slot)
        # the sentinel link now points the owner at a different address
        store[k] = "0x" + "00" * 12 + "22" * 20
        self.save(STATE, st)
        self.assertFalse(self.run_check())

    def test_changed_owner_in_the_addresses_file_fails(self):
        ad = self.load(ADDR)
        ad["SafeOwner"] = "0x" + "11" * 20
        self.save(ADDR, ad)
        self.assertFalse(self.run_check())

    def test_extra_storage_slot_fails(self):
        st, ad = self.load(STATE), self.load(ADDR)
        safe = next(k for k in st if k.lower() == ad["Safe"].lower())
        st[safe]["storage"]["0x" + "00" * 31 + "05"] = "0x" + "00" * 31 + "01"  # a nonce
        self.save(STATE, st)
        self.assertFalse(self.run_check())

    def test_threshold_two_fails(self):
        st, ad = self.load(STATE), self.load(ADDR)
        safe = next(k for k in st if k.lower() == ad["Safe"].lower())
        store = st[safe]["storage"]
        k = next(k for k in store if int(k, 16) == 4)
        store[k] = "0x" + "00" * 31 + "02"
        self.save(STATE, st)
        self.assertFalse(self.run_check())


if __name__ == "__main__":
    unittest.main()
