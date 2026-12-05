"""
test_blockchain.py  -  Owner: Member 1
Tests for blocks, Proof of Work, Merkle roots, custody rules, validation and consensus.
Run: python -m unittest discover -s tests -v
"""
import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import crypto_utils as cu  # noqa: E402
from blockchain import (Blockchain, ValidationError, make_transaction, merkle_root,  # noqa: E402
                        new_evidence_id, transaction_payload)
from identity import IdentityRegistry  # noqa: E402

HASH = cu.sha256_hex(b"disk image bytes")
OFFICER, OFFICER2, ANALYST, PROSECUTOR = "P-001", "P-002", "P-003", "P-004"


class ChainTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.reg = IdentityRegistry(self.tmp.name)
        self.reg.ensure_validator("NODE-A")
        self.reg.ensure_validator("NODE-B")
        self.bc = Blockchain(self.reg, "NODE-A", chain_file=os.path.join(self.tmp.name, "a.json"), difficulty=3)

    def tearDown(self):
        self.tmp.cleanup()

    def tx(self, tx_type, ev, actor, data):
        return make_transaction(self.reg, tx_type, ev, actor, data)

    def register(self, actor=OFFICER, bc=None):
        ev = new_evidence_id()
        (bc or self.bc).add_transaction(self.tx("REGISTER", ev, actor, {
            "case_id": "C-1", "description": "Laptop image", "location": "Oshawa",
            "file_name": "disk.img", "file_hash": HASH}))
        return ev


class BlockTests(ChainTestCase):
    def test_genesis(self):
        g = self.bc.chain[0]
        self.assertEqual(g["index"], 0)
        self.assertEqual(g["previous_hash"], "0" * 64)
        self.assertTrue(g["hash"].startswith("000"))

    def test_genesis_identical_on_every_node(self):
        other = Blockchain(self.reg, "NODE-B", difficulty=3)
        self.assertEqual(other.chain[0]["hash"], self.bc.chain[0]["hash"])

    def test_mine_links_blocks_and_meets_difficulty(self):
        self.register()
        block = self.bc.mine_block()
        self.assertEqual(block["index"], 1)
        self.assertEqual(block["previous_hash"], self.bc.chain[0]["hash"])
        self.assertTrue(block["hash"].startswith("000"))
        self.assertEqual(self.bc.pending, [])
        self.assertTrue(self.bc.validate_chain()[0])

    def test_mine_with_nothing_pending_fails(self):
        with self.assertRaises(ValidationError):
            self.bc.mine_block()

    def test_merkle_root(self):
        self.assertEqual(merkle_root(["a"]), "a")
        two = cu.sha256_hex("ab")
        self.assertEqual(merkle_root(["a", "b"]), two)
        self.assertEqual(merkle_root(["a", "b", "c"]), cu.sha256_hex(two + cu.sha256_hex("cc")))
        self.assertNotEqual(merkle_root(["a", "b"]), merkle_root(["b", "a"]))  # order matters

    def test_persistence(self):
        self.register()
        self.bc.mine_block()
        reloaded = Blockchain(self.reg, "NODE-A", chain_file=os.path.join(self.tmp.name, "a.json"), difficulty=3)
        self.assertEqual(len(reloaded.chain), 2)
        self.assertTrue(reloaded.validate_chain()[0])


class CustodyRuleTests(ChainTestCase):
    def test_full_lifecycle(self):
        ev = self.register()
        self.bc.add_transaction(self.tx("TRANSFER", ev, OFFICER, {"to": ANALYST, "reason": "imaging"}))
        self.bc.add_transaction(self.tx("ANALYZE", ev, ANALYST, {"findings": "deleted emails recovered"}))
        self.bc.add_transaction(self.tx("TRANSFER", ev, ANALYST, {"to": PROSECUTOR, "reason": "trial"}))
        self.bc.add_transaction(self.tx("VERIFY", ev, PROSECUTOR, {"submitted_hash": HASH, "match": True}))
        self.bc.mine_block()
        rec = self.bc.state()[ev]
        self.assertEqual(rec["custodian"], PROSECUTOR)
        self.assertTrue(rec["analysed"])
        self.assertEqual(rec["last_verify"], "INTACT")
        self.assertEqual(len(rec["history"]), 5)
        self.assertTrue(self.bc.validate_chain()[0])

    def test_only_officer_can_register(self):
        with self.assertRaisesRegex(ValidationError, "Collecting Officer"):
            self.register(actor=ANALYST)

    def test_duplicate_evidence_id_rejected(self):
        ev = self.register()
        with self.assertRaisesRegex(ValidationError, "already registered"):
            self.bc.add_transaction(self.tx("REGISTER", ev, OFFICER, {
                "case_id": "C", "description": "d", "file_name": "f", "file_hash": HASH}))

    def test_missing_register_fields(self):
        with self.assertRaises(ValidationError):
            self.bc.add_transaction(self.tx("REGISTER", "EV-X", OFFICER, {"case_id": "C"}))

    def test_bad_file_hash_length(self):
        with self.assertRaisesRegex(ValidationError, "SHA-256"):
            self.bc.add_transaction(self.tx("REGISTER", "EV-X", OFFICER, {
                "case_id": "C", "description": "d", "file_name": "f", "file_hash": "abc"}))

    def test_non_custodian_cannot_transfer(self):
        ev = self.register()
        with self.assertRaisesRegex(ValidationError, "current custodian"):
            self.bc.add_transaction(self.tx("TRANSFER", ev, OFFICER2, {"to": ANALYST, "reason": "x"}))

    def test_transfer_to_unknown_or_self_or_without_reason(self):
        ev = self.register()
        with self.assertRaisesRegex(ValidationError, "not a registered"):
            self.bc.add_transaction(self.tx("TRANSFER", ev, OFFICER, {"to": "P-999", "reason": "x"}))
        with self.assertRaisesRegex(ValidationError, "yourself"):
            self.bc.add_transaction(self.tx("TRANSFER", ev, OFFICER, {"to": OFFICER, "reason": "x"}))
        with self.assertRaisesRegex(ValidationError, "reason"):
            self.bc.add_transaction(self.tx("TRANSFER", ev, OFFICER, {"to": ANALYST, "reason": " "}))

    def test_double_transfer_like_double_spend(self):
        ev = self.register()
        self.bc.add_transaction(self.tx("TRANSFER", ev, OFFICER, {"to": ANALYST, "reason": "lab"}))
        with self.assertRaisesRegex(ValidationError, "current custodian"):
            self.bc.add_transaction(self.tx("TRANSFER", ev, OFFICER, {"to": PROSECUTOR, "reason": "again"}))

    def test_analysis_needs_analyst_with_custody(self):
        ev = self.register()
        with self.assertRaisesRegex(ValidationError, "Forensic Analyst"):
            self.bc.add_transaction(self.tx("ANALYZE", ev, OFFICER, {"findings": "x"}))
        with self.assertRaisesRegex(ValidationError, "hold custody"):
            self.bc.add_transaction(self.tx("ANALYZE", ev, ANALYST, {"findings": "x"}))

    def test_unknown_evidence(self):
        with self.assertRaisesRegex(ValidationError, "does not exist"):
            self.bc.add_transaction(self.tx("TRANSFER", "EV-NOPE", OFFICER, {"to": ANALYST, "reason": "x"}))

    def test_verify_detects_modified_file(self):
        ev = self.register()
        other = cu.sha256_hex(b"edited bytes")
        self.bc.add_transaction(self.tx("VERIFY", ev, PROSECUTOR, {"submitted_hash": other, "match": False}))
        self.assertEqual(self.bc.state()[ev]["last_verify"], "MODIFIED")

    def test_verify_cannot_lie_about_result(self):
        ev = self.register()
        other = cu.sha256_hex(b"edited bytes")
        with self.assertRaisesRegex(ValidationError, "does not match"):
            self.bc.add_transaction(self.tx("VERIFY", ev, PROSECUTOR, {"submitted_hash": other, "match": True}))


class SecurityTests(ChainTestCase):
    def test_forged_signature_rejected(self):
        ev = new_evidence_id()
        tx = self.tx("REGISTER", ev, OFFICER, {"case_id": "C", "description": "d", "file_name": "f",
                                               "file_hash": HASH})
        tx["signature"] = self.reg.sign_as(OFFICER2, b"something else")
        with self.assertRaisesRegex(ValidationError, "signature"):
            self.bc.add_transaction(tx)

    def test_impersonation_rejected(self):
        """Officer 2 signs but claims to be Officer 1."""
        ev = new_evidence_id()
        tx = self.tx("REGISTER", ev, OFFICER2, {"case_id": "C", "description": "d", "file_name": "f",
                                                "file_hash": HASH})
        tx["actor"] = OFFICER
        with self.assertRaises(ValidationError):
            self.bc.add_transaction(tx)

    def test_edited_content_changes_tx_id(self):
        ev = new_evidence_id()
        tx = self.tx("REGISTER", ev, OFFICER, {"case_id": "C", "description": "d", "file_name": "f",
                                               "file_hash": HASH})
        tx["data"]["description"] = "changed"
        with self.assertRaisesRegex(ValidationError, "id does not match"):
            self.bc.add_transaction(tx)

    def test_replay_rejected(self):
        ev = self.register()
        tx = self.tx("TRANSFER", ev, OFFICER, {"to": ANALYST, "reason": "lab"})
        self.bc.add_transaction(tx)
        self.bc.mine_block()
        with self.assertRaises(ValidationError):
            self.bc.add_transaction(copy.deepcopy(tx))

    def test_unregistered_actor(self):
        tx = self.tx("REGISTER", "EV-1", OFFICER, {"case_id": "C", "description": "d", "file_name": "f",
                                                   "file_hash": HASH})
        tx["actor"] = "P-404"
        tx["tx_id"] = cu.sha256_hex(transaction_payload(tx))
        with self.assertRaisesRegex(ValidationError, "not a registered"):
            self.bc.add_transaction(tx)

    def test_missing_fields_and_bad_type(self):
        with self.assertRaisesRegex(ValidationError, "missing"):
            self.bc.add_transaction({"type": "REGISTER"})
        tx = self.tx("REGISTER", "EV-1", OFFICER, {"case_id": "C", "description": "d", "file_name": "f",
                                                   "file_hash": HASH})
        tx["type"] = "DELETE"
        with self.assertRaisesRegex(ValidationError, "Unknown"):
            self.bc.add_transaction(tx)


class TamperDetectionTests(ChainTestCase):
    def build(self, blocks=3):
        for _ in range(blocks):
            self.register()
            self.bc.mine_block()

    def test_simple_tamper_detected_at_right_block(self):
        self.build()
        self.bc.tamper(2)
        ok, errors = self.bc.validate_chain()
        self.assertFalse(ok)
        self.assertTrue(all(e.startswith("Block 2") for e in errors), errors)

    def test_rehash_attacker_still_detected(self):
        self.build()
        self.bc.tamper(2, rehash=True)
        ok, errors = self.bc.validate_chain()
        self.assertFalse(ok)
        text = " ".join(errors)
        self.assertIn("signature", text)          # cannot forge signatures
        self.assertIn("Block 3: previous_hash", text)  # link to next block broken

    def test_broken_pow_detected(self):
        self.build(1)
        self.bc.chain[1]["nonce"] += 1
        ok, errors = self.bc.validate_chain()
        self.assertFalse(ok)
        self.assertTrue(any("hash does not match" in e for e in errors))

    def test_unauthorised_validator_detected(self):
        self.build(1)
        self.bc.chain[1]["validator"] = "ROGUE"
        self.assertFalse(self.bc.validate_chain()[0])

    def test_removed_block_detected(self):
        self.build(3)
        del self.bc.chain[2]
        ok, errors = self.bc.validate_chain()
        self.assertFalse(ok)

    def test_tamper_bounds(self):
        with self.assertRaises(ValidationError):
            self.bc.tamper(0)
        with self.assertRaises(ValidationError):
            self.bc.tamper(5)


class ConsensusTests(ChainTestCase):
    def setUp(self):
        super().setUp()
        self.b = Blockchain(self.reg, "NODE-B", difficulty=3)

    def test_longer_valid_chain_replaces(self):
        self.register()
        self.bc.mine_block()
        self.register()
        self.bc.mine_block()
        self.assertTrue(self.b.replace_chain(self.bc.chain))
        self.assertEqual(len(self.b.chain), 3)

    def test_shorter_chain_ignored(self):
        self.register()
        self.bc.mine_block()
        self.assertFalse(self.bc.replace_chain(self.b.chain))

    def test_invalid_longer_chain_rejected(self):
        self.register()
        self.bc.mine_block()
        bad = copy.deepcopy(self.bc.chain)
        bad[1]["transactions"][0]["data"]["description"] = "forged"
        self.assertFalse(self.b.replace_chain(bad))
        self.assertEqual(len(self.b.chain), 1)

    def test_tampered_node_repaired_from_honest_peer(self):
        self.register()
        self.bc.mine_block()
        self.b.replace_chain(self.bc.chain)
        self.bc.tamper(1)
        self.assertFalse(self.bc.validate_chain()[0])
        self.assertTrue(self.bc.replace_chain(self.b.chain))  # same length, but ours is corrupt
        self.assertTrue(self.bc.validate_chain()[0])

    def test_pending_kept_after_sync_if_still_new(self):
        self.register()
        self.bc.mine_block()
        ev_b = self.register(bc=self.b)  # waiting on B only
        self.assertTrue(self.b.replace_chain(self.bc.chain))
        self.assertIn(ev_b, [tx["evidence_id"] for tx in self.b.pending])

    def test_pending_dropped_after_sync_if_already_in_block(self):
        ev = new_evidence_id()
        tx = self.tx("REGISTER", ev, OFFICER, {"case_id": "C", "description": "d", "file_name": "f",
                                               "file_hash": HASH})
        self.bc.add_transaction(tx)
        self.b.add_transaction(copy.deepcopy(tx))
        self.bc.mine_block()
        self.assertTrue(self.b.replace_chain(self.bc.chain))
        self.assertEqual(self.b.pending, [])


if __name__ == "__main__":
    unittest.main()
