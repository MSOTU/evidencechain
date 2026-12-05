"""
test_crypto.py  -  Owner: Member 2
Tests for hashing, key handling, digital signatures and the identity registry.
Run: python -m unittest discover -s tests -v
"""
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import crypto_utils as cu  # noqa: E402
from identity import IdentityRegistry  # noqa: E402


class HashingTests(unittest.TestCase):
    def test_known_sha256_value(self):
        self.assertEqual(cu.sha256_hex("abc"),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_avalanche_effect(self):
        a, b = cu.sha256_hex("evidence-1"), cu.sha256_hex("evidence-2")
        differing = sum(x != y for x, y in zip(a, b))
        self.assertGreater(differing, 40)  # one character change -> most of the hash changes

    def test_canonical_json_ignores_key_order(self):
        self.assertEqual(cu.hash_object({"a": 1, "b": 2}), cu.hash_object({"b": 2, "a": 1}))

    def test_file_hash_matches_bytes_hash_for_large_file(self):
        data = os.urandom(300_000)  # bigger than one 64 KB chunk
        self.assertEqual(cu.sha256_file(io.BytesIO(data)), cu.sha256_hex(data))

    def test_empty_file_hash(self):
        self.assertEqual(cu.sha256_file(io.BytesIO(b"")), cu.sha256_hex(b""))


class SignatureTests(unittest.TestCase):
    def setUp(self):
        self.key = cu.generate_private_key()
        self.pub = cu.public_key_to_pem(self.key.public_key())

    def test_sign_and_verify(self):
        sig = cu.sign(self.key, b"transfer EV-1 to analyst")
        self.assertTrue(cu.verify(self.pub, b"transfer EV-1 to analyst", sig))

    def test_modified_message_fails(self):
        sig = cu.sign(self.key, b"transfer EV-1 to analyst")
        self.assertFalse(cu.verify(self.pub, b"transfer EV-1 to defence", sig))

    def test_wrong_key_fails(self):
        other = cu.public_key_to_pem(cu.generate_private_key().public_key())
        sig = cu.sign(self.key, b"msg")
        self.assertFalse(cu.verify(other, b"msg", sig))

    def test_garbage_signature_returns_false_not_crash(self):
        self.assertFalse(cu.verify(self.pub, b"msg", "not-hex"))
        self.assertFalse(cu.verify(self.pub, b"msg", "00ff"))

    def test_pem_round_trip(self):
        pem = cu.private_key_to_pem(self.key)
        again = cu.load_private_key(pem)
        sig = cu.sign(again, b"x")
        self.assertTrue(cu.verify(self.pub, b"x", sig))

    def test_address_format(self):
        addr = cu.address_from_public_pem(self.pub)
        self.assertTrue(addr.startswith("0x"))
        self.assertEqual(len(addr), 42)


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.reg = IdentityRegistry(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_demo_participants_created_with_keys(self):
        self.assertEqual(len(self.reg.all()), 6)
        for p in self.reg.all():
            sig = self.reg.sign_as(p["id"], b"hello")
            self.assertTrue(cu.verify(p["public_key"], b"hello", sig))

    def test_registry_persists_between_loads(self):
        again = IdentityRegistry(self.tmp.name)
        self.assertEqual(self.reg.public_key("P-001"), again.public_key("P-001"))

    def test_add_participant(self):
        p = self.reg.add_participant("Det. Ana Silva", "OFFICER")
        self.assertEqual(p["id"], "P-007")
        self.assertIsNotNone(self.reg.private_key("P-007"))

    def test_add_participant_rejects_bad_role_and_blank_name(self):
        with self.assertRaises(ValueError):
            self.reg.add_participant("X", "HACKER")
        with self.assertRaises(ValueError):
            self.reg.add_participant("   ", "OFFICER")

    def test_validator_key(self):
        pub = self.reg.ensure_validator("NODE-1")
        self.assertIn("NODE-1", self.reg.validators())
        self.assertEqual(pub, self.reg.ensure_validator("NODE-1"))  # idempotent

    def test_unknown_private_key(self):
        with self.assertRaises(KeyError):
            self.reg.private_key("P-999")


if __name__ == "__main__":
    unittest.main()
