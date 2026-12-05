"""
test_web.py  -  Owner: Member 2
Tests the browser interface end to end with Flask's test client.
Run: python -m unittest discover -s tests -v
"""
import io
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402

FILE_BYTES = b"bodycam footage 2026-11-30"


class WebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app(5000, data_dir=self.tmp.name, difficulty=2)
        self.c = self.app.test_client()
        self.bc = self.app.config["NODE"].blockchain

    def tearDown(self):
        self.tmp.cleanup()

    def act_as(self, pid):
        self.c.post("/act-as", data={"participant": pid})

    def register(self, data=FILE_BYTES):
        r = self.c.post("/register", data={
            "case_id": "DRPS-1", "description": "Bodycam", "location": "Oshawa",
            "file": (io.BytesIO(data), "bodycam.mp4")}, content_type="multipart/form-data")
        m = re.search(r"/evidence/(EV-[0-9A-F]+)", r.headers.get("Location", ""))
        return m.group(1) if m else None

    def test_all_pages_load(self):
        for url in ("/", "/register", "/evidence", "/explorer", "/network", "/participants"):
            self.assertEqual(self.c.get(url).status_code, 200, url)

    def test_register_flow_and_mine(self):
        ev = self.register()
        self.assertIsNotNone(ev)
        self.assertEqual(len(self.bc.pending), 1)
        page = self.c.get(f"/evidence/{ev}").get_data(as_text=True)
        self.assertIn("pending", page)
        self.c.post("/mine")
        self.assertEqual(len(self.bc.chain), 2)
        self.assertIn("block #1", self.c.get(f"/evidence/{ev}").get_data(as_text=True))

    def test_register_without_file_shows_error(self):
        r = self.c.post("/register", data={"case_id": "C", "description": "d"},
                        content_type="multipart/form-data")
        self.assertIn("Choose the evidence file", r.get_data(as_text=True))
        self.assertEqual(self.bc.pending, [])

    def test_analyst_cannot_register(self):
        self.act_as("P-003")
        self.assertIsNone(self.register())
        self.assertEqual(self.bc.pending, [])

    def test_transfer_analyze_verify(self):
        ev = self.register()
        self.c.post(f"/evidence/{ev}/transfer", data={"to": "P-003", "reason": "lab imaging"})
        self.act_as("P-003")
        self.c.post(f"/evidence/{ev}/analyze", data={"findings": "3 deleted clips recovered", "tool": "Autopsy"})
        self.act_as("P-005")
        r = self.c.post(f"/evidence/{ev}/verify", data={"file": (io.BytesIO(FILE_BYTES), "copy.mp4")},
                        content_type="multipart/form-data", follow_redirects=True)
        self.assertIn("INTACT", r.get_data(as_text=True))
        r = self.c.post(f"/evidence/{ev}/verify", data={"file": (io.BytesIO(FILE_BYTES + b"!"), "edited.mp4")},
                        content_type="multipart/form-data", follow_redirects=True)
        self.assertIn("MODIFIED", r.get_data(as_text=True))
        self.c.post("/mine")
        rec = self.bc.state()[ev]
        self.assertEqual(rec["custodian"], "P-003")
        self.assertEqual(rec["last_verify"], "MODIFIED")
        self.assertTrue(self.bc.validate_chain()[0])

    def test_wrong_person_transfer_is_rejected_in_ui(self):
        ev = self.register()
        self.act_as("P-002")
        r = self.c.post(f"/evidence/{ev}/transfer", data={"to": "P-003", "reason": "x"}, follow_redirects=True)
        self.assertIn("Rejected", r.get_data(as_text=True))

    def test_explorer_shows_tampering(self):
        self.register()
        self.c.post("/mine")
        r = self.c.post("/explorer/tamper", data={"block_index": "1"}, follow_redirects=True)
        html = r.get_data(as_text=True)
        self.assertIn("TAMPERING DETECTED", html)
        self.assertIn("INVALID", html)
        self.assertIn("TAMPERED", self.c.get("/").get_data(as_text=True))

    def test_enrol_participant(self):
        r = self.c.post("/participants", data={"name": "Det. Ana Silva", "role": "OFFICER"},
                        follow_redirects=True)
        self.assertIn("Det. Ana Silva", r.get_data(as_text=True))

    def test_unknown_evidence_redirects(self):
        r = self.c.get("/evidence/EV-NOPE", follow_redirects=True)
        self.assertIn("Evidence not found", r.get_data(as_text=True))

    def test_bad_peer_address(self):
        r = self.c.post("/network/add", data={"address": ""}, follow_redirects=True)
        self.assertIn("Empty node address", r.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
