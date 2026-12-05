"""
test_api.py  -  Owner: Member 1
Tests the REST API and a real two-node network running on local ports.
Run: python -m unittest discover -s tests -v
"""
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from werkzeug.serving import make_server  # noqa: E402

import crypto_utils as cu  # noqa: E402
from app import create_app  # noqa: E402
from blockchain import make_transaction, new_evidence_id  # noqa: E402
from network import http_json, normalise_url  # noqa: E402

HASH = cu.sha256_hex(b"cctv footage")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app(5000, data_dir=self.tmp.name, difficulty=2)
        self.client = self.app.test_client()
        self.node = self.app.config["NODE"]

    def tearDown(self):
        self.tmp.cleanup()

    def signed_register(self, actor="P-001"):
        return make_transaction(self.node.registry, "REGISTER", new_evidence_id(), actor, {
            "case_id": "C-9", "description": "CCTV", "file_name": "cam.mp4", "file_hash": HASH})

    def test_get_chain_starts_with_genesis(self):
        r = self.client.get("/api/chain")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["length"], 1)

    def test_submit_and_mine(self):
        tx = self.signed_register()
        r = self.client.post("/api/transactions", json=tx)
        self.assertEqual(r.status_code, 201)
        self.assertEqual(len(self.client.get("/api/pending").get_json()["pending"]), 1)
        r = self.client.post("/api/mine")
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.get_json()["block"]["index"], 1)
        self.assertTrue(self.client.get("/api/validate").get_json()["valid"])
        ev = self.client.get(f"/api/evidence/{tx['evidence_id']}").get_json()
        self.assertEqual(ev["custodian"], "P-001")

    def test_rejections(self):
        self.assertEqual(self.client.post("/api/transactions", data="x").status_code, 400)
        self.assertEqual(self.client.post("/api/transactions", json={"type": "REGISTER"}).status_code, 400)
        bad = self.signed_register()
        bad["data"]["description"] = "edited after signing"
        r = self.client.post("/api/transactions", json=bad)
        self.assertEqual(r.status_code, 400)
        self.assertIn("does not match", r.get_json()["error"])
        self.assertEqual(self.client.post("/api/mine").status_code, 400)  # nothing pending
        self.assertEqual(self.client.get("/api/evidence/EV-NONE").status_code, 404)
        self.assertEqual(self.client.post("/api/nodes/register", json={}).status_code, 400)
        self.assertEqual(self.client.post("/api/demo/tamper", json={"block_index": 3}).status_code, 400)

    def test_tamper_then_validate(self):
        self.client.post("/api/transactions", json=self.signed_register())
        self.client.post("/api/mine")
        self.client.post("/api/demo/tamper", json={"block_index": 1})
        body = self.client.get("/api/validate").get_json()
        self.assertFalse(body["valid"])
        self.assertTrue(body["errors"][0].startswith("Block 1"))

    def test_participants(self):
        body = self.client.get("/api/participants").get_json()
        self.assertEqual(len(body["participants"]), 6)
        self.assertIn("NODE-5000", body["validators"])

    def test_cannot_add_self_as_peer(self):
        r = self.client.post("/api/nodes/register", json={"nodes": ["127.0.0.1:5000"], "announce": False})
        self.assertEqual(r.status_code, 400)

    def test_normalise_url(self):
        self.assertEqual(normalise_url("127.0.0.1:5001/"), "http://127.0.0.1:5001")
        with self.assertRaises(ValueError):
            normalise_url("")


class TwoNodeNetworkTests(unittest.TestCase):
    """Starts two real servers and checks they converge on the same chain."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.servers = []
        self.ports = [free_port(), free_port()]
        self.apps = []
        for p in self.ports:
            app = create_app(p, data_dir=self.tmp.name, difficulty=2)
            srv = make_server("127.0.0.1", p, app, threaded=True)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.servers.append(srv)
            self.apps.append(app)
        time.sleep(0.2)
        self.a = f"http://127.0.0.1:{self.ports[0]}"
        self.b = f"http://127.0.0.1:{self.ports[1]}"

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
        self.tmp.cleanup()

    def test_nodes_sync_and_heal(self):
        http_json(f"{self.a}/api/nodes/register", "POST", {"nodes": [self.b]})
        self.assertIn(self.a, http_json(f"{self.b}/api/nodes")["peers"])  # two-way link

        reg = self.apps[0].config["NODE"].registry
        tx = make_transaction(reg, "REGISTER", new_evidence_id(), "P-001", {
            "case_id": "C", "description": "phone", "file_name": "p.bin", "file_hash": HASH})
        http_json(f"{self.a}/api/transactions", "POST", tx)
        http_json(f"{self.a}/api/mine", "POST", {})  # A broadcasts, B pulls
        self.assertEqual(http_json(f"{self.b}/api/chain")["length"], 2)

        # Tamper with B, then B heals itself from honest A
        http_json(f"{self.b}/api/demo/tamper", "POST", {"block_index": 1})
        self.assertFalse(http_json(f"{self.b}/api/validate")["valid"])
        result = http_json(f"{self.b}/api/nodes/resolve")
        self.assertTrue(result["replaced"])
        self.assertTrue(http_json(f"{self.b}/api/validate")["valid"])

        # A refuses B's chain if B were corrupt
        http_json(f"{self.b}/api/demo/tamper", "POST", {"block_index": 1})
        self.assertFalse(http_json(f"{self.a}/api/nodes/resolve")["replaced"])


if __name__ == "__main__":
    unittest.main()
