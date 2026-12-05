"""
network.py  -  Owner: Member 1 (Blockchain Lead)

Peer-to-peer layer: each validator node keeps a list of peers, downloads
their chains and adopts the longest valid one (the same rule Bitcoin uses,
restricted here to authorised validators).
"""
import json
import os
import urllib.error
import urllib.request
from urllib.parse import urlparse

TIMEOUT_SECONDS = 4


def normalise_url(address: str) -> str:
    """Accept '127.0.0.1:5001' or 'http://127.0.0.1:5001/' and return 'http://127.0.0.1:5001'."""
    address = (address or "").strip()
    if not address:
        raise ValueError("Empty node address")
    if "://" not in address:
        address = "http://" + address
    parsed = urlparse(address)
    if not parsed.netloc:
        raise ValueError(f"Invalid node address '{address}'")
    return f"{parsed.scheme}://{parsed.netloc}"


def http_json(url: str, method: str = "GET", body: dict = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
        return json.loads(resp.read().decode())


class Node:
    """Everything one running server needs: its chain, identities and peers."""

    def __init__(self, blockchain, registry, self_url: str, peers_file: str = None):
        self.blockchain = blockchain
        self.registry = registry
        self.self_url = normalise_url(self_url)
        self.peers_file = peers_file
        self.peers = set()
        if peers_file and os.path.exists(peers_file):
            with open(peers_file, "r", encoding="utf-8") as f:
                self.peers = set(json.load(f))

    def _save_peers(self):
        if self.peers_file:
            with open(self.peers_file, "w", encoding="utf-8") as f:
                json.dump(sorted(self.peers), f)

    def add_peer(self, address: str, announce: bool = True) -> str:
        url = normalise_url(address)
        if url == self.self_url:
            raise ValueError("A node cannot add itself as a peer")
        self.peers.add(url)
        self._save_peers()
        if announce:  # tell the other node about us so the link is two-way
            try:
                http_json(f"{url}/api/nodes/register", "POST", {"nodes": [self.self_url], "announce": False})
            except (urllib.error.URLError, OSError, ValueError):
                pass
        return url

    def resolve(self):
        """Pull every peer's chain and keep the longest valid one.

        Returns (replaced: bool, report: list of strings).
        """
        report = []
        replaced = False
        for peer in sorted(self.peers):
            try:
                remote = http_json(f"{peer}/api/chain")
            except (urllib.error.URLError, OSError, ValueError) as e:
                report.append(f"{peer}: unreachable ({e})")
                continue
            self.registry.reload()
            if self.blockchain.replace_chain(remote.get("chain", [])):
                replaced = True
                report.append(f"{peer}: adopted its chain ({remote.get('length')} blocks)")
            else:
                ok, _ = self.blockchain.validate_chain(remote.get("chain", []))
                report.append(f"{peer}: kept ours ({'remote not longer' if ok else 'remote chain invalid'})")
        return replaced, report

    def broadcast_new_block(self):
        """Ask every peer to sync after we sealed a block."""
        for peer in sorted(self.peers):
            try:
                http_json(f"{peer}/api/nodes/resolve")
            except (urllib.error.URLError, OSError, ValueError):
                pass
