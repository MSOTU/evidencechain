"""
identity.py  -  Owner: Member 2 (Security & Interface Lead)

Permissioned membership for the private blockchain.

Only participants listed in the registry can sign transactions, and only
validator nodes listed here can seal blocks. Each participant has an ECDSA
key pair. In this prototype the private keys are kept in data/keys/ so the
web interface can sign on the user's behalf; a production system would keep
them on a smart card or hardware security module (see research Q9).
"""
import json
import os
import threading

import crypto_utils as cu

ROLES = {
    "OFFICER": "Collecting Officer",
    "ANALYST": "Forensic Analyst",
    "PROSECUTOR": "Crown Prosecutor",
    "DEFENSE": "Defence Counsel",
    "CLERK": "Court Clerk",
}

# Fictional demo users created the first time the app runs.
DEMO_PARTICIPANTS = [
    ("P-001", "Officer Sarah Chen", "OFFICER"),
    ("P-002", "Officer Marcus Reid", "OFFICER"),
    ("P-003", "Analyst Priya Nair", "ANALYST"),
    ("P-004", "Prosecutor Daniel Okafor", "PROSECUTOR"),
    ("P-005", "Defence Counsel Lena Moreau", "DEFENSE"),
    ("P-006", "Clerk Tom Alvarez", "CLERK"),
]

_lock = threading.Lock()


class IdentityRegistry:
    """Loads and stores participants, validators and their keys on disk."""

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.keys_dir = os.path.join(data_dir, "keys")
        self.participants_file = os.path.join(data_dir, "participants.json")
        self.validators_file = os.path.join(data_dir, "validators.json")
        os.makedirs(self.keys_dir, exist_ok=True)
        with _lock:
            self.participants = self._read_json(self.participants_file, {})
            if not self.participants:
                for pid, name, role in DEMO_PARTICIPANTS:
                    self._create_participant(pid, name, role)
                self._write_json(self.participants_file, self.participants)

    # ---------------- file helpers ----------------
    @staticmethod
    def _read_json(path, default):
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        return default

    @staticmethod
    def _write_json(path, obj):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2)
        os.replace(tmp, path)

    def _key_path(self, key_id):
        return os.path.join(self.keys_dir, f"{key_id}.pem")

    def _new_key(self, key_id):
        private_key = cu.generate_private_key()
        with open(self._key_path(key_id), "w", encoding="utf-8") as f:
            f.write(cu.private_key_to_pem(private_key))
        return cu.public_key_to_pem(private_key.public_key())

    # ---------------- participants ----------------
    def _create_participant(self, pid, name, role):
        public_pem = self._new_key(pid)
        self.participants[pid] = {
            "id": pid,
            "name": name,
            "role": role,
            "role_label": ROLES[role],
            "public_key": public_pem,
            "address": cu.address_from_public_pem(public_pem),
        }
        return self.participants[pid]

    def add_participant(self, name: str, role: str):
        if role not in ROLES:
            raise ValueError(f"Unknown role '{role}'")
        if not name or not name.strip():
            raise ValueError("Name is required")
        with _lock:
            self.participants = self._read_json(self.participants_file, self.participants)
            pid = f"P-{len(self.participants) + 1:03d}"
            p = self._create_participant(pid, name.strip(), role)
            self._write_json(self.participants_file, self.participants)
            return p

    def reload(self):
        with _lock:
            self.participants = self._read_json(self.participants_file, self.participants)

    def get(self, pid):
        return self.participants.get(pid)

    def all(self):
        return sorted(self.participants.values(), key=lambda p: p["id"])

    def public_key(self, pid):
        p = self.participants.get(pid)
        return p["public_key"] if p else None

    def private_key(self, key_id):
        path = self._key_path(key_id)
        if not os.path.exists(path):
            raise KeyError(f"No private key for {key_id}")
        with open(path, "r", encoding="utf-8") as f:
            return cu.load_private_key(f.read())

    def sign_as(self, key_id, message: bytes) -> str:
        return cu.sign(self.private_key(key_id), message)

    # ---------------- validator nodes ----------------
    def ensure_validator(self, node_id: str):
        """Give this node a validator key and add it to the authorised list."""
        with _lock:
            validators = self._read_json(self.validators_file, {})
            if node_id not in validators or not os.path.exists(self._key_path(node_id)):
                public_pem = self._new_key(node_id)
                validators[node_id] = public_pem
                self._write_json(self.validators_file, validators)
            return validators[node_id]

    def validators(self):
        return self._read_json(self.validators_file, {})
