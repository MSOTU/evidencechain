import copy
import json
import os
import threading
import time
import uuid

import crypto_utils as cu

GENESIS_PREVIOUS_HASH = "0" * 64
GENESIS_TIMESTAMP = 1764806400.0  # fixed so every node builds the identical genesis block
DEFAULT_DIFFICULTY = 4            # block hash must start with "0000"

TX_TYPES = ("REGISTER", "TRANSFER", "ANALYZE", "VERIFY")
TX_FIELDS = ("type", "evidence_id", "actor", "timestamp", "data", "tx_id", "signature")


class ValidationError(Exception):
    """Raised when a transaction or block breaks a rule."""


# ==========================================================================
# Transactions
# ==========================================================================
def transaction_payload(tx: dict) -> bytes:
    """The exact bytes that are hashed and signed (everything except id + signature)."""
    body = {k: tx[k] for k in ("type", "evidence_id", "actor", "timestamp", "data")}
    return cu.canonical_json(body)


def make_transaction(registry, tx_type: str, evidence_id: str, actor: str, data: dict) -> dict:
    """Build a transaction and sign it with the actor's private key."""
    tx = {
        "type": tx_type,
        "evidence_id": evidence_id,
        "actor": actor,
        "timestamp": time.time(),
        "data": data,
    }
    payload = transaction_payload(tx)
    tx["tx_id"] = cu.sha256_hex(payload)
    tx["signature"] = registry.sign_as(actor, payload)
    return tx


def new_evidence_id() -> str:
    return "EV-" + uuid.uuid4().hex[:8].upper()


def check_transaction_signature(tx: dict, registry) -> None:
    """Structure, tx_id and ECDSA signature checks. Raises ValidationError."""
    if not isinstance(tx, dict):
        raise ValidationError("Transaction must be an object")
    missing = [f for f in TX_FIELDS if f not in tx]
    if missing:
        raise ValidationError(f"Transaction missing fields: {', '.join(missing)}")
    if tx["type"] not in TX_TYPES:
        raise ValidationError(f"Unknown transaction type '{tx['type']}'")
    if not isinstance(tx["data"], dict):
        raise ValidationError("Transaction data must be an object")
    payload = transaction_payload(tx)
    if cu.sha256_hex(payload) != tx["tx_id"]:
        raise ValidationError(f"Transaction {tx['tx_id'][:12]}... id does not match its contents")
    public_pem = registry.public_key(tx["actor"])
    if public_pem is None:
        raise ValidationError(f"Actor {tx['actor']} is not a registered participant")
    if not cu.verify(public_pem, payload, tx["signature"]):
        raise ValidationError(f"Invalid digital signature on transaction {tx['tx_id'][:12]}...")


def apply_transaction(state: dict, tx: dict, registry, location: str = "pending") -> None:
    """Apply custody rules to the evidence state. Raises ValidationError if not allowed.

    state maps evidence_id -> evidence record. location is the block index or "pending".
    """
    ev_id = tx["evidence_id"]
    actor = registry.get(tx["actor"])
    data = tx["data"]
    ev = state.get(ev_id)
    t = tx["type"]

    if t == "REGISTER":
        if ev is not None:
            raise ValidationError(f"Evidence {ev_id} is already registered")
        if actor["role"] != "OFFICER":
            raise ValidationError("Only a Collecting Officer can register new evidence")
        for field in ("case_id", "description", "file_hash", "file_name"):
            if not str(data.get(field, "")).strip():
                raise ValidationError(f"REGISTER needs '{field}'")
        if len(data["file_hash"]) != 64:
            raise ValidationError("file_hash must be a SHA-256 hex digest")
        state[ev_id] = {
            "evidence_id": ev_id,
            "case_id": data["case_id"],
            "description": data["description"],
            "location": data.get("location", ""),
            "file_name": data["file_name"],
            "file_hash": data["file_hash"],
            "registered_by": tx["actor"],
            "custodian": tx["actor"],
            "analysed": False,
            "last_verify": None,
            "history": [],
        }
        ev = state[ev_id]
    else:
        if ev is None:
            raise ValidationError(f"Evidence {ev_id} does not exist")

        if t == "TRANSFER":
            to = data.get("to")
            if tx["actor"] != ev["custodian"]:
                raise ValidationError("Only the current custodian can transfer this evidence")
            if registry.get(to) is None:
                raise ValidationError(f"Recipient {to} is not a registered participant")
            if to == tx["actor"]:
                raise ValidationError("Cannot transfer evidence to yourself")
            if not str(data.get("reason", "")).strip():
                raise ValidationError("A reason is required for every custody transfer")
            ev["custodian"] = to

        elif t == "ANALYZE":
            if actor["role"] != "ANALYST":
                raise ValidationError("Only a Forensic Analyst can record an analysis")
            if tx["actor"] != ev["custodian"]:
                raise ValidationError("Analyst must hold custody before analysing")
            if not str(data.get("findings", "")).strip():
                raise ValidationError("ANALYZE needs 'findings'")
            ev["analysed"] = True

        elif t == "VERIFY":
            submitted = data.get("submitted_hash", "")
            expected = submitted == ev["file_hash"]
            if data.get("match") is not expected:
                raise ValidationError("VERIFY result does not match the registered hash")
            ev["last_verify"] = "INTACT" if expected else "MODIFIED"

    ev["history"].append({"tx": tx, "location": location})


# =========================================
# Merkle tree
# =========================================
def merkle_root(tx_ids: list) -> str:
    """Pairwise-hash transaction ids up to a single root (last id duplicated if odd)."""
    if not tx_ids:
        return cu.sha256_hex("")
    level = list(tx_ids)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [cu.sha256_hex(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


# ========================================
# Blocks
# ========================================
HEADER_FIELDS = ("index", "timestamp", "previous_hash", "merkle_root", "nonce", "difficulty", "validator")


def block_header(block: dict) -> dict:
    return {k: block[k] for k in HEADER_FIELDS}


def compute_block_hash(block: dict) -> str:
    return cu.hash_object(block_header(block))


def proof_of_work(block: dict) -> dict:
    """Increase the nonce until the header hash starts with `difficulty` zeros."""
    target = "0" * block["difficulty"]
    block["nonce"] = 0
    h = compute_block_hash(block)
    while not h.startswith(target):
        block["nonce"] += 1
        h = compute_block_hash(block)
    block["hash"] = h
    return block


def build_genesis(difficulty: int) -> dict:
    block = {
        "index": 0,
        "timestamp": GENESIS_TIMESTAMP,
        "previous_hash": GENESIS_PREVIOUS_HASH,
        "merkle_root": merkle_root([]),
        "nonce": 0,
        "difficulty": difficulty,
        "validator": "GENESIS",
        "transactions": [],
        "validator_signature": "",
    }
    return proof_of_work(block)


# ===============================
# Blockchain
# ===============================
class Blockchain:
    def __init__(self, registry, node_id: str, chain_file: str = None, difficulty: int = DEFAULT_DIFFICULTY):
        self.registry = registry
        self.node_id = node_id
        self.chain_file = chain_file
        self.difficulty = difficulty
        self.lock = threading.RLock()
        self.pending = []
        self.genesis = build_genesis(difficulty)
        self.chain = [copy.deepcopy(self.genesis)]
        if chain_file and os.path.exists(chain_file):
            self.load()

    # ---------------- persistence ----------------
    def save(self):
        if not self.chain_file:
            return
        tmp = self.chain_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"chain": self.chain, "pending": self.pending}, f, indent=1)
        os.replace(tmp, self.chain_file)

    def load(self):
        with open(self.chain_file, "r", encoding="utf-8") as f:
            saved = json.load(f)
        self.chain = saved.get("chain") or self.chain
        self.pending = saved.get("pending", [])

    # ---------------- helpers ----------------
    @property
    def last_block(self):
        return self.chain[-1]

    def all_tx_ids(self):
        ids = {tx["tx_id"] for b in self.chain for tx in b["transactions"]}
        ids.update(tx["tx_id"] for tx in self.pending)
        return ids

    def state(self, include_pending: bool = True) -> dict:
        """Current evidence records rebuilt by replaying the chain (and pending)."""
        st = {}
        for block in self.chain:
            for tx in block["transactions"]:
                apply_transaction(st, tx, self.registry, location=block["index"])
        if include_pending:
            for tx in self.pending:
                apply_transaction(st, tx, self.registry, location="pending")
        return st

    # ---------------- transactions ----------------
    def add_transaction(self, tx: dict) -> int:
        """Validate a signed transaction and put it in the pending pool.

        Returns the index of the block it will go into.
        """
        with self.lock:
            check_transaction_signature(tx, self.registry)
            if tx["tx_id"] in self.all_tx_ids():
                raise ValidationError("Duplicate transaction (replay) rejected")
            st = self.state(include_pending=True)
            apply_transaction(st, copy.deepcopy(tx), self.registry)
            self.pending.append(tx)
            self.save()
            return self.last_block["index"] + 1

    # ---------------- mining / sealing ----------------
    def mine_block(self) -> dict:
        """Bundle pending transactions into a block, run PoW, sign it as validator."""
        with self.lock:
            if not self.pending:
                raise ValidationError("No pending transactions to put in a block")
            txs = list(self.pending)
            block = {
                "index": self.last_block["index"] + 1,
                "timestamp": time.time(),
                "previous_hash": self.last_block["hash"],
                "merkle_root": merkle_root([tx["tx_id"] for tx in txs]),
                "nonce": 0,
                "difficulty": self.difficulty,
                "validator": self.node_id,
                "transactions": txs,
            }
            started = time.time()
            proof_of_work(block)
            block["mining_seconds"] = round(time.time() - started, 3)
            block["validator_signature"] = self.registry.sign_as(self.node_id, block["hash"].encode())
            self.chain.append(block)
            self.pending = []
            self.save()
            return block

    # ---------------- validation ----------------
    def validate_chain(self, chain: list = None):
        """Check every rule on every block. Returns (is_valid, list_of_problems)."""
        chain = self.chain if chain is None else chain
        errors = []
        if not chain:
            return False, ["Chain is empty"]
        if block_header(chain[0]) != block_header(self.genesis) or chain[0].get("hash") != self.genesis["hash"] \
                or chain[0].get("transactions"):
            errors.append("Block 0: genesis block does not match the network genesis")

        validators = self.registry.validators()
        state = {}
        seen = set()
        for i in range(1, len(chain)):
            block, prev = chain[i], chain[i - 1]
            tag = f"Block {i}"
            try:
                if block.get("index") != i:
                    errors.append(f"{tag}: index is {block.get('index')}, expected {i}")
                if block.get("previous_hash") != prev.get("hash"):
                    errors.append(f"{tag}: previous_hash does not match the hash of block {i - 1} (chain link broken)")
                recomputed = compute_block_hash(block)
                if recomputed != block.get("hash"):
                    errors.append(f"{tag}: stored hash does not match its contents (block was modified)")
                if block.get("difficulty") != self.difficulty or not block.get("hash", "").startswith("0" * self.difficulty):
                    errors.append(f"{tag}: Proof of Work is not valid")
                ids = [tx.get("tx_id") for tx in block.get("transactions", [])]
                if not ids:
                    errors.append(f"{tag}: block has no transactions")
                if merkle_root(ids) != block.get("merkle_root"):
                    errors.append(f"{tag}: Merkle root does not match its transactions")
                v_pub = validators.get(block.get("validator"))
                if v_pub is None:
                    errors.append(f"{tag}: sealed by unauthorised validator '{block.get('validator')}'")
                elif not cu.verify(v_pub, block.get("hash", "").encode(), block.get("validator_signature", "")):
                    errors.append(f"{tag}: validator signature is invalid")
                for tx in block.get("transactions", []):
                    tx_broken = False
                    try:
                        check_transaction_signature(tx, self.registry)
                        if tx["tx_id"] in seen:
                            raise ValidationError("duplicate transaction id")
                        seen.add(tx["tx_id"])
                    except ValidationError as e:
                        errors.append(f"{tag}: {e}")
                        tx_broken = True
                    try:
                        # Still replay a broken tx so one edit does not cascade into
                        # misleading custody errors in later blocks.
                        apply_transaction(state, copy.deepcopy(tx), self.registry, location=i)
                    except (ValidationError, KeyError, TypeError) as e:
                        if not tx_broken:
                            errors.append(f"{tag}: {e}")
            except (KeyError, TypeError, AttributeError) as e:
                errors.append(f"{tag}: malformed block ({e})")
        return len(errors) == 0, errors

    # ---------------- consensus ----------------
    def replace_chain(self, candidate: list) -> bool:
        """Longest valid chain rule. Returns True if our chain was replaced."""
        with self.lock:
            ok, _ = self.validate_chain(candidate)
            mine_ok, _ = self.validate_chain()
            longer = len(candidate) > len(self.chain)
            # Accept a longer valid chain, or an equally long valid one if ours is corrupted.
            if ok and (longer or (not mine_ok and len(candidate) >= len(self.chain))):
                self.chain = copy.deepcopy(candidate)
                # Keep only pending transactions that are still new and still legal.
                in_chain = {tx["tx_id"] for b in self.chain for tx in b["transactions"]}
                old_pending, self.pending = self.pending, []
                for tx in old_pending:
                    if tx["tx_id"] in in_chain:
                        continue
                    try:
                        self.add_transaction(tx)
                    except ValidationError:
                        pass
                self.save()
                return True
            return False

    # ---------------- demo only ----------------
    def tamper(self, block_index: int, new_description: str = "Evidence altered by an attacker",
               rehash: bool = False) -> dict:
        """Simulate an insider editing a stored record (used in the live demo).

        rehash=False: only the record is edited (simple attacker).
        rehash=True : the attacker also recomputes the tx id, Merkle root and
                      Proof of Work, but cannot forge the ECDSA signatures and
                      cannot fix the link to the next block.
        """
        with self.lock:
            if block_index < 1 or block_index >= len(self.chain):
                raise ValidationError("Choose a block between 1 and the last block")
            block = self.chain[block_index]
            tx = block["transactions"][0]
            tx["data"] = dict(tx["data"])
            if "description" in tx["data"]:
                tx["data"]["description"] = new_description
            elif "reason" in tx["data"]:
                tx["data"]["reason"] = new_description
            elif "findings" in tx["data"]:
                tx["data"]["findings"] = new_description
            else:
                tx["data"]["note"] = new_description
            if rehash:
                tx["tx_id"] = cu.sha256_hex(transaction_payload(tx))
                block["merkle_root"] = merkle_root([t["tx_id"] for t in block["transactions"]])
                proof_of_work(block)
            self.save()
            return block
