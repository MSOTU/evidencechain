"""
crypto_utils.py  -  Owner: Member 2 (Security & Interface Lead)

Cryptographic building blocks used by every other module:
  * SHA-256 hashing of strings, bytes and uploaded evidence files
  * Canonical JSON (so the same data always produces the same hash)
  * ECDSA key pairs on the secp256k1 curve (the same curve Bitcoin uses)
  * Digital signatures: sign() and verify()
  * Short "addresses" derived from public keys
"""
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CHUNK_SIZE = 64 * 1024  # read big evidence files in 64 KB pieces


# --------------------------------------------------------------------------
# Hashing
# --------------------------------------------------------------------------
def canonical_json(obj) -> bytes:
    """Serialise obj to JSON with sorted keys and no extra spaces.

    Two nodes holding the same data must compute the same hash, so key order
    and whitespace have to be fixed.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data) -> str:
    """SHA-256 of bytes or str, returned as 64 hex characters."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def hash_object(obj) -> str:
    """SHA-256 of any JSON-serialisable Python object."""
    return sha256_hex(canonical_json(obj))


def sha256_file(stream) -> str:
    """Hash a file-like object chunk by chunk (works for very large files)."""
    h = hashlib.sha256()
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------
def generate_private_key():
    """Create a new ECDSA private key on secp256k1."""
    return ec.generate_private_key(ec.SECP256K1())


def private_key_to_pem(private_key) -> str:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def public_key_to_pem(public_key) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def load_private_key(pem: str):
    return serialization.load_pem_private_key(pem.encode("utf-8"), password=None)


def load_public_key(pem: str):
    return serialization.load_pem_public_key(pem.encode("utf-8"))


def address_from_public_pem(public_pem: str) -> str:
    """Short, human-friendly identifier for a public key (like a wallet address)."""
    return "0x" + sha256_hex(public_pem)[:40]


# --------------------------------------------------------------------------
# Digital signatures
# --------------------------------------------------------------------------
def sign(private_key, message: bytes) -> str:
    """Sign message with ECDSA + SHA-256. Returns the DER signature as hex."""
    signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    return signature.hex()


def verify(public_pem: str, message: bytes, signature_hex: str) -> bool:
    """True only if signature_hex was made over message by the matching private key."""
    try:
        public_key = load_public_key(public_pem)
        public_key.verify(bytes.fromhex(signature_hex), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
