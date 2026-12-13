"""SHA-256 from Python's hashlib (allowed by the project)."""
import hashlib


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def sha256_int(data):
    """The hash as a big number (this is what ElGamal signs)."""
    return int.from_bytes(hashlib.sha256(data).digest(), "big")
