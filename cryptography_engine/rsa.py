import secrets
from math import gcd
from .miller_rabin import generate_prime
from .number_theory import mod_inverse, mod_pow

BLOCK_BYTES = 5  # Educational fixed-width blocks; modulus must exceed 2**40.

def generate_rsa_keys(prime_bits=1024):
    while True:
        p, q = generate_prime(prime_bits), generate_prime(prime_bits)
        if p == q: continue
        phi = (p - 1) * (q - 1)
        e = 65537
        if gcd(e, phi) == 1:
            return {"n": p*q, "e": e}, {"n": p*q, "d": mod_inverse(e, phi), "p": p, "q": q}

def encrypt_bytes(data, public_key):
    n, e = int(public_key["n"]), int(public_key["e"])
    if n <= (1 << (8 * BLOCK_BYTES)):
        raise ValueError("RSA modulus too small for configured block encoding")
    out = []
    for i in range(0, len(data), BLOCK_BYTES):
        block = data[i:i+BLOCK_BYTES]
        m = int.from_bytes(block.ljust(BLOCK_BYTES, b"\0"), "big")
        if m >= n: raise ValueError("RSA plaintext block exceeds modulus")
        out.append(str(mod_pow(m, e, n)))
    return {"length": len(data), "blocks": out}

def decrypt_bytes(payload, private_key):
    n, d = int(private_key["n"]), int(private_key["d"])
    length = int(payload["length"])
    if length < 0 or length > 1024:
        raise ValueError("Invalid wrapped-key length")
    blocks = payload["blocks"]
    expected = (length + BLOCK_BYTES - 1) // BLOCK_BYTES
    if len(blocks) != expected:
        raise ValueError("Invalid RSA block count")
    raw = b"".join(mod_pow(int(c), d, n).to_bytes(BLOCK_BYTES, "big") for c in blocks)
    return raw[:length]
