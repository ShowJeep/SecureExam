"""ElGamal digital signature written from scratch.

Shared parameters (p, g) are made once for the whole system.
Each teacher then gets a private key x and a public key y = g^x mod p.
"""
import secrets
from math import gcd
from .primes import miller_rabin, generate_prime
from .math_utils import modinv


def generate_params(bits=512):
    """Find a 'safe prime' p = 2q + 1 (q also prime). g = 4 then has prime order q."""
    while True:
        q = generate_prime(bits - 1)
        p = 2 * q + 1
        if miller_rabin(p):
            return {"p": p, "g": 4}


def generate_keys(params):
    p, g = params["p"], params["g"]
    x = secrets.randbelow(p - 3) + 2          # private key
    y = pow(g, x, p)                          # public key
    return {"p": p, "g": g, "y": y}, {"x": x}


def sign(h, public, private):
    """Sign the hash number h. Returns (r, s)."""
    p, g, x = public["p"], public["g"], private["x"]
    while True:
        k = secrets.randbelow(p - 3) + 2      # fresh random k for EVERY signature
        if gcd(k, p - 1) == 1:
            break
    r = pow(g, k, p)
    s = ((h - x * r) * modinv(k, p - 1)) % (p - 1)
    return {"r": r, "s": s}


def verify(h, signature, public):
    """Check: y^r * r^s = g^h (mod p)."""
    p, g, y = public["p"], public["g"], public["y"]
    r, s = signature["r"], signature["s"]
    if not (0 < r < p):
        return False
    left = (pow(y, r, p) * pow(r, s, p)) % p
    return left == pow(g, h, p)
