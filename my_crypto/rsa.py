"""RSA written from scratch: key generation, encryption, CRT decryption."""
from math import gcd
from .primes import generate_prime
from .math_utils import modinv

E = 65537   # public exponent


def generate_keys(bits=2048):
    """Make an RSA key pair. `bits` is the size of n (p and q have bits/2 each)."""
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and gcd(E, phi) == 1:
            break
    n = p * q
    d = modinv(E, phi)
    public = {"n": n, "e": E}
    # Extra numbers (dp, dq, qinv) are pre-computed so decryption can use CRT.
    private = {"p": p, "q": q, "d": d,
               "dp": d % (p - 1), "dq": d % (q - 1), "qinv": modinv(q, p)}
    return public, private


def block_size(n):
    """How many bytes fit in one block (always smaller than n)."""
    return n.bit_length() // 8 - 2        # 48-bit n -> 4 bytes, 2048-bit n -> 254 bytes


def encrypt(data, public):
    """Encrypt bytes. Returns a list of numbers (one per block)."""
    n, e = public["n"], public["e"]
    size = block_size(n)
    blocks = []
    for i in range(0, len(data), size):
        m = int.from_bytes(data[i:i + size], "big")
        blocks.append(pow(m, e, n))       # c = m^e mod n
    return blocks


def decrypt_block_crt(c, private):
    """Decrypt ONE block using the Chinese Remainder Theorem (about 4x faster)."""
    p, q = private["p"], private["q"]
    m1 = pow(c, private["dp"], p)         # work mod p  (small numbers)
    m2 = pow(c, private["dq"], q)         # work mod q  (small numbers)
    h = (private["qinv"] * (m1 - m2)) % p
    return m2 + h * q                      # combine the two answers


def decrypt(blocks, length, public, private):
    """Decrypt a list of blocks back to `length` bytes."""
    size = block_size(public["n"])
    out = b""
    for i, c in enumerate(blocks):
        chunk_len = min(size, length - i * size)
        out += decrypt_block_crt(c, private).to_bytes(chunk_len, "big")
    return out
