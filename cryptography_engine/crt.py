from .number_theory import mod_inverse, mod_pow
from .rsa import BLOCK_BYTES

def crt_decrypt_int(c, private_key):
    p, q, d = int(private_key["p"]), int(private_key["q"]), int(private_key["d"])
    dp, dq = d % (p-1), d % (q-1)
    qinv = mod_inverse(q, p)
    m1, m2 = mod_pow(c, dp, p), mod_pow(c, dq, q)
    h = (qinv * (m1 - m2)) % p
    return m2 + h*q

def crt_decrypt_bytes(payload, private_key):
    length = int(payload["length"])
    if length < 0 or length > 1024: raise ValueError("Invalid wrapped-key length")
    expected = (length + BLOCK_BYTES - 1) // BLOCK_BYTES
    if len(payload["blocks"]) != expected: raise ValueError("Invalid RSA block count")
    raw = b"".join(crt_decrypt_int(int(c), private_key).to_bytes(BLOCK_BYTES, "big") for c in payload["blocks"])
    return raw[:length]
