import secrets
from .miller_rabin import generate_prime
from .number_theory import mod_inverse

def generate_elgamal_keys(bits=256):
    p = generate_prime(bits)
    g = 2
    x = secrets.randbelow(p-3) + 2
    return {"p":p, "g":g, "y":pow(g,x,p)}, {"x":x}

def sign_hash(hash_hex, public_params, private_key):
    p, g, x = int(public_params["p"]), int(public_params["g"]), int(private_key["x"])
    h = int(hash_hex, 16) % (p-1)
    while True:
        k = secrets.randbelow(p-3) + 2
        if __import__("math").gcd(k, p-1) == 1: break
    r = pow(g, k, p)
    s = (mod_inverse(k, p-1) * (h - x*r)) % (p-1)
    return str(r), str(s)

def verify_hash(hash_hex, signature_r, signature_s, public_params):
    try:
        p,g,y = (int(public_params[k]) for k in ("p","g","y"))
        r,s = int(signature_r), int(signature_s)
        if not (0 < r < p and 0 <= s < p-1): return False
        h = int(hash_hex,16) % (p-1)
        return (pow(y,r,p) * pow(r,s,p)) % p == pow(g,h,p)
    except (ValueError, TypeError, KeyError):
        return False
