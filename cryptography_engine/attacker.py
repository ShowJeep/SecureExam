import time
from .number_theory import mod_inverse

def trial_factor(n, timeout=None, cancel_check=None):
    start = time.monotonic()
    divisions = 0
    if n % 2 == 0: return 2, n//2, divisions+1, time.monotonic()-start
    d = 3
    while d*d <= n:
        if timeout is not None and time.monotonic()-start >= timeout: break
        if cancel_check and cancel_check(): break
        divisions += 1
        if n % d == 0: return d, n//d, divisions, time.monotonic()-start
        d += 2
    return None, None, divisions, time.monotonic()-start

def recover_private_exponent(p, q, e):
    phi = (p-1)*(q-1)
    return phi, mod_inverse(e, phi)
