"""Task 4: the Attacker. Uses ONLY what a wire-tapper sees:
the encrypted paper, the encrypted AES key blocks and the public key (n, e)."""
import time
from math import log10
from my_crypto import aes, rsa
from my_crypto.math_utils import modinv


def intercept(paper, controller_public):
    """The only values the Attacker is allowed to see."""
    return {"enc_paper": bytes.fromhex(paper["enc_paper"]), "enc_key": paper["enc_key"],
            "key_len": paper["key_len"], "n": controller_public["n"], "e": controller_public["e"]}


def trial_division(n, time_limit):
    """Try 3, 5, 7, 9 ... up to sqrt(n). Stops after `time_limit` seconds.
    Returns (p or None, number of divisions tried, seconds used)."""
    start = time.time()
    tries = 0
    i = 3
    while i * i <= n:
        if n % i == 0:
            return i, tries, time.time() - start
        i += 2
        tries += 1
        if tries % 100_000 == 0 and time.time() - start > time_limit:
            break
    return None, tries, time.time() - start


def estimate_full_attack(n, tries, seconds):
    """How long would trial division need in total? (shown in powers of 10)"""
    divisions_log10 = log10(2) * (n.bit_length() / 2 - 1)    # about sqrt(n)/2 divisions
    speed_log10 = log10(max(tries, 1) / max(seconds, 1e-9))   # divisions per second
    years_log10 = divisions_log10 - speed_log10 - log10(3.15e7)
    return divisions_log10, years_log10


def break_message(msg, time_limit=60):
    """Try to read the paper. Returns (broken?, steps, recovered_bytes)."""
    n, e = msg["n"], msg["e"]
    steps = [("Intercepted", f"paper: {msg['enc_paper'].hex()[:24]}...  key blocks: {len(msg['enc_key'])}  n: {n.bit_length()} bits, e = {e}")]

    # Step 1: factor n
    p, tries, secs = trial_division(n, time_limit)
    if p is None:
        div_log, yrs_log = estimate_full_attack(n, tries, secs)
        steps.append((f"Could not factor n in {secs:.0f} s", f"{tries:,} divisions tried"))
        steps.append(("Estimated time for the full attack", f"about 10^{div_log:.0f} divisions, roughly 10^{yrs_log:.0f} years"))
        return False, steps, None
    q = n // p
    steps.append((f"Factored n in {secs:.2f} s after {tries:,} divisions", f"p = {p}, q = {q}"))

    # Step 2: compute d with the Extended Euclidean Algorithm
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    steps.append(("Computed phi(n) and the private exponent d", f"phi = {phi}, d = {d}"))

    # Step 3: decrypt the AES key blocks and join them
    size = rsa.block_size(n)
    aes_key = b""
    for i, c in enumerate(msg["enc_key"]):
        chunk_len = min(size, msg["key_len"] - i * size)
        aes_key += pow(c, d, n).to_bytes(chunk_len, "big")
    steps.append(("Recovered the AES key", aes_key.hex()))

    # Step 4: read the paper
    paper = aes.decrypt(aes_key, msg["enc_paper"])
    steps.append(("Decrypted the paper with the AES key", f"{len(paper)} bytes"))
    return True, steps, paper
