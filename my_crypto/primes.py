"""Prime numbers: Fermat test, Miller-Rabin test and a prime generator."""
import secrets

SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97]


def fermat_test(n, a=2):
    """Fermat test with base a: if n is prime then a^(n-1) = 1 (mod n).
    It is fooled by 'Carmichael numbers': fermat_test(561) says True, but
    561 = 3 * 11 * 17. So real keys use Miller-Rabin instead."""
    return pow(a, n - 1, n) == 1


def miller_rabin(n, rounds=40):
    """Miller-Rabin primality test. Returns True if n is (almost surely) prime."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:                 # quick check with small primes
        if n == p:
            return True
        if n % p == 0:
            return False
    # Write n - 1 = 2^r * d  with d odd
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2   # random witness in [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False                   # a proves that n is composite
    return True


def generate_prime(bits):
    """Random prime with exactly `bits` bits.
    The top two bits are set so that p*q always has the full 2*bits length."""
    while True:
        n = secrets.randbits(bits)
        n |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1   # top 2 bits + odd
        if miller_rabin(n):
            return n
