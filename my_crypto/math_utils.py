"""Small math helpers used by RSA, ElGamal and the attack."""


def egcd(a, b):
    """Extended Euclidean Algorithm.
    Returns (g, x, y) such that a*x + b*y = g = gcd(a, b)."""
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y


def modinv(a, m):
    """Modular inverse: the number x where (a * x) % m == 1."""
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("No inverse exists (numbers are not coprime)")
    return x % m
