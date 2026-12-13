"""Task 1: register users, make their keys, log in."""
import os
import hashlib
from my_crypto import rsa, elgamal
from .storage import DATA, KEYS, load, save

USERS_FILE = DATA / "users.json"          # public information only
PARAMS_FILE = DATA / "elgamal_params.json"

ROLES = ["Teacher", "Exam Controller", "Test Controller", "Attacker"]
# Test Controller has a deliberately WEAK key (48 bits) so the Attacker can break it.
RSA_BITS = {"Test Controller": 48}


def _hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000).hex()


def get_users():
    return load(USERS_FILE, {})


def _elgamal_params():
    """The ElGamal prime p is shared by everyone. Make it once and remember it."""
    params = load(PARAMS_FILE)
    if params is None:
        params = elgamal.generate_params(512)
        save(PARAMS_FILE, params)
    return params


def register(name, role, password):
    """Create the account and keys. Returns (ok, steps)."""
    users = get_users()
    if not name or not password or role not in ROLES:
        return False, [("Please fill in every field", "")]
    if name in users:
        return False, [("That name is already taken", "")]

    salt = os.urandom(16)
    user = {"role": role, "salt": salt.hex(), "password_hash": _hash_password(password, salt)}
    private = {}
    steps = []

    # RSA key pair (primes found with our own Miller-Rabin)
    bits = RSA_BITS.get(role, 2048)
    rsa_pub, rsa_priv = rsa.generate_keys(bits)
    user["rsa_public"] = rsa_pub
    private["rsa"] = rsa_priv
    steps.append((f"RSA key pair generated ({bits}-bit n, primes checked with Miller-Rabin)", ""))

    # ElGamal key pair (only teachers sign papers)
    if role == "Teacher":
        pub, priv = elgamal.generate_keys(_elgamal_params())
        user["elgamal_public"] = pub
        private["elgamal"] = priv
        steps.append(("ElGamal key pair generated for signing", ""))

    users[name] = user
    save(USERS_FILE, users)                # public keys go to the "server"
    save(KEYS / f"{name}.json", private)   # private keys stay with the user
    return True, steps


def login(name, password):
    """Returns the role if the password is right, otherwise None."""
    user = get_users().get(name)
    if user and _hash_password(password, bytes.fromhex(user["salt"])) == user["password_hash"]:
        return user["role"]
    return None


def get_private_keys(name):
    return load(KEYS / f"{name}.json")


def users_with_role(*roles):
    return [n for n, u in get_users().items() if u["role"] in roles]
