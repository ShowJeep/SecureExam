"""AES encryption using pycryptodome (allowed by the project)."""
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


def new_key():
    """A fresh random 16-byte (128-bit) AES key. Make a new one for every paper."""
    return get_random_bytes(16)


def encrypt(key, data):
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(pad(data, 16))      # store the IV in front


def decrypt(key, blob):
    iv, body = blob[:16], blob[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(body), 16)         # raises an error if the key is wrong
