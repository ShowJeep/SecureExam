import secrets
from Crypto.Cipher import AES

def encrypt(data):
    key = secrets.token_bytes(32)
    cipher = AES.new(key, AES.MODE_GCM, nonce=secrets.token_bytes(12))
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return key, ciphertext, cipher.nonce, tag

def decrypt(key, ciphertext, nonce, tag):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)
