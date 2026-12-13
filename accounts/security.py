import os, json, base64
from Crypto.Cipher import AES
from django.core.exceptions import ImproperlyConfigured

def _master():
    value = os.getenv("APP_MASTER_KEY", "")
    if len(value) < 32:
        raise ImproperlyConfigured("Set APP_MASTER_KEY (at least 32 characters) in .env")
    return value.encode()[:32]

def seal(obj):
    nonce = os.urandom(12)
    cipher = AES.new(_master(), AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(json.dumps(obj).encode())
    return base64.b64encode(nonce + tag + ciphertext).decode()

def unseal(token):
    raw = base64.b64decode(token)
    nonce, tag, ciphertext = raw[:12], raw[12:28], raw[28:]
    cipher = AES.new(_master(), AES.MODE_GCM, nonce=nonce)
    return json.loads(cipher.decrypt_and_verify(ciphertext, tag).decode())
