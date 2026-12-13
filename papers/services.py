import json
from cryptography_engine.aes import encrypt, decrypt
from cryptography_engine.rsa import encrypt_bytes
from cryptography_engine.crt import crt_decrypt_bytes
from cryptography_engine.sha256 import digest
from cryptography_engine.elgamal import sign_hash, verify_hash
from accounts.security import unseal

def encrypt_paper(raw, teacher, controller_key):
    h=digest(raw)
    eg=teacher.elgamalkey
    sig_r,sig_s=sign_hash(h,{"p":eg.public_p,"g":eg.public_g,"y":eg.public_y},unseal(eg.encrypted_private_x))
    aes_key,ciphertext,nonce,tag=encrypt(raw)
    wrapped=encrypt_bytes(aes_key,{"n":int(controller_key.public_n),"e":int(controller_key.public_e)})
    return {"hash":h,"r":sig_r,"s":sig_s,"ciphertext":ciphertext,"nonce":nonce,"tag":tag,"wrapped":wrapped}

def verify_and_decrypt(paper, controller_key):
    private=unseal(controller_key.encrypted_private_key)
    aes_key=crt_decrypt_bytes(paper.encrypted_aes_key,private)
    raw=decrypt(aes_key,bytes(paper.encrypted_file),bytes(paper.aes_nonce),bytes(paper.aes_auth_tag))
    actual=digest(raw)
    eg=paper.teacher.elgamalkey
    hash_ok=actual==paper.sha256_hash
    sig_ok=verify_hash(actual,paper.signature_r,paper.signature_s,{"p":eg.public_p,"g":eg.public_g,"y":eg.public_y})
    return raw, True, hash_ok, sig_ok
