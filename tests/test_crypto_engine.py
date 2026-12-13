import unittest
from cryptography_engine.number_theory import mod_inverse
from cryptography_engine.miller_rabin import is_probable_prime
from cryptography_engine.rsa import generate_rsa_keys, encrypt_bytes, decrypt_bytes
from cryptography_engine.crt import crt_decrypt_bytes
from cryptography_engine.aes import encrypt, decrypt
from cryptography_engine.sha256 import digest
from cryptography_engine.elgamal import generate_elgamal_keys, sign_hash, verify_hash
from cryptography_engine.attacker import trial_factor

class CryptoTests(unittest.TestCase):
    def test_number_theory(self): self.assertEqual((17*mod_inverse(17,3120))%3120,1)
    def test_primes(self):
        self.assertTrue(is_probable_prime(104729)); self.assertFalse(is_probable_prime(104728))
    def test_rsa_and_crt(self):
        pub,priv=generate_rsa_keys(64); data=b"hello world"
        enc=encrypt_bytes(data,pub)
        self.assertEqual(decrypt_bytes(enc,priv),data)
        self.assertEqual(crt_decrypt_bytes(enc,priv),data)
    def test_aes(self):
        key,c,n,t=encrypt(b"paper")
        self.assertEqual(decrypt(key,c,n,t),b"paper")
    def test_elgamal(self):
        pub,priv=generate_elgamal_keys(128); h=digest(b"paper")
        r,s=sign_hash(h,pub,priv)
        self.assertTrue(verify_hash(h,r,s,pub))
        self.assertFalse(verify_hash(digest(b"other"),r,s,pub))
    def test_factor(self):
        p,q,_,_=trial_factor(101*113)
        self.assertEqual(p*q,101*113)

if __name__=="__main__": unittest.main()
