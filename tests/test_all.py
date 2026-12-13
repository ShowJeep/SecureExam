"""Run with:  python -m unittest tests.test_all -v   (from the project folder)"""
import os, tempfile, unittest
os.environ["SECUREEXAM_DATA"] = tempfile.mkdtemp()      # keep test data away from data/

from my_crypto import primes, rsa, elgamal, hashing
from services import users, papers, attacker
from services.storage import PAPERS, save

PAPER = b"CSE-321 Final\nQ1. Explain RSA.\nQ2. Explain ElGamal."


class CryptoParts(unittest.TestCase):          # one small test per topic
    def test_miller_rabin(self):
        self.assertTrue(primes.miller_rabin(104729))
        self.assertFalse(primes.miller_rabin(104730))
        self.assertTrue(primes.fermat_test(561))        # Fermat is fooled...
        self.assertFalse(primes.miller_rabin(561))      # ...Miller-Rabin is not

    def test_rsa_crt(self):
        pub, priv = rsa.generate_keys(512)
        key = os.urandom(16)
        self.assertEqual(rsa.decrypt(rsa.encrypt(key, pub), 16, pub, priv), key)

    def test_elgamal(self):
        pub, priv = elgamal.generate_keys(elgamal.generate_params(256))
        h = hashing.sha256_int(b"paper")
        sig = elgamal.sign(h, pub, priv)
        self.assertTrue(elgamal.verify(h, sig, pub))
        self.assertFalse(elgamal.verify(h + 1, sig, pub))


class WholeSystem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for name, role in [("Rahman", "Teacher"), ("Controller", "Exam Controller"), ("TestCtl", "Test Controller")]:
            assert users.register(name, role, "pw")[0]

    def test_verified_then_tampered(self):
        pid, _ = papers.upload_paper("Rahman", "Controller", "a.txt", PAPER)
        status, _, data = papers.open_paper(papers.get_paper(pid), "Controller")
        self.assertEqual((status, data), ("Verified", PAPER))
        p = papers.get_paper(pid)                        # now an attacker edits the file
        raw = bytearray.fromhex(p["enc_paper"]); raw[20] ^= 1; p["enc_paper"] = raw.hex()
        self.assertEqual(papers.open_paper(p, "Controller")[0], "Tampered")

    def test_forged_signature(self):
        pid, _ = papers.upload_paper("Rahman", "Controller", "a.txt", PAPER)
        p = papers.get_paper(pid); p["signature"]["s"] += 1
        self.assertEqual(papers.open_paper(p, "Controller")[0], "Tampered")

    def test_attack_weak_key_breaks_real_key_survives(self):
        for target, expect in [("TestCtl", True), ("Controller", False)]:
            pid, _ = papers.upload_paper("Rahman", target, "a.txt", PAPER)
            pub = users.get_users()[target]["rsa_public"]
            msg = attacker.intercept(papers.get_paper(pid), pub)
            broken, _, data = attacker.break_message(msg, time_limit=2)
            self.assertEqual(broken, expect)
            if expect:
                self.assertEqual(data, PAPER)

    def test_wrong_password(self):
        self.assertIsNone(users.login("Rahman", "wrong"))
        self.assertEqual(users.login("Rahman", "pw"), "Teacher")


if __name__ == "__main__":
    unittest.main()
