"""Task 2: upload a paper securely.  Task 3: open and verify a paper."""
import os
import time
from my_crypto import aes, rsa, elgamal, hashing
from . import users
from .storage import PAPERS, load, save


def short(text, n=16):
    text = str(text)
    return text if len(text) <= 2 * n + 3 else text[:n] + "..." + text[-n:]


# ---------------------------------------------------------------- Task 2
def upload_paper(teacher, controller, filename, data):
    """Hash -> sign -> AES encrypt -> RSA encrypt the key -> store. Returns (paper_id, steps)."""
    steps = []
    all_users = users.get_users()
    teacher_pub = all_users[teacher]["elgamal_public"]
    teacher_priv = users.get_private_keys(teacher)["elgamal"]
    controller_pub = all_users[controller]["rsa_public"]

    # 1. Hash the paper
    digest = hashing.sha256_hex(data)
    steps.append(("SHA-256 hash computed", short(digest)))

    # 2. Sign the hash with the teacher's ElGamal private key
    signature = elgamal.sign(hashing.sha256_int(data), teacher_pub, teacher_priv)
    steps.append(("Hash signed with ElGamal", f"(r, s) = ({short(signature['r'], 6)}, {short(signature['s'], 6)})"))

    # 3. Encrypt the paper with a brand-new AES key
    aes_key = aes.new_key()
    enc_paper = aes.encrypt(aes_key, data)
    steps.append(("Paper encrypted with AES", "new random 128-bit key"))

    # 4. Encrypt the AES key with the controller's RSA public key
    enc_key = rsa.encrypt(aes_key, controller_pub)
    steps.append(("AES key encrypted with RSA", f"{controller}'s public key, {len(enc_key)} block(s)"))

    # 5. Store ONLY encrypted values (the plain paper is never saved)
    paper_id = str(int(time.time() * 1000))
    save(PAPERS / f"{paper_id}.json", {
        "id": paper_id, "filename": filename, "teacher": teacher, "controller": controller,
        "enc_paper": enc_paper.hex(), "enc_key": enc_key, "key_len": len(aes_key),
        "hash": digest, "signature": signature,
    })
    steps.append(("Uploaded. Only the encrypted paper is stored.", ""))
    return paper_id, steps


def get_paper(paper_id):
    return load(PAPERS / f"{paper_id}.json")


def papers_for(controller):
    papers = [load(p) for p in PAPERS.glob("*.json")]
    return sorted([p for p in papers if p["controller"] == controller], key=lambda p: p["id"])


# ---------------------------------------------------------------- Task 3
def open_paper(paper, controller):
    """Decrypt and check a paper. Returns (status, steps, data).
    status is 'Verified' or 'Tampered'. data is None unless Verified."""
    steps = []
    all_users = users.get_users()
    my_pub = all_users[controller]["rsa_public"]
    my_priv = users.get_private_keys(controller)["rsa"]
    teacher_pub = all_users[paper["teacher"]]["elgamal_public"]

    try:
        # 1. RSA (with CRT) gives back the AES key
        aes_key = rsa.decrypt(paper["enc_key"], paper["key_len"], my_pub, my_priv)
        steps.append(("AES key decrypted with RSA (using CRT)", ""))
        # 2. AES gives back the paper
        data = aes.decrypt(aes_key, bytes.fromhex(paper["enc_paper"]))
        steps.append(("Paper decrypted with AES", f"{len(data)} bytes"))
    except Exception:
        steps.append(("Decryption failed: the encrypted data was changed", ""))
        return "Tampered", steps, None

    # 3. Is the hash the same as the one the teacher signed?
    new_hash = hashing.sha256_hex(data)
    hash_ok = new_hash == paper["hash"]
    steps.append(("Hash matches" if hash_ok else "Hash does NOT match", short(new_hash)))

    # 4. Is the signature really from that teacher?
    sig_ok = elgamal.verify(int(paper["hash"], 16), paper["signature"], teacher_pub)
    steps.append((f"ElGamal signature of {paper['teacher']} is " + ("valid" if sig_ok else "INVALID"), ""))

    if hash_ok and sig_ok:
        return "Verified", steps, data
    return "Tampered", steps, None
