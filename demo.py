"""Command-line demo of all four tasks (no browser needed).   python demo.py"""
import os, tempfile
os.environ["SECUREEXAM_DATA"] = tempfile.mkdtemp()      # uses a throw-away data folder

from services import users, papers, attacker

PAPER = b"CSE-321 Final Exam\nQ1. Explain RSA.\nQ2. Explain the ElGamal signature."


def show(title, steps):
    print(f"\n=== {title} ===")
    for text, detail in steps:
        print(f"  [+] {text}  {detail}")


for name, role in [("Dr. Rahman", "Teacher"), ("Controller", "Exam Controller"), ("Test Controller", "Test Controller")]:
    show(f"Task 1: register {name} ({role})", users.register(name, role, "pass123")[1])

paper_id, steps = papers.upload_paper("Dr. Rahman", "Controller", "CSE-321_Final.txt", PAPER)
show("Task 2: upload paper to Controller", steps)

status, steps, _ = papers.open_paper(papers.get_paper(paper_id), "Controller")
show(f"Task 3: controller opens paper -> {status}", steps)

p = papers.get_paper(paper_id)                  # simulate someone changing the stored file
raw = bytearray.fromhex(p["enc_paper"]); raw[20] ^= 1; p["enc_paper"] = raw.hex()
status, steps, _ = papers.open_paper(p, "Controller")
show(f"Task 3: same paper after tampering -> {status}", steps)

# Task 4: attack the weak key, then the real key
for target in ["Test Controller", "Controller"]:
    pid, _ = papers.upload_paper("Dr. Rahman", target, "CSE-321_Final.txt", PAPER)
    pub = users.get_users()[target]["rsa_public"]
    msg = attacker.intercept(papers.get_paper(pid), pub)
    broken, steps, data = attacker.break_message(msg, time_limit=10 if target == "Controller" else 60)
    show(f"Task 4: attack on {target} ({pub['n'].bit_length()}-bit n) -> {'BROKEN' if broken else 'SECURE'}", steps)
    if data:
        print("  Recovered paper:", data.decode())
