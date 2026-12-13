import time, json
from django.shortcuts import render, get_object_or_404
from django.contrib import messages
from django.views.decorators.http import require_POST
from accounts.decorators import role_required
from papers.models import QuestionPaper
from accounts.models import RSAKey
from cryptography_engine.attacker import trial_factor, recover_private_exponent
from cryptography_engine.rsa import decrypt_bytes
from cryptography_engine.aes import decrypt

@role_required("ATTACKER")
def workspace(request):
    papers=QuestionPaper.objects.select_related("controller","teacher").order_by("-created_at")
    return render(request,"attacker/dashboard.html",{"papers":papers})

@role_required("ATTACKER")
@require_POST
def weak_attack(request,paper_id):
    paper=get_object_or_404(QuestionPaper,pk=paper_id,controller__rsa_keys__key_type="WEAK")
    key=paper.controller.rsa_keys.first()
    p,q,count,elapsed=trial_factor(int(key.public_n),timeout=10)
    result={"success":False,"elapsed":elapsed,"divisions":count,"n":key.public_n}
    if p:
        phi,d=recover_private_exponent(p,q,int(key.public_e))
        aes=decrypt_bytes(paper.encrypted_aes_key,{"n":int(key.public_n),"d":d})
        plain=decrypt(aes,bytes(paper.encrypted_file),bytes(paper.aes_nonce),bytes(paper.aes_auth_tag))
        result.update({"success":True,"p":str(p),"q":str(q),"phi":str(phi),"d":str(d),
            "aes_key":aes.hex(),"plaintext":plain.decode("utf-8",errors="replace")[:5000]})
    return render(request,"attacker/attack_result.html",{"result":result,"paper":paper})

@role_required("ATTACKER")
@require_POST
def real_attack(request,paper_id):
    paper=get_object_or_404(QuestionPaper,pk=paper_id,controller__rsa_keys__key_type="REAL")
    key=paper.controller.rsa_keys.first()
    # Bounded educational run; this synchronous loop is capped at 2 seconds to protect dev server.
    p,q,count,elapsed=trial_factor(int(key.public_n),timeout=2)
    return render(request,"attacker/real_result.html",{"paper":paper,"bits":int(key.public_n).bit_length(),
        "elapsed":elapsed,"divisions":count,"factored":bool(p)})
