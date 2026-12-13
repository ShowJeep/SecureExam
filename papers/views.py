from django.shortcuts import render,redirect,get_object_or_404
from django.contrib import messages
from django.http import HttpResponse, Http404
from django.views.decorators.http import require_POST
from django.utils.text import get_valid_filename
from accounts.decorators import role_required
from accounts.models import RSAKey
from .forms import PaperUploadForm
from .models import QuestionPaper, VerificationLog
from .services import encrypt_paper, verify_and_decrypt

@role_required("TEACHER")
def upload_paper(request):
    form=PaperUploadForm(request.POST or None,request.FILES or None,teacher=request.user)
    if request.method=="POST" and form.is_valid():
        controller=form.cleaned_data["controller"]
        key=controller.rsa_keys.first()
        raw=form.cleaned_data["file"].read()
        result=encrypt_paper(raw,request.user,key)
        paper=QuestionPaper.objects.create(title=form.cleaned_data["title"],teacher=request.user,controller=controller,
            encrypted_file=result["ciphertext"],encrypted_aes_key=result["wrapped"],aes_nonce=result["nonce"],
            aes_auth_tag=result["tag"],sha256_hash=result["hash"],signature_r=result["r"],signature_s=result["s"],
            file_name=get_valid_filename(form.cleaned_data["file"].name))
        messages.success(request,"Question Paper Successfully Encrypted and Sent!")
        return render(request,"teacher/upload_success.html",{"paper":paper,"result":result})
    return render(request,"teacher/upload.html",{"form":form})

@role_required("CONTROLLER")
def verify_paper(request,paper_id):
    paper=get_object_or_404(QuestionPaper,pk=paper_id,controller=request.user)
    if request.method=="POST":
        try:
            raw,aes_ok,hash_ok,sig_ok=verify_and_decrypt(paper,request.user.rsa_keys.first())
            status="VERIFIED" if aes_ok and hash_ok and sig_ok else "TAMPERED"
            reason="" if status=="VERIFIED" else "Integrity or signature verification failed."
            VerificationLog.objects.create(paper=paper,controller=request.user,hash_verified=hash_ok,
                signature_verified=sig_ok,aes_verified=aes_ok,final_status=status,reason=reason)
            paper.status=status; paper.save(update_fields=["status"])
            # Plaintext remains only in this request's memory; it is never put in the DB or session.
            return render(request,"controller/verification.html",{"paper":paper,"status":status,
                "hash_ok":hash_ok,"sig_ok":sig_ok,"aes_ok":aes_ok})
        except Exception:
            VerificationLog.objects.create(paper=paper,controller=request.user,final_status="TAMPERED",reason="Authenticated decryption failed.")
            paper.status="TAMPERED"; paper.save(update_fields=["status"])
            return render(request,"controller/verification.html",{"paper":paper,"status":"TAMPERED","hash_ok":False,"sig_ok":False,"aes_ok":False})
    return render(request,"controller/verify_confirm.html",{"paper":paper})

@role_required("CONTROLLER")
@require_POST
def download_verified(request,paper_id):
    paper=get_object_or_404(QuestionPaper,pk=paper_id,controller=request.user,status="VERIFIED")
    try:
        raw,aes_ok,hash_ok,sig_ok=verify_and_decrypt(paper,request.user.rsa_keys.first())
        if not (aes_ok and hash_ok and sig_ok):
            paper.status="TAMPERED"; paper.save(update_fields=["status"])
            raise Http404
    except Exception:
        paper.status="TAMPERED"; paper.save(update_fields=["status"])
        raise Http404
    response=HttpResponse(raw,content_type="application/octet-stream")
    response["Content-Disposition"]=f'attachment; filename="{paper.file_name}"'
    return response
