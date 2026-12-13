from django.shortcuts import render, redirect
from django.contrib.auth import login, authenticate, logout
from django.contrib import messages
from django.contrib.auth.models import User
from django.contrib.auth.decorators import login_required
from django.db import transaction
from .forms import RegisterForm
from .models import Profile, RSAKey, ElGamalKey
from .security import seal, unseal
from .decorators import role_required
from cryptography_engine.rsa import generate_rsa_keys
from cryptography_engine.elgamal import generate_elgamal_keys

def home(request):
    if request.user.is_authenticated:
        role=request.user.profile.role
        return redirect({"TEACHER":"teacher_dashboard","CONTROLLER":"controller_dashboard","ATTACKER":"attacker_dashboard"}[role])
    return redirect("login")

def register_view(request):
    form=RegisterForm(request.POST or None)
    if request.method=="POST" and form.is_valid():
        d=form.cleaned_data
        with transaction.atomic():
            user=User.objects.create_user(d["username"], d["email"], d["password"])
            Profile.objects.create(user=user, full_name=d["full_name"], role=d["role"])
            if d["role"] in ("TEACHER","CONTROLLER"):
                bits=24 if d["role"]=="CONTROLLER" and request.POST.get("educational_weak_key")=="yes" else 1024
                pub,priv=generate_rsa_keys(bits)
                RSAKey.objects.create(user=user, public_n=str(pub["n"]), public_e=str(pub["e"]),
                    encrypted_private_key=seal(priv), key_size=int(pub["n"]).bit_length(),
                    key_type="WEAK" if bits==24 else "REAL")
                if d["role"]=="TEACHER":
                    ep, es=generate_elgamal_keys()
                    ElGamalKey.objects.create(teacher=user, public_p=str(ep["p"]), public_g=str(ep["g"]),
                        public_y=str(ep["y"]), encrypted_private_x=seal(es))
        login(request,user)
        messages.success(request,"Account created and cryptographic keys generated.")
        return home(request)
    return render(request,"accounts/register.html",{"form":form})

def login_view(request):
    error=""
    if request.method=="POST":
        user=authenticate(request,username=request.POST.get("username"),password=request.POST.get("password"))
        if user:
            login(request,user); return home(request)
        error="Invalid username or password."
    return render(request,"accounts/login.html",{"error":error})

@login_required
def logout_view(request):
    logout(request); return redirect("login")

@role_required("TEACHER")
def teacher_dashboard(request):
    from papers.models import QuestionPaper
    return render(request,"teacher/dashboard.html",{"keys":request.user.rsa_keys.first(),"eg":getattr(request.user,"elgamalkey",None),
        "sent":QuestionPaper.objects.filter(teacher=request.user).select_related("controller","controller__profile").order_by("-created_at")})

@role_required("CONTROLLER")
def controller_dashboard(request):
    from papers.models import QuestionPaper
    qs=QuestionPaper.objects.filter(controller=request.user).select_related("teacher","teacher__profile").order_by("-created_at")
    return render(request,"controller/dashboard.html",{"keys":request.user.rsa_keys.first(),"papers":qs})

@role_required("ATTACKER")
def attacker_dashboard(request):
    from papers.models import QuestionPaper
    qs=QuestionPaper.objects.select_related("teacher","controller").order_by("-created_at")
    return render(request,"attacker/dashboard.html",{"papers":qs})
