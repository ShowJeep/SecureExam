from django.db import models
from django.contrib.auth.models import User

class Profile(models.Model):
    ROLE_CHOICES = [("TEACHER","Teacher"),("CONTROLLER","Exam Controller"),("ATTACKER","Attacker")]
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="profile")
    full_name = models.CharField(max_length=160)
    role = models.CharField(max_length=20, choices=ROLE_CHOICES)
    created_at = models.DateTimeField(auto_now_add=True)

class RSAKey(models.Model):
    KEY_TYPES = [("REAL","REAL"),("WEAK","WEAK")]
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="rsa_keys")
    public_n = models.TextField()
    public_e = models.CharField(max_length=30, default="65537")
    encrypted_private_key = models.TextField()
    key_size = models.PositiveIntegerField()
    key_type = models.CharField(max_length=8, choices=KEY_TYPES, default="REAL")
    created_at = models.DateTimeField(auto_now_add=True)

class ElGamalKey(models.Model):
    teacher = models.OneToOneField(User, on_delete=models.CASCADE)
    public_p = models.TextField()
    public_g = models.CharField(max_length=100)
    public_y = models.TextField()
    encrypted_private_x = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
