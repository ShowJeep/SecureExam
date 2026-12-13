from django.db import models
from django.contrib.auth.models import User

class QuestionPaper(models.Model):
    STATUS=[("PENDING","Pending"),("VERIFIED","Verified"),("TAMPERED","Tampered")]
    title=models.CharField(max_length=200)
    teacher=models.ForeignKey(User,on_delete=models.PROTECT,related_name="sent_papers")
    controller=models.ForeignKey(User,on_delete=models.PROTECT,related_name="received_papers")
    encrypted_file=models.BinaryField()
    encrypted_aes_key=models.JSONField()
    aes_nonce=models.BinaryField()
    aes_auth_tag=models.BinaryField()
    sha256_hash=models.CharField(max_length=64)
    signature_r=models.TextField()
    signature_s=models.TextField()
    file_name=models.CharField(max_length=255)
    content_type=models.CharField(max_length=100,default="application/octet-stream")
    status=models.CharField(max_length=12,choices=STATUS,default="PENDING")
    created_at=models.DateTimeField(auto_now_add=True)
    class Meta:
        ordering=["-created_at"]
        indexes=[models.Index(fields=["controller","status"]),models.Index(fields=["teacher","created_at"])]

class VerificationLog(models.Model):
    paper=models.ForeignKey(QuestionPaper,on_delete=models.CASCADE,related_name="logs")
    controller=models.ForeignKey(User,on_delete=models.PROTECT)
    hash_verified=models.BooleanField(default=False)
    signature_verified=models.BooleanField(default=False)
    aes_verified=models.BooleanField(default=False)
    final_status=models.CharField(max_length=12)
    reason=models.CharField(max_length=255,blank=True)
    verification_time=models.DateTimeField(auto_now_add=True)
