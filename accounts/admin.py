from django.contrib import admin
from .models import Profile, RSAKey, ElGamalKey
admin.site.register(Profile)
admin.site.register(RSAKey)
admin.site.register(ElGamalKey)
