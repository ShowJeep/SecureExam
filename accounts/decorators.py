from django.contrib.auth.decorators import user_passes_test
from django.core.exceptions import PermissionDenied

def role_required(*roles):
    def check(user):
        return user.is_authenticated and hasattr(user, "profile") and user.profile.role in roles
    return user_passes_test(check, login_url="login")
