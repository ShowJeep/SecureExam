from django import forms
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from .models import Profile

class RegisterForm(forms.Form):
    full_name = forms.CharField(max_length=160)
    username = forms.CharField(max_length=150)
    email = forms.EmailField()
    role = forms.ChoiceField(choices=Profile.ROLE_CHOICES)
    password = forms.CharField(widget=forms.PasswordInput)
    confirm_password = forms.CharField(widget=forms.PasswordInput)
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs.update({"class": "form-control" if not isinstance(field.widget, forms.Select) else "form-select"})
    def clean_username(self):
        v=self.cleaned_data["username"]
        if User.objects.filter(username=v).exists(): raise forms.ValidationError("Username already exists.")
        return v
    def clean(self):
        data=super().clean()
        if data.get("password") and data.get("confirm_password") and data["password"] != data["confirm_password"]:
            self.add_error("confirm_password","Passwords do not match.")
        if data.get("password"): validate_password(data["password"])
        return data
