from django import forms
from django.contrib.auth.models import User
from accounts.models import Profile

class PaperUploadForm(forms.Form):
    title=forms.CharField(max_length=200)
    controller=forms.ModelChoiceField(queryset=User.objects.none())
    file=forms.FileField()
    def __init__(self,*args,teacher=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.fields["controller"].queryset=User.objects.filter(profile__role="CONTROLLER").order_by("username")
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        for field in self.fields.values(): field.widget.attrs.update({"class":"form-control" if not isinstance(field.widget,forms.Select) else "form-select"})
    def clean_file(self):
        f=self.cleaned_data["file"]
        if f.size>10*1024*1024: raise forms.ValidationError("Maximum upload size is 10 MB.")
        name=f.name.lower()
        if not (name.endswith(".pdf") or name.endswith(".docx")): raise forms.ValidationError("Only PDF and DOCX files are accepted.")
        return f
