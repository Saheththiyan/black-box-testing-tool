from django import forms
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User

from .models import Issue, Token


class IssueForm(forms.ModelForm):
    class Meta:
        model = Issue
        fields = ["state", "note"]


class TokenForm(forms.ModelForm):
    class Meta:
        model = Token
        fields = ["name"]
        labels = {"name": "Name of the computer"}


class PersonForm(UserCreationForm):
    class Meta(UserCreationForm.Meta):
        model = User
        fields = ["username", "is_staff"]
        labels = {"is_staff": "Administrator"}
        help_texts = {"username": "Letters, digits and @ . + - _ only.",
                      "is_staff": "Sees, edits and deletes everyone's reports, and manages accounts."}
