# INF601 - Advanced Programming in Python
# Chase Coble
# Mini Project 6

from django import forms

from threatintel.models import Asset, Watch


class WatchNoteForm(forms.ModelForm):
    # Only the note is editable; user and vulnerability never come from the form
    class Meta:
        model = Watch
        fields = ["note"]


class AssetForm(forms.ModelForm):
    # user is never a form field; the view sets it from request.user
    class Meta:
        model = Asset
        fields = ["vendor_project", "product"]
