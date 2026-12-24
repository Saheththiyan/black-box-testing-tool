from django import template
from django.utils.safestring import mark_safe

from ktscan.report import badge as shared_badge

register = template.Library()


@register.simple_tag
def badge(severity, text=""):
    return mark_safe(shared_badge(severity, str(text or severity)))
