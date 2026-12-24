from django import template
from django.utils.html import format_html
from django.utils.safestring import mark_safe

from ktscan.report import badge as shared_badge

register = template.Library()

# The first two are the desktop app's, from ktscan/ui/theme.py, which needs Qt.
ICONS = {
    "dashboard": '<path d="M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-3H4zM14 7h6V4h-6z"/>',
    "account": '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
    "reports": '<path d="M6 3.500h8l4 4v13H6zM14 3.500v4h4M9 12h6M9 16h6"/>',
    "people": '<circle cx="9" cy="8" r="3.500"/><path d="M2.500 20c0-3.600 2.900-6 6.500-6s6.500 2.400 6.500 6M16 4.800a3.500 3.500 0 0 1 0 6.400'
              'M18 14.500c2.200.8 3.500 2.800 3.500 5.500"/>',
    "folder": '<path d="M3.500 6h6l2 2.500h9V19h-17z"/>',
    "logout": '<path d="M10 4H5v16h5M15 8l4 4-4 4M19 12H9"/>',
}


@register.simple_tag
def badge(severity, text=""):
    return mark_safe(shared_badge(severity, str(text or severity)))


@register.simple_tag
def icon(name):
    return format_html('<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">{}</svg>', mark_safe(ICONS[name]))
