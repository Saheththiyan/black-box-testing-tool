"""Reports and who may see them."""
import hashlib
import secrets
from base64 import b64decode

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models, transaction

from ktscan.db import CONFIDENCE, STATUS
from ktscan.scoring import SEVERITIES

# What the desktop app exports for each issue. Everything but the screenshot, which is large.
ISSUE_FIELDS = ("kind", "title", "category", "url", "param", "evidence", "confidence", "cwe", "fix", "vector", "score",
                "severity", "source")
UNFINISHED = ("running", "stopped", "failed")  # these scans may have missed issues


class Report(models.Model):
    # Accounts are disabled, never deleted, so that nobody's reports disappear with them.
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, models.PROTECT, related_name="reports")
    folder = models.JSONField(default=list, blank=True)  # folder names from the top down, as on the desktop
    url = models.TextField()
    started = models.CharField(max_length=40)  # as the desktop app wrote it, in that computer's own time
    status = models.CharField(max_length=20, blank=True, choices=list(STATUS.items()))
    coverage = models.JSONField(null=True, blank=True)
    technologies = models.JSONField(default=list, blank=True)
    pages = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started", "-id"]

    @property
    def unfinished(self):
        return self.status in UNFINISHED

    @classmethod
    def visible_to(cls, user):
        """The only way pages may look up reports: administrators see all of them, members their own."""
        return cls.objects.all() if user.is_staff else cls.objects.filter(owner=user)

    @classmethod
    def load(cls, owner, data, folder=()):
        """Save a report from the desktop app's JSON export. Raises KeyError, TypeError, ValueError or ValidationError
        if it is not one."""
        report = cls(owner=owner, folder=list(folder), url=data["target"], started=data["started"],
                     status=data["status"], coverage=data["coverage"], technologies=data["technologies"],
                     pages=data["pages"])
        report.full_clean()
        issues = []
        for item in data["issues"]:
            image = b64decode(item.get("screenshot", ""), validate=True)
            if image and not image.startswith(b"\x89PNG\r\n\x1a\n"):
                raise ValidationError("A screenshot is not a PNG image.")
            issue = Issue(report=report, screenshot=image or None, **{name: item[name] for name in ISSUE_FIELDS})
            issue.full_clean(exclude=["report"])
            issues.append(issue)
        with transaction.atomic():
            report.save()
            Issue.objects.bulk_create(issues, batch_size=50)
        return report


class Issue(models.Model):
    class State(models.TextChoices):
        OPEN = "open", "Open"
        FIXED = "fixed", "Fixed"
        ACCEPTED = "accepted", "Accepted risk"
        FALSE_POSITIVE = "false-positive", "False positive"

    report = models.ForeignKey(Report, models.CASCADE, related_name="issues")
    kind, title, category = models.TextField(), models.TextField(), models.TextField()
    url, param, evidence = models.TextField(), models.TextField(blank=True), models.TextField(blank=True)
    confidence = models.TextField(choices=[(name, name) for name in CONFIDENCE])
    cwe, fix, vector = models.TextField(blank=True), models.TextField(blank=True), models.TextField(blank=True)
    score = models.FloatField()
    severity = models.TextField(choices=[(name, name) for name in SEVERITIES])
    source = models.TextField()
    screenshot = models.BinaryField(null=True, blank=True)
    # Written here, not on the desktop.
    state = models.CharField("status", max_length=20, choices=State.choices, default=State.OPEN)
    note = models.TextField("notes", blank=True, max_length=10_000)

    class Meta:
        ordering = ["-score", "title", "url"]


class Token(models.Model):
    """Lets one person's desktop app upload reports. Only its hash is kept, so a stolen database gives no access."""
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, models.CASCADE, related_name="tokens")
    name = models.CharField(max_length=60)
    digest = models.CharField(max_length=64, unique=True)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created"]

    @classmethod
    def issue(cls, owner, name):
        """Return the token itself, which cannot be shown again."""
        secret = "ktscan_" + secrets.token_urlsafe(32)
        cls.objects.create(owner=owner, name=name, digest=cls.hash(secret))
        return secret

    @staticmethod
    def hash(secret):
        return hashlib.sha256(secret.encode()).hexdigest()
