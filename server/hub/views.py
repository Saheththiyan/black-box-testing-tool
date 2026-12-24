import json
from dataclasses import dataclass, field
from functools import wraps

from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm, SetPasswordForm
from django.contrib.auth.models import User
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Max, Q
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.safestring import mark_safe
from django.views.decorators.http import require_POST

from ktscan import report as shared
from ktscan.scoring import SEVERITIES, severity_for

from .forms import IssueForm, PersonForm, TokenForm
from .models import ISSUE_FIELDS, Issue, Report, Token

State = Issue.State
REAL = ~Q(issues__state=State.FALSE_POSITIVE)


def _issues(user):
    return Issue.objects.filter(report__in=Report.visible_to(user))


def _listed(user):
    """Reports with what a list shows about each."""
    found = Report.visible_to(user).select_related("owner").defer("coverage", "technologies", "pages").annotate(
        open=Count("issues", filter=Q(issues__state=State.OPEN)), top=Max("issues__score", filter=REAL))
    for report in found:
        report.severity = severity_for(report.top or 0)
    return found


# Reports

def dashboard(request):
    counts = dict(_issues(request.user).filter(state=State.OPEN).order_by().values_list("severity").annotate(Count("pk")))
    found = _listed(request.user)
    return render(request, "hub/dashboard.html", {
        "counts": [(severity, counts.get(severity, 0)) for severity in SEVERITIES], "total": len(found),
        "recent": found[:8]})


@dataclass
class Folder:
    name: str = ""
    inside: dict = field(default_factory=dict)
    reports: list = field(default_factory=list)

    @property
    def folders(self):
        return list(self.inside.values())


def reports(request):
    """The folders as each person has them on the desktop. Administrators see them grouped by person."""
    def path(report):
        return ([report.owner.username] if request.user.is_staff else []) + report.folder

    wanted, found = request.GET.get("q", "").strip(), _listed(request.user)
    if wanted:
        titled = set(_issues(request.user).filter(title__icontains=wanted).values_list("report", flat=True))
        found = [report for report in found if report.pk in titled
                 or any(wanted.casefold() in text.casefold() for text in [report.url, *path(report)])]
    top = Folder()
    for report in sorted(found, key=lambda report: [name.casefold() for name in path(report)]):
        place = top
        for name in path(report):
            place = place.inside.setdefault(name, Folder(name))
        place.reports.append(report)
    return render(request, "hub/reports.html", {"top": top, "wanted": wanted, "total": len(found)})


def report(request, pk):
    found = get_object_or_404(Report.visible_to(request.user).select_related("owner"), pk=pk)
    issues = list(found.issues.defer("screenshot").annotate(pictured=Q(screenshot__isnull=False)))
    state = request.GET.get("state", "")
    if state not in ("", *State.values):
        raise Http404
    filters = [("", "All but false positives", sum(i.state != State.FALSE_POSITIVE for i in issues))]
    filters += [(value, label, sum(i.state == value for i in issues)) for value, label in State.choices]
    shown = [i for i in issues if (i.state == state if state else i.state != State.FALSE_POSITIVE)]
    for issue in shown:  # these functions escape everything that came from the scanned site
        issue.evidence_html = mark_safe(shared.evidence_html({"kind": issue.kind, "evidence": issue.evidence}))
    return render(request, "hub/report.html", {
        "report": found, "issues": shown, "filters": filters, "state": state, "states": State.choices,
        "counts": [(severity, sum(i.severity == severity for i in shown)) for severity in SEVERITIES],
        "coverage": mark_safe(shared.coverage_html({"coverage": json.dumps(found.coverage) if found.coverage else ""})),
        "pages": mark_safe(shared.pages_html(found.pages))})


@require_POST
def delete_report(request, pk):
    found = get_object_or_404(Report.visible_to(request.user), pk=pk)
    found.delete()
    messages.success(request, f"The report on {found.url} was deleted.")
    return redirect("reports")


def export(request, pk, kind):
    """The same files as the desktop app writes, with the status and notes. False positives stay out of the HTML."""
    found = get_object_or_404(Report.visible_to(request.user), pk=pk)
    issues = list(found.issues.values("id", *ISSUE_FIELDS, "state", "note"))
    images = dict(found.issues.filter(screenshot__isnull=False).values_list("pk", "screenshot"))
    scan = {"url": found.url, "authorised_at": found.started, "status": found.status,
            "coverage": json.dumps(found.coverage) if found.coverage else ""}
    if kind == "json":
        text = shared.to_json(scan, issues, found.technologies, found.pages, images)
    elif kind == "html":
        real = [i | {"state": State(i["state"]).label} for i in issues if i["state"] != State.FALSE_POSITIVE]
        text = shared.to_html(scan, real, found.technologies, found.pages, images, len(issues) - len(real))
    else:
        raise Http404
    return HttpResponse(text, content_type={"json": "application/json", "html": "text/html; charset=utf-8"}[kind],
                        headers={"Content-Disposition": f'attachment; filename="security-report-{found.pk}.{kind}"'})


@require_POST
def review(request, pk):
    issue = get_object_or_404(_issues(request.user).defer("screenshot"), pk=pk)
    form = IssueForm(request.POST, instance=issue)
    if form.is_valid():
        form.save()
        messages.success(request, f"Saved. “{issue.title}” is marked: {issue.get_state_display()}.")
    else:
        messages.error(request, "Not saved. " + " ".join(text for texts in form.errors.values() for text in texts))
    state = request.POST.get("showing", "")
    return redirect(reverse("report", args=[issue.report_id]) + (f"?state={state}" if state in State.values else "")
                    + f"#issue-{issue.pk}")


def screenshot(request, pk):
    image = get_object_or_404(_issues(request.user).filter(screenshot__isnull=False), pk=pk).screenshot
    return HttpResponse(image, content_type="image/png")


# Accounts

def _account(request, **context):
    context = {"password": PasswordChangeForm(request.user), "token": TokenForm(),
               "tokens": request.user.tokens.all()} | context
    # It would scroll past a new token, which is shown only once.
    context["password"].fields["old_password"].widget.attrs.pop("autofocus", None)
    return render(request, "hub/account.html", context)


def account(request):
    if request.method != "POST":
        return _account(request)
    form = PasswordChangeForm(request.user, request.POST)
    if not form.is_valid():
        return _account(request, password=form)
    update_session_auth_hash(request, form.save())  # logs out everywhere but here
    messages.success(request, "Your password was changed.")
    return redirect("account")


@require_POST
def add_token(request):
    form = TokenForm(request.POST)
    if not form.is_valid():
        return _account(request, token=form)
    return _account(request, secret=Token.issue(request.user, form.cleaned_data["name"]))


@require_POST
def revoke_token(request, pk):
    get_object_or_404(request.user.tokens, pk=pk).delete()
    messages.success(request, "The token was revoked and no longer works.")
    return redirect("account")


def admins_only(view):
    @wraps(view)
    def check(request, *args, **kwargs):
        if not request.user.is_staff:
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return check


@admins_only
def people(request):
    form = PersonForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        messages.success(request, f"{form.save().username} can now log in. Give them the password over a safe channel, "
                                  "and ask them to change it.")
        return redirect("people")
    return render(request, "hub/people.html", {
        "form": form, "people": User.objects.annotate(total=Count("reports")).order_by("username")})


CHANGES = {"disable": {"is_active": False}, "enable": {"is_active": True},
           "admin": {"is_staff": True}, "member": {"is_staff": False}}


@admins_only
@require_POST
def change_person(request, pk):
    person, change = get_object_or_404(User, pk=pk), CHANGES.get(request.POST.get("change"))
    if not change:
        raise Http404
    if person == request.user:  # so that at least one administrator always remains
        messages.error(request, "You cannot change your own account here. Ask another administrator.")
    else:
        User.objects.filter(pk=pk).update(**change)
        messages.success(request, f"{person.username} was updated.")
    return redirect("people")


@admins_only
def set_password(request, pk):
    person = get_object_or_404(User, pk=pk)
    form = SetPasswordForm(person, request.POST or None)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, f"{person.username} has a new password and was logged out everywhere.")
        return redirect("people")
    return render(request, "hub/set_password.html", {"form": form, "person": person})
