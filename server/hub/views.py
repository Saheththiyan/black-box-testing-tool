import json
from dataclasses import dataclass, field
from functools import wraps

from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm, SetPasswordForm
from django.contrib.auth.models import User
from django.db.models import Count, Max, Q
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import urlencode
from django.utils.safestring import mark_safe
from django.views.decorators.http import require_POST

from ktscan import report as shared
from ktscan.scoring import SEVERITIES, severity_for

from .forms import IssueForm, PersonForm, TokenForm
from .middleware import POLICY
from .models import ISSUE_FIELDS, UNFINISHED, Issue, Report, Token

State = Issue.State
REAL = ~Q(issues__state=State.FALSE_POSITIVE)


def _issues(user):
    return Issue.objects.filter(report__in=Report.visible_to(user))


def _listed(user):
    """Reports with what a list shows about each."""
    found = Report.visible_to(user).select_related("owner").defer("coverage", "technologies", "pages").annotate(
        open=Count("issues", filter=Q(issues__state=State.OPEN)), top=Max("issues__score", filter=REAL)).order_by(
        *Report._meta.ordering)  # counting drops the usual order
    for report in found:
        report.severity = severity_for(report.top or 0)
    return found


# Reports

def dashboard(request):
    """Each site once, as its latest finished scan found it, so that older reports do not count. The same address scanned
    by two people is two sites, because one of them may have seen less, for example without a login."""
    scans = {}
    for report in Report.visible_to(request.user).select_related("owner").only("url", "started", "status", "owner__username"):
        scans.setdefault((report.owner_id, report.url), []).append(report)
    # The latest scan and the one before it. A scan that did not finish is used only if there is no other.
    sites = [[r for r in found if r.status not in UNFINISHED][:2] or found[:1] for found in scans.values()]
    issues = {report.pk: {} for pair in sites for report in pair}
    for pk, severity, state, *place in Issue.objects.filter(report__in=issues).values_list(
            "report", "severity", "state", "kind", "url", "param"):
        issues[pk][tuple(place)] = severity, state
    for latest, *before in sites:
        now, old = issues[latest.pk], issues[before[0].pk] if before else {}
        is_open = [severity for severity, state in now.values() if state == State.OPEN]
        latest.counts = [(severity, is_open.count(severity)) for severity in SEVERITIES]
        latest.urgent = "Critical" in is_open or "High" in is_open
        latest.compared = bool(before)
        latest.new = sum(place not in old and state == State.OPEN for place, (_, state) in now.items()) if before else 0
        latest.gone = sum(place not in now and state != State.FALSE_POSITIVE for place, (_, state) in old.items())
    latest = sorted((pair[0] for pair in sites), key=lambda r: [count for _, count in r.counts], reverse=True)
    return render(request, "hub/dashboard.html", {
        "sites": latest, "urgent": [r for r in latest if r.urgent], "others": [r for r in latest if not r.urgent],
        "new": sum(r.new for r in latest), "severities": SEVERITIES})


@dataclass
class Folder:
    name: str = ""
    inside: dict = field(default_factory=dict)
    reports: list = field(default_factory=list)

    @property
    def folders(self):
        return list(self.inside.values())

    @property
    def total(self):
        return len(self.reports) + sum(folder.total for folder in self.folders)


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
        issue.opened = str(issue.pk) == request.GET.get("open")
    return render(request, "hub/report.html", {
        "report": found, "issues": shown, "filters": filters, "state": state, "states": State.choices,
        "counts": [(severity, shared.count([vars(i) for i in shown], severity)) for severity in SEVERITIES],
        "coverage": mark_safe(shared.coverage_html({"coverage": json.dumps(found.coverage) if found.coverage else ""})),
        "tools": mark_safe(shared.tools_html({"coverage": json.dumps(found.coverage) if found.coverage else ""},
                                             [vars(i) for i in issues if i.state != State.FALSE_POSITIVE])),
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
    query = ({"state": state} if state in State.values else {}) | {"open": issue.pk}
    return redirect(f"{reverse('report', args=[issue.report_id])}?{urlencode(query)}#issue-{issue.pk}")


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
    response = _account(request, secret=Token.issue(request.user, form.cleaned_data["name"]))
    # For the copy button. Never do this on a page with text from a scanned site.
    response["Content-Security-Policy"] = POLICY + "; script-src 'self'"
    return response


@require_POST
def revoke_token(request, pk):
    get_object_or_404(request.user.tokens, pk=pk).delete()
    messages.success(request, "The token was revoked and no longer works.")
    return redirect("account")


def admins_only(view):
    @wraps(view)
    def check(request, *args, **kwargs):
        if not request.user.is_staff:
            raise Http404  # says no more than for a page that does not exist
        return view(request, *args, **kwargs)
    return check


@admins_only
def people(request):
    form = PersonForm(request.POST or None)
    form.fields["username"].widget.attrs.pop("autofocus", None)  # it would scroll past the message at the top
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
