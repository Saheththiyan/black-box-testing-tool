import json
import re
from base64 import b64encode

from django.contrib.auth.models import User
from django.core.exceptions import ValidationError
from django.core.management import CommandError, call_command
from django.test import RequestFactory, TestCase
from django.urls import reverse
from django.views.defaults import server_error

from ktscan.db import Database
from ktscan.issues import make
from ktscan.report import to_json

from .models import Issue, Report, Token

NASTY = "<script>alert(1)</script>"
PNG = b"\x89PNG\r\n\x1a\nnot really a picture"
PASSWORD = "correct horse battery"


def exported(url="https://a.example/"):
    """What the desktop app writes for a scan with three issues, one of them with a screenshot."""
    db = Database(":memory:")
    scan = db.new_scan(url)
    for finding in (make("exposed-git", url + NASTY, NASTY, "test", param=NASTY), make("banner", url, "Server: x", "test"),
                    make("robots", url, "/admin", "test")):
        db.add_finding(scan, finding)
    db.add_technology(scan, NASTY, "1.0", "", "test")
    db.add_page(scan, url + NASTY)
    db.set_status(scan, "done")
    db.set_coverage(scan, {"login": False, "checks": {NASTY: "Done"}, "gaps": [NASTY], "skipped": {}, "forms": [],
                          "tools": [{"tool": "test", "text": NASTY, "command": NASTY, "gaps": [NASTY]}]})
    found = db.findings(scan)
    return json.loads(to_json(db.scan(scan), found, db.technologies(scan), db.pages(scan), {found[0]["id"]: PNG}))


class HubTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.ann = User.objects.create_user("ann", password=PASSWORD)
        cls.bob = User.objects.create_user("bob", password=PASSWORD)
        cls.admin = User.objects.create_user("boss", password=PASSWORD, is_staff=True)
        cls.report = Report.load(cls.ann, exported(), ["Client", "items"])
        cls.git = cls.report.issues.get(kind="exposed-git")

    def pages_of_the_report(self):
        report, issue = [self.report.pk], [self.git.pk]
        return [("get", reverse("report", args=report)), ("get", reverse("export", args=[*report, "html"])),
                ("get", reverse("export", args=[*report, "json"])), ("get", reverse("screenshot", args=issue)),
                ("post", reverse("review", args=issue)), ("post", reverse("delete-report", args=report))]

    def test_every_page_needs_a_login(self):
        others = [("get", reverse(name)) for name in ("dashboard", "reports", "account", "people")]
        others += [("post", reverse("add-token")), ("post", reverse("revoke-token", args=[1])),
                   ("post", reverse("change-person", args=[1])), ("get", reverse("set-password", args=[1]))]
        for method, url in self.pages_of_the_report() + others:
            response = getattr(self.client, method)(url)
            self.assertRedirects(response, f"/login/?next={url}", msg_prefix=url)

    def test_members_cannot_reach_the_reports_of_others(self):
        self.client.force_login(self.bob)
        for method, url in self.pages_of_the_report():
            response = getattr(self.client, method)(url, {"state": "fixed"})
            self.assertEqual(response.status_code, 404, url)
            self.assertNotContains(response, "a.example", status_code=404)
        self.git.refresh_from_db()
        self.assertEqual(self.git.state, "open")
        for name in ("dashboard", "reports"):
            self.assertNotContains(self.client.get(reverse(name)), "a.example")
        self.assertNotContains(self.client.get("/reports/?q=git"), "a.example")

    def test_owner_and_administrator_can(self):
        for user in (self.ann, self.admin):  # the last of these pages deletes the report
            self.client.force_login(user)
            for method, url in self.pages_of_the_report()[:-1]:
                self.assertIn(getattr(self.client, method)(url, {"state": "open"}).status_code, (200, 302), url)
        self.client.post(self.pages_of_the_report()[-1][1])
        self.assertFalse(Report.objects.exists() or Issue.objects.exists())

    def test_only_administrators_manage_accounts(self):
        self.client.force_login(self.ann)
        for url in (reverse("people"), reverse("change-person", args=[self.ann.pk]),
                    reverse("set-password", args=[self.admin.pk])):
            self.assertEqual(self.client.post(url, {"change": "admin"}).status_code, 404)
        self.ann.refresh_from_db()
        self.assertFalse(self.ann.is_staff)

    def test_text_from_a_scanned_site_is_harmless(self):
        self.client.force_login(self.admin)
        for url in (reverse("report", args=[self.report.pk]), "/reports/", "/", f"/reports/?q={NASTY}"):
            response = self.client.get(url)
            self.assertNotContains(response, "<script")
            self.assertIn("default-src 'none'", response["Content-Security-Policy"])
            self.assertEqual(response["Cache-Control"], "no-store")
        page = self.client.get(reverse("export", args=[self.report.pk, "html"]))
        self.assertNotContains(page, "<script")
        self.assertTrue(page["Content-Disposition"].startswith("attachment"))
        image = self.client.get(reverse("screenshot", args=[self.git.pk]))
        self.assertEqual((image.content, image["Content-Type"], image["X-Content-Type-Options"]),
                         (PNG, "image/png", "nosniff"))

    def test_missing_pages_say_nothing(self):
        def text(url):
            response = self.client.get(url)
            self.assertEqual(response.status_code, 404)
            return re.sub('value="[^"]+"', "", response.content.decode())  # the form token
        self.assertIn("Page not found", text("/nothing/"))
        self.client.force_login(self.bob)
        lost = text("/nothing/")
        for url in (f"/reports/{self.report.pk}/", "/reports/999/", "/people/"):
            self.assertEqual(re.sub(' aria-current="page"', "", text(url)), lost, url)
        strict = self.client_class(enforce_csrf_checks=True).post("/login/")
        self.assertContains(strict, "This form has expired", status_code=403)
        self.assertNotContains(strict, "Django", status_code=403)
        self.assertIn("Something went wrong", server_error(RequestFactory().get("/")).content.decode())

    def test_dashboard_counts_only_the_latest_finished_scan(self):
        def scan(started, status="done", kinds=("exposed-git", "banner", "robots"), owner=self.ann):
            data = exported() | {"started": started, "status": status}
            data["issues"] = [issue for issue in data["issues"] if issue["kind"] in kinds]
            return Report.load(owner, data)
        Report.objects.all().delete()
        first = scan("2026-01-01 10:00:00")
        self.client.force_login(self.ann)
        site, = self.client.get("/").context["sites"]
        self.assertEqual((site, site.urgent, site.compared, site.new), (first, True, False, 0))
        second = scan("2026-02-01 10:00:00", kinds=["robots"])
        scan("2026-03-01 10:00:00", "failed", [])
        site, = self.client.get("/").context["sites"]
        self.assertEqual((site, site.urgent, site.new, site.gone), (second, False, 0, 2))
        third = scan("2026-04-01 10:00:00", kinds=["exposed-git"])
        page = self.client.get("/")
        self.assertEqual([(r, r.new, r.gone) for r in page.context["urgent"]], [(third, 1, 1)])
        self.assertContains(page, "1 not found again")
        other = scan("2026-01-01 10:00:00", "stopped", [], self.bob)
        self.client.force_login(self.admin)
        page = self.client.get("/")
        self.assertEqual((page.context["urgent"], page.context["others"]), ([third], [other]))
        first_folder = self.client.get("/reports/").context["top"].folders[0]
        self.assertEqual([r.started[5:7] for r in first_folder.reports], ["04", "03", "02", "01"])  # newest first
        self.assertContains(page, "Stopped early")

    def test_folders_and_search(self):
        Report.load(self.bob, exported("https://b.example/"))
        self.client.force_login(self.admin)
        top = self.client.get("/reports/").context["top"]
        self.assertEqual([folder.name for folder in top.folders], ["ann", "bob"])
        self.assertEqual(top.folders[0].folders[0].folders[0].reports, [self.report])
        for wanted, total in (("B.EXAMPLE", 1), ("client", 1), ("bob", 1), ("git repository", 2), ("nothing", 0)):
            self.assertEqual(self.client.get("/reports/", {"q": wanted}).context["total"], total, wanted)
        self.client.force_login(self.ann)
        self.assertEqual([folder.name for folder in self.client.get("/reports/").context["top"].folders], ["Client"])

    def test_review_is_kept_and_exported(self):
        self.client.force_login(self.ann)
        page, banner = reverse("report", args=[self.report.pk]), self.report.issues.get(kind="banner")
        response = self.client.post(reverse("review", args=[self.git.pk]), {"state": "accepted", "note": f"Agreed {NASTY}"})
        self.assertRedirects(response, f"{page}?open={self.git.pk}#issue-{self.git.pk}")
        self.assertContains(self.client.get(response.url), "<details class=\"card issue\" id=\"issue-%d\" open>" % self.git.pk)
        self.client.post(reverse("review", args=[banner.pk]), {"state": "false-positive", "note": ""})
        self.client.post(reverse("review", args=[banner.pk]), {"state": "nonsense", "note": "x"})
        self.assertEqual({i.kind for i in self.client.get(page).context["issues"]}, {"exposed-git", "robots"})
        self.assertEqual([i.kind for i in self.client.get(page + "?state=false-positive").context["issues"]], ["banner"])
        self.assertEqual(self.client.get(page + "?state=nonsense").status_code, 404)
        html = self.client.get(reverse("export", args=[self.report.pk, "html"])).content.decode()
        self.assertIn("Accepted risk<br>Agreed &lt;script&gt;", html)
        self.assertIn("1 issue(s) judged to be false positives", html)
        self.assertNotIn("Response header reveals", html)
        data = self.client.get(reverse("export", args=[self.report.pk, "json"])).json()
        self.assertEqual({i["kind"]: i["state"] for i in data["issues"]},
                         {"exposed-git": "accepted", "banner": "false-positive", "robots": "open"})
        original = exported()
        self.assertEqual({k: v for k, v in data.items() if k not in ("issues", "started")},
                         {k: v for k, v in original.items() if k not in ("issues", "started")})
        self.assertEqual(data["issues"][0]["screenshot"], b64encode(PNG).decode())
        self.assertFalse(self.client.get("/").context["urgent"])  # accepted, so no longer open

    def test_bad_reports_are_refused(self):
        def broken(**issue):
            data = exported()
            data["issues"][0] |= issue
            return data
        for data in ({}, {**exported(), "status": "odd"}, broken(severity="Huge"), broken(score="high"),
                     broken(screenshot=b64encode(b"<svg>").decode()), broken(screenshot="?")):
            with self.assertRaises((KeyError, ValueError, ValidationError)):
                Report.load(self.ann, data)
        self.assertEqual(Report.objects.count(), 1)
        with self.assertRaises(CommandError):
            call_command("load_report", "nobody", "x.json")

    def test_accounts(self):
        self.client.force_login(self.admin)
        new = {"username": "carol", "password1": PASSWORD, "password2": PASSWORD}
        self.client.post(reverse("people"), new | {"password1": "short", "password2": "short", "username": "dave"})
        self.assertFalse(User.objects.filter(username="dave").exists())
        self.client.post(reverse("people"), new)
        carol = User.objects.get(username="carol")
        self.assertFalse(carol.is_staff or carol.is_superuser)
        other = self.client_class()
        self.assertRedirects(other.post("/login/", {"username": "carol", "password": PASSWORD}), "/")
        self.client.post(reverse("change-person", args=[carol.pk]), {"change": "disable"})
        self.assertRedirects(other.get("/"), "/login/?next=/")  # at once, not at the next login
        self.assertEqual(other.post("/login/", {"username": "carol", "password": PASSWORD}).status_code, 200)
        self.client.post(reverse("change-person", args=[self.admin.pk]), {"change": "member"})
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.is_staff)
        self.client.post(reverse("set-password", args=[self.bob.pk]), {"new_password1": PASSWORD + "2",
                                                                       "new_password2": PASSWORD + "2"})
        self.bob.refresh_from_db()
        self.assertTrue(self.bob.check_password(PASSWORD + "2"))

    def test_password_and_tokens(self):
        self.client.force_login(self.ann)
        self.client.post("/account/", {"old_password": PASSWORD, "new_password1": PASSWORD + "2",
                                       "new_password2": PASSWORD + "2"})
        self.assertContains(self.client.get("/account/"), "was changed")  # and still logged in here
        page = self.client.post(reverse("add-token"), {"name": "laptop"})
        secret = page.context["secret"]
        self.assertIn("script-src 'self'", page["Content-Security-Policy"])  # for the copy button, and only here
        self.assertNotIn("script-src", self.client.get("/account/")["Content-Security-Policy"])
        self.assertNotContains(page, "autofocus")  # it would scroll the token out of sight
        token = Token.objects.get()
        self.assertEqual((token.owner, token.digest), (self.ann, Token.hash(secret)))
        self.assertNotIn(secret, repr(vars(token)))
        self.assertNotContains(self.client.get("/account/"), secret)
        self.client.force_login(self.bob)
        self.assertEqual(self.client.post(reverse("revoke-token", args=[token.pk])).status_code, 404)
        self.ann.refresh_from_db()  # the new password
        self.client.force_login(self.ann)
        self.client.post(reverse("revoke-token", args=[token.pk]))
        self.assertFalse(Token.objects.exists())
