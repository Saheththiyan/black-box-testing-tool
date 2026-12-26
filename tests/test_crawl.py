import http.server
import json

import pytest

from ktscan.checks import CHECKS, Context, each_page
from ktscan.checks.content import page_content
from ktscan.checks.crawl import LIMIT, NEEDS_LOGIN, REPEATS, RISK, in_description
from ktscan.net import Client, Session, parse_target
from test_core import serve  # noqa: F401


class Site(http.server.BaseHTTPRequestHandler):
    seen = []
    PAGES = {
        "/": """<a href="/about#team">About</a> <a href="/about">Again</a> <a href="blog/">Blog</a>
                <a href="/logout">x</a> <a href="/end">Log out</a> <a href="/item?action=delete&id=1">x</a>
                <a href="/file.pdf">PDF</a> <a href="http://elsewhere.example/">Out</a> <a href="/broken">x</a>
                <a href="mailto:a@b.c">Mail</a> <a href="http://[bad">x</a> <a href="/old">Old</a>""",
        "/about": "<form action='/login'><input type=password></form><a href='/'>Home</a>",
        "/blog/": "".join(f"<a href='/calendar?day={n}'>d</a>" for n in range(20))
                  + "".join(f"<a href='/index?show={n}'>d</a>" for n in range(6))
                  + "<a href='/deleteUser?id=1'>x</a><script src='/app.js'></script>"
                  + "<script>go('/transfer'); go('/from-inline')</script>",
        "/from-inline": "Only a script mentions this one", "/view.jsp": "Read from a script file",
        "/shell": "calendar",
        "/catalogout": "Not a logout link", "/hidden": "Only in the sitemap",
        "/sitemap.xml": "<loc>http://{host}/hidden</loc><loc>http://{host}/catalogout</loc><loc>http://x.example/</loc>",
    }

    def do_GET(self):
        Site.seen.append(self.path)
        path = self.path.partition("?")[0]
        if path == "/old":
            self.send_response(302)
            self.send_header("Location", "/about")
            return self.end_headers()
        body = "calendar" if path == "/calendar" else self.PAGES.get(path)
        if path == "/index":  # every value shows a different page
            letter = "abcdef"[int(self.path[-1])]
            body = " ".join(letter * n for n in range(3, 9))
        if path == "/app.js":
            body = """get("/view.jsp?a=1"); x="//cdn.example/a"; y='/api/users/' + id; z="/shell"; add("/addToCart")"""
        self.send_response(403 if path == "/api/users/" else 200 if body else 404)
        self.send_header("Content-Type", "text/javascript" if path == "/app.js" else "text/html")
        self.end_headers()
        self.wfile.write((body or "missing").replace("{host}", self.headers["Host"]).encode())

    def log_message(self, *args):
        pass


def context(url, max_pages, found=None, log=None):
    return Context(Client(parse_target(url), rate=1000), (found if found is not None else []).append,
                   (log if log is not None else []).append, max_pages=max_pages)


def test_crawl_stays_safe_and_in_scope(serve):
    Site.seen.clear()
    url, log = serve(Site), []
    ctx = context(url, 50, log=log)
    paths = [page.url.removeprefix(url) for page in ctx.pages]
    assert sorted(paths) == sorted(["", "about", "blog/", "hidden", "catalogout"]
                                   + [f"calendar?day={n}" for n in range(4)]
                                   + [f"index?show={n}" for n in range(6)] + ["from-inline", "view.jsp?a=1"])
    assert paths.index("index?show=0") < paths.index("calendar?day=1") < paths.index("from-inline")
    assert not [p for p in Site.seen if "logout" in p and "cata" not in p or "delete" in p
                or p in ("/end", "/file.pdf", "/transfer", "/addToCart")]
    assert Site.seen.count("/about") <= 2  # once directly, once through the /old redirect
    assert Site.seen.count("/app.js") == 1 and ctx.scripts and Site.seen.count("/app.js") == 1
    assert "Skipped 6 links that could log out or change data." in log
    skipped = {reason: entry["count"] for reason, entry in ctx.skipped.items()}
    assert skipped == {RISK: 6, REPEATS: 16, NEEDS_LOGIN: 2}
    assert ctx.forms == {url + "login"}


def test_problem_on_some_pages_lists_them():
    found, pages = [], [Page(f"https://a.example/{n}", "x" * n) for n in range(3)]
    ctx = context("https://a.example/", 1, found)
    ctx.pages = pages
    each_page(lambda page: [("banner", "seen", "")] if page.text else [])(ctx)
    assert "2 of 3 pages" in found[0].evidence and "https://a.example/2" in found[0].evidence


def test_page_limit(serve):
    url, log = serve(Site), []
    assert len(context(url, 3, log=log).pages) == 3 and any("limit of 3" in line for line in log)
    ctx = context(url, 3)
    assert ctx.pages and ctx.skipped[LIMIT]["count"] > 3
    Site.seen.clear()
    assert len(context(url, 1).pages) == 1 and Site.seen == ["/"]


def test_repeats_become_one_issue(serve):
    found = []
    ctx = context(serve(Site), 50, found)
    for _, check in CHECKS:
        check(ctx)
    csp, = [f for f in found if f.kind == "csp-missing"]
    assert "Seen on all 17 pages" in csp.evidence
    login, = [f for f in found if f.kind == "login-http"]
    assert login.url.endswith("/about")


class Page:
    def __init__(self, url, text):
        self.url, self.text = url, text


@pytest.mark.parametrize("url, text, kinds", [
    ("https://a.example/", "<script src='http://a.example/x.js'></script>", ["mixed-content"]),
    ("https://a.example/", "<form action='http://a.example/in'><input type=PASSWORD></form>", ["login-http"]),
    ("https://a.example/", "<form action='/in'><input type=password></form><a href='http://b.example/'>x</a>", []),
    ("https://a.example/", "<script src='//cdn.example/x.js'></script>", ["no-integrity"]),
    ("https://a.example/", "<script src='//cdn.example/x.js' integrity='sha384-x'></script><script src=/y.js></script>",
     []),
])
def test_page_content(url, text, kinds):
    assert [kind for kind, _, _ in page_content(Page(url, text))] == kinds


class Members(http.server.BaseHTTPRequestHandler):
    """/account sends visitors to the login page, /news greets members by name, and /about is the same for all."""
    def do_GET(self):
        member = self.headers.get("Cookie") == "sid=valid-session"
        if self.path == "/account" and not member:
            self.send_response(302)
            self.send_header("Location", "/login")
            return self.end_headers()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write({"/": "<a href='/account'>1</a><a href='/news'>2</a><a href='/about'>3</a>",
                          "/news": "Welcome back member" if member else "Welcome", "/account": "Your balance",
                          "/login": "<input type=password>"}.get(self.path, "About us").encode())

    def log_message(self, *args):
        pass


def test_pages_show_how_they_were_reached(serve):
    url = serve(Members)
    for cookie, expected in (("sid=valid-session", {"": "public", "account": "login", "news": "changes",
                                                    "about": "public"}),
                             ("", dict.fromkeys(["", "login", "news", "about"], ""))):
        reached = {}
        ctx = context(url, 9)
        ctx.client.session = Session.parse(cookie)
        ctx.on_page = lambda page, access: reached.update({page.removeprefix(url): access})
        assert ctx.pages and reached == expected
    assert ctx.skipped[NEEDS_LOGIN]["urls"] == [url + "account"]


def test_malformed_addresses_do_not_stop_the_scan(serve):
    bad = "http://[bad"

    class Broken(Members):
        def do_GET(self):
            if self.path == "/moved":
                self.send_response(302)
                self.send_header("Location", bad)
                return self.end_headers()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(f"""<base href='{bad}'><a href='{bad}'>x</a><a href='/moved'>x</a><form action='{bad}'>
                <input type=password></form><script src='{bad}'></script><img src='{bad}'><loc>{bad}</loc>""".encode())
    ctx = context(serve(Broken), 50)
    for _, check in CHECKS:
        check(ctx)
    assert "malformed script address" in ctx.gaps[0]


def test_links_that_all_lead_to_the_same_page_are_not_all_followed(serve):
    seen = []

    class Shut(Members):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(302 if "?" in self.path else 200)
            self.send_header("Location", "/login")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            links = "".join(f"<a href='/item?id={n}'>x</a>" for n in range(100))
            self.wfile.write(b"<input type=password>" if self.path == "/login" else links.encode())
    ctx = context(serve(Shut), 50)
    assert len(ctx.pages) == 2 and len(seen) < 12 and ctx.skipped[REPEATS]["count"] > 90


@pytest.mark.parametrize("top", [{"openapi": "3.0.0", "servers": [{"url": "/v1/"}]}, {"swagger": "2.0", "basePath": "/v1"}])
def test_an_api_description_is_followed(serve, top):
    seen, needs = [], [{"name": "q", "in": "query", "required": True}]
    paths = {"/items": {"get": {}, "post": {}}, "/items/{id}": {"get": {}}, "/find": {"get": {"parameters": needs}},
             "/all": {"parameters": needs, "get": {}}, "/logout": {"get": {}}, "/stock": {"get": {"operationId": "sendMail"}},
             "/only-post": {"post": {}}}

    class Api(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(top | {"paths": paths} if self.path == "/openapi.json" else {}).encode())

        def log_message(self, *args):
            pass
    ctx = context(serve(Api) + "openapi.json", 50)
    ctx.pages
    assert set(seen) == {"/openapi.json", "/sitemap.xml", "/v1/items"} and [u[-9:] for u in ctx.apis] == ["/v1/items"]
    assert ctx.skipped[RISK]["count"] == 2 and any(gap.startswith("3 API address(es) were not") for gap in ctx.gaps)


@pytest.mark.parametrize("text", ["[" * 100_000, "[]", '{"paths": []}', '{"paths": {"/a": null}}', '{"servers": 1, "paths": {}}',
                                  '{"servers": [{"url": "https://other.example"}], "paths": {"/a": {"get": {}}}}'])
def test_a_broken_or_foreign_api_description(text):
    class Page:
        url = "https://a.example/openapi.json"
    Page.text = text
    ctx = context(Page.url, 9)
    assert not list(in_description(ctx, Page)) and any("another host" in gap for gap in ctx.gaps) == ("other" in text)
