import http.server

import pytest

from blackbox.checks import CHECKS, Context, each_page
from blackbox.checks.content import page_content
from blackbox.net import Client, parse_target
from test_core import serve  # noqa: F401


class Site(http.server.BaseHTTPRequestHandler):
    seen = []
    PAGES = {
        "/": """<a href="/about#team">About</a> <a href="/about">Again</a> <a href="blog/">Blog</a>
                <a href="/logout">x</a> <a href="/end">Log out</a> <a href="/item?action=delete&id=1">x</a>
                <a href="/file.pdf">PDF</a> <a href="http://elsewhere.example/">Out</a> <a href="/broken">x</a>
                <a href="mailto:a@b.c">Mail</a> <a href="http://[bad">x</a> <a href="/old">Old</a>""",
        "/about": "<form action='/login'><input type=password></form><a href='/'>Home</a>",
        "/blog/": "".join(f"<a href='/calendar?day={n}'>d</a>" for n in range(20)),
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
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/html")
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
    paths = [page.url.removeprefix(url) for page in context(url, 50, log=log).pages]
    assert sorted(paths) == sorted(["", "about", "blog/", "hidden", "catalogout"]
                                   + [f"calendar?day={n}" for n in range(3)])
    assert not [p for p in Site.seen if "logout" in p and "cata" not in p or "delete" in p or p in ("/end", "/file.pdf")]
    assert Site.seen.count("/about") <= 2  # once directly, once through the /old redirect
    assert "Skipped 3 links that could log out or change data." in log


def test_problem_on_some_pages_lists_them():
    found, pages = [], [Page(f"https://a.example/{n}", "x" * n) for n in range(3)]
    ctx = context("https://a.example/", 1, found)
    ctx.pages = pages
    each_page(lambda page: [("banner", "seen", "")] if page.text else [])(ctx)
    assert "2 of 3 pages" in found[0].evidence and "https://a.example/2" in found[0].evidence


def test_page_limit(serve):
    url, log = serve(Site), []
    assert len(context(url, 3, log=log).pages) == 3 and any("limit of 3" in line for line in log)
    Site.seen.clear()
    assert len(context(url, 1).pages) == 1 and Site.seen == ["/"]


def test_repeats_become_one_issue(serve):
    found = []
    ctx = context(serve(Site), 50, found)
    for _, check in CHECKS:
        check(ctx)
    csp, = [f for f in found if f.kind == "csp-missing"]
    assert "Seen on all 8 pages" in csp.evidence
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
