import http.server
import ssl
import subprocess
import threading
from types import SimpleNamespace

import pytest

import demo_site
from ktscan.checks import CHECKS, Context
from ktscan.checks.disclosure import MAX_FOLDERS, _folders, directory_listing
from ktscan.db import Database
from ktscan.issues import RULES, make
from ktscan.net import Client, OutOfScope, Session, parse_target, parse_targets
from ktscan.scoring import score_vector


# Joined at run time so that secret scanners do not mistake this file for a real leak.
STRIPE = "sk_" + "live_" + "9aB3cD5eF7gH1jK2mN4pQ6rS"


class Weak(http.server.BaseHTTPRequestHandler):
    """A deliberately badly configured site."""
    seen = []

    def do_GET(self):
        Weak.seen.append((self.path, dict(self.headers)))
        pages = {
            "/": b"<html><!-- TODO remove password --><script src='/static/app.js'></script></html>",
            "/robots.txt": b"User-agent: *\nDisallow: /admin\n",
            "/.git/HEAD": b"ref: refs/heads/main\n",
            "/.env": b"# settings\nDB_PASSWORD=hunter2secret\n",
            "/static/": b"<title>Index of /static</title>",
        }
        pages["/static/app.js"] = f"var a=1;\nconst k='{STRIPE}'; /*! jQuery v3.4.1 */".encode()
        if self.path == "/away":
            self.send_response(302)
            self.send_header("Location", "http://elsewhere.example/")
            return self.end_headers()
        body = pages.get(self.path, b"Traceback (most recent call last):\n  File x")
        self.send_response(200 if self.path in pages else 500)
        self.send_header("Content-Type", "text/plain" if self.path == "/robots.txt" else "text/html")
        self.send_header("X-Powered-By", "PHP/5.6.1")
        self.send_header("Set-Cookie", "sid=supersecretvalue; Path=/")
        if self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Strict(Weak):
    """A well configured site that answers every address with the same page."""
    def do_GET(self):
        self.send_response(200)
        for name, value in {
            "Content-Type": "text/html", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()",
            "Set-Cookie": "sid=x; HttpOnly; SameSite=Lax",
        }.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(b"<html>Hello</html>")


class Portal(http.server.BaseHTTPRequestHandler):
    """An app in a folder, with a login cookie set by a redirect, one for new visitors only, and a JSON API."""
    def do_GET(self):
        path, member, headers = self.path, "sid=" in self.headers.get("Cookie", ""), {"Content-Type": "text/html"}
        status, body = 200, {
            "/": "<a href='/one/two/'>In</a>",
            "/one/two/": "<a href='/one/start'>Start</a><a href='/one/back'>Back</a><script src='/one/main.js'></script>",
            "/one/start": "", "/one/back": "", "/one/welcome": "Welcome to the portal",
            "/one/main.js": "get('/api/users'); get('/api/orders'); get('/api/private'); get('/api/broken')",
            "/one/.git/HEAD": "ref: refs/heads/main\n", "/one/two/.env": "DB_PASSWORD=hunter2secret\n",
            "/api/users": "[]", "/api/orders": "[]", "/api/private": "[]", "/api/broken": "[]"}.get(path)
        if path in ("/one/start", "/one/back"):
            status = 302
            headers |= {"Location": "/one/welcome" if path == "/one/start" else "/one/two/",
                        "Set-Cookie": f"{path[5:]}=supersecretvalue; Path=/"}
        elif path == "/one/two/" and not member:
            headers["Set-Cookie"] = "sid=supersecretvalue; Path=/; HttpOnly"
        elif path.startswith("/api/"):
            headers["Content-Type"] = "application/json; charset=utf-8"
            if self.headers.get("Origin") and path == "/api/broken":
                return self.close_connection
            if self.headers.get("Origin") and path != "/api/private":
                headers |= {"Access-Control-Allow-Origin": self.headers["Origin"],
                            "Access-Control-Allow-Credentials": "true"}
        self.send_response(404 if body is None else status)
        for pair in headers.items():
            self.send_header(*pair)
        self.end_headers()
        self.wfile.write((body or "").encode())

    def log_message(self, *args):
        pass


@pytest.fixture
def serve():
    servers = []

    def start(handler, context=None):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"{'https' if context else 'http'}://127.0.0.1:{server.server_port}/"
    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def run_checks(url, session=Session()):
    found = []
    ctx = Context(Client(parse_target(url), session, rate=1000), found.append, lambda text: None)
    for _, check in CHECKS:
        check(ctx)
    return found


@pytest.mark.parametrize("text, url", [
    ("example.com", "https://example.com/"),
    ("HTTP://Example.com:8080/a?b=1#c", "http://example.com:8080/a?b=1"),
    ("https://[::1]:8443", "https://[::1]:8443/"),
    ("http://10.0.0.5/a|b", "http://10.0.0.5/a%7Cb"),
])
def test_target_accepts(text, url):
    assert parse_target(text).url == url


@pytest.mark.parametrize("text", ["", "ftp://a.com", "file:///etc/passwd", "http://a.com -oX", "http://-oX/",
                                  "http://user:pw@a.com", "http://a.com:99999", "http://", "http://a.com\\@b.com",
                                  "http://$(id)/", "a.com\n"[:-1] + " b"])
def test_target_rejects(text):
    with pytest.raises(ValueError):
        parse_target(text)


def test_scope_is_locked_to_host(serve):
    client = Client(parse_target(serve(Weak)), Session.parse("a=longsecret"), rate=1000)
    for url in ("http://elsewhere.example/", "//elsewhere.example/", "http://127.0.0.1.evil.example/", "file:///etc"):
        with pytest.raises(OutOfScope):
            client.get(url)
    assert client.get("/away").status_code == 302  # reported, not followed


def test_session_is_sent_hidden_and_validated(serve):
    session = Session.parse("Cookie: sid=supersecretvalue", "Authorization: Bearer abcdef123")
    Weak.seen.clear()
    found = run_checks(serve(Weak), session)
    assert Weak.seen[0][1]["Cookie"] == "sid=supersecretvalue"
    assert Weak.seen[0][1]["Authorization"] == "Bearer abcdef123"
    assert "supersecret" not in repr(session) + repr(found)
    assert session.redact("x abcdef123 y") == "x [hidden] y"
    with pytest.raises(ValueError):
        Session.parse("a=b\r\nX-Evil: 1")


def test_weak_site(serve):
    found = run_checks(serve(Weak))
    kinds = {f.kind for f in found}
    assert {"csp-missing", "framing", "nosniff-missing", "cookie-httponly", "cors-credentials", "banner", "robots",
            "error-trace", "html-comment", "exposed-git", "exposed-env", "listing", "no-https", "leaked-key"} <= kinds
    assert "line 2, column 10" in next(f for f in found if f.kind == "leaked-key").evidence
    assert STRIPE not in repr(found)
    assert "hunter2secret" not in repr(found) and "supersecretvalue" not in repr(found)


def test_strict_site_is_nearly_clean(serve):
    assert {f.kind for f in run_checks(serve(Strict))} == {"no-https", "banner"}  # Python's own Server header


def test_cookies_set_by_redirects_and_for_new_visitors(serve):
    url = serve(Portal)
    for session in (Session(), Session.parse("sid=mysessionsecret")):
        found = {(f.kind, f.param): f for f in run_checks(url + "one/two/", session) if f.category == "Cookies"}
        # The login cookie has HttpOnly, and over plain HTTP the Secure flag is not expected.
        assert set(found) == {("cookie-samesite", "sid"), ("cookie-samesite", "start"), ("cookie-httponly", "start"),
                              ("cookie-samesite", "back"), ("cookie-httponly", "back")}
        assert found["cookie-httponly", "start"].evidence.endswith(f"Set by {url}one/start")
        assert ("for a visitor without the login" in found["cookie-samesite", "sid"].evidence) == bool(session)
        assert "supersecretvalue" not in repr(found)


def test_files_exposed_in_the_folder_of_the_app(serve):
    url = serve(Portal)
    for entered in ("one/two/", ""):  # typed in, or only linked from the home page
        found = {(f.kind, f.url) for f in run_checks(url + entered) if f.kind.startswith("exposed")}
        assert found == {("exposed-git", url + "one/.git/HEAD"), ("exposed-env", url + "one/two/.env")}
    assert not [f for f in run_checks(serve(Strict) + "one/two/") if f.kind.startswith("exposed")]


def test_folders_searched_have_a_limit():
    gaps = []
    ctx = Context(Client(parse_target("http://a.example/x/y")), None, gaps.append)
    ctx.home = SimpleNamespace(url="http://a.example/x/y")
    ctx.pages = [SimpleNamespace(url=f"http://a.example/deep/{n}/page") for n in range(40)]
    folders = _folders(ctx)
    assert folders[:4] == ["", "/x", "/deep", "/deep/0"] and len(folders) == MAX_FOLDERS
    assert "20 of the site's 43 folders" in gaps[0]


def test_cors_on_the_api_that_scripts_use(serve):
    url = serve(Portal)
    issue, = [f for f in run_checks(url + "one/two/") if f.kind.startswith("cors")]
    assert issue.kind == "cors-credentials" and issue.url == url + "api/users"
    assert issue.evidence.endswith(f"The same at:\n{url}api/orders")  # not /private, nor /broken, which hangs up


def test_tls(serve, tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=x",
                    "-keyout", tmp_path / "k", "-out", tmp_path / "c"], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "c", tmp_path / "k")
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    context.minimum_version = ssl.TLSVersion.TLSv1
    kinds = {(f.kind, f.param) for f in run_checks(serve(Weak, context))}
    assert {("cert-invalid", ""), ("tls-old", "TLS 1.0"), ("tls-old", "TLS 1.1"), ("hsts-missing", ""),
            ("cookie-secure", "sid")} <= kinds


def test_demo_site_shows_every_issue(serve):
    kinds = {f.kind for url in (serve(demo_site.Bakery), serve(demo_site.Bakery, demo_site.certificate()))
             for f in run_checks(url)}
    # These need the internet, port 443, a certificate that is trusted or one of the extra tools.
    assert set(RULES) - kinds == {"eol", "outdated", "http-no-redirect", "cert-expiring", "open-port", "found-path",
                                 "firewall", "tls-weak-cipher", "tls-no-forward-secrecy", "tls-heartbleed", "tls-setting",
                                 "tls-weak-key", "wp-component", "wp-file", "wp-details", "wp-feature"}


def test_several_addresses():
    found = parse_targets(" https://a.example/x,  HTTP://b.example\nhttps://a.example/x https://a.example:8443 ")
    assert [t.url for t in found] == ["https://a.example/x", "http://b.example/", "https://a.example:8443/"]
    assert [t.url for t in parse_targets("a.example")] == ["https://a.example/"]
    for text in ("https://a.example/my b.example", "a.example b.example", "https://a.example,https://b.example", ""):
        with pytest.raises(ValueError):  # a space in an address must not start a scan of another host
            parse_targets(text)
    five = " ".join(f"https://{n}.example" for n in "abcde")
    assert len(parse_targets(f"{five} https://a.example/")) == 5  # a repeated address does not count
    with pytest.raises(ValueError, match="up to 5 addresses at once. This list has 6"):
        parse_targets(f"{five} https://f.example")


def test_scoring_and_catalogue():
    assert score_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == (9.3, "Critical")
    assert score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == (9.8, "Critical")
    assert score_vector("") == (0, "Info")
    for bad in ("CVSS:4.0/nope", "hello", "CVSS:3.1/", "CVSS:4.0/AV:N"):
        with pytest.raises(ValueError):
            score_vector(bad)
    for kind in RULES:
        make(kind, "u", "e", "test")


def test_database_merges_and_rescores():
    db = Database(":memory:")
    scan = db.new_scan("https://a.example/")
    db.add_finding(scan, make("banner", "u", "one", "A", confidence="Likely"))
    db.add_finding(scan, make("banner", "u", "one", "A"))
    db.add_finding(scan, make("banner", "u", "two", "B"))
    row, = db.findings(scan)
    assert row["source"] == "A, B" and "two" in row["evidence"] and row["confidence"] == "Confirmed"
    db.set_vector(row["id"], RULES["exposed-git"].vector)
    assert db.findings(scan)[0]["severity"] == "High"
    db.delete_scan(scan)
    assert not db.findings(scan)


def test_a_folder_on_two_ports_is_listed_once(serve):
    class Shop(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write((f"<title>Index of {self.path}</title>" if self.path.count("/") > 1 else
                              f'<img src="{other}static/a.png"><img src="/static/b.png"><img src="{other}only/c.png">').encode())

        def log_message(self, *args):
            pass
    other = serve(Shop)
    found, url = [], serve(Shop)
    ctx = Context(Client(parse_target(url), rate=1000), found.append, lambda text: None, max_pages=1)
    directory_listing(ctx)
    assert [f.url for f in found] == [url + "static/", other + "only/"]
