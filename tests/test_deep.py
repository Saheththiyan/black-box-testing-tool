"""The optional OWASP ZAP deep scan. The pure logic is always tested; the live scan runs only if ZAP is installed."""
import http.server
import re
import time
from dataclasses import replace
from urllib.parse import unquote

import pytest

from ktscan import zap
from ktscan.checks import Context
from ktscan.issues import make
from ktscan.net import Client, Session, parse_target
from ktscan.runner import _as_known
from test_core import serve  # noqa: F401


class Fake:
    """A stand-in for ZAP's API, enough to test how alerts become findings."""
    def __init__(self, alerts):
        self.alerts = alerts

    def call(self, path, **values):
        assert path == "alert/view/alerts"
        return {"alerts": self.alerts}


def alert(**over):
    base = {"pluginId": "40018", "name": "SQL Injection", "risk": "High", "confidence": "Medium", "cweid": "89",
            "url": "http://a.example/item?id=1", "param": "id", "method": "GET", "attack": "1' OR '1'='1",
            "evidence": "SQL syntax", "other": "", "solution": "  Use parameterised queries.  "}
    return base | over


def report(alerts):
    found = []
    ctx = Context(Client(parse_target("http://a.example/"), Session.parse("sid=supersecretcookie")), found.append,
                  lambda text: None)
    zap._report(ctx, Fake(alerts))
    return found


def test_alerts_become_findings():
    secret = alert(pluginId="90019", name="Code Injection", cweid="94", attack="supersecretcookie",
                   url="http://a.example/x?sid=supersecretcookie", param="q")
    found = report([alert(), alert(url="http://a.example/item?id=1#frag"), secret, alert(confidence="False Positive"),
                    alert(name="Informational", risk="Informational", cweid="200")])
    assert len(found) == 2  # the false positive and the informational one are dropped
    sqli = next(f for f in found if f.kind == "zap-40018")
    assert sqli.cwe == "CWE-89" and sqli.severity == "Critical"
    assert sqli.source == "OWASP ZAP" and sqli.fix == "Use parameterised queries." and sqli.confidence == "Likely"
    assert sqli.url == "http://a.example/item" and "id=1" in sqli.evidence
    assert "1 more request" in sqli.evidence  # the two same-address alerts are one finding
    # The pasted login must never appear in a finding, even when ZAP echoes it back.
    assert "supersecretcookie" not in repr(found)


def test_low_risk_keeps_a_small_score_and_unknown_cwe_is_dropped():
    low, = report([alert(name="X", risk="Low", confidence="Low", cweid="0")])
    assert low.severity in ("Low", "Info") and low.score < 4 and low.cwe == "" and low.confidence == "Unconfirmed"


def test_addresses_that_are_left_alone():
    def left_out(path):
        return re.fullmatch(re.escape("https://reset.example") + zap.KEEP_OFF, "https://reset.example" + path)
    assert not left_out("/") and not left_out("/item?id=1")  # the host name itself must not count
    assert left_out("/logout") and left_out("/a?action=delete") and left_out("/changePassword")


# The live scan needs the zaproxy package, so it is skipped where that is not installed.

class Outside(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        Outside.seen.append(self.path)
        self.send_response(200)
        self.end_headers()
    do_POST = do_GET

    def log_message(self, *args):
        pass


class Shop(Outside):
    """/app/search shows what it is sent as code. /app/ is not linked from the start page."""
    seen, outside = [], ""

    def do_GET(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        Shop.seen.append((time.monotonic(), self.command, self.path, self.headers.get("Cookie")))
        path, _, query = self.path.partition("?")
        page = {"/app/": f"<a href='{Shop.outside}'>x</a><a href='/logout'>x</a><a href='/app/deleteUser?id=1'>x</a>"
                         "<a href='/app/search?q=a'>x</a><form method=post action='/app/comment'><input name=text></form>"
                         "<form method=post action='/app/resetAll'><input name=sure></form>",
                "/app/search": "Results for " + unquote(query.partition("=")[2]),
                "/app/comment": "Thanks " + body}.get(path)
        self.send_response(200 if page else 404)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write((page or "missing").encode())
    do_POST = do_GET


@pytest.mark.skipif(not zap.program(), reason="OWASP ZAP (zaproxy) is not installed")
def test_live_scan_finds_a_flaw_and_keeps_its_limits(serve, monkeypatch):
    prepare = zap._prepare

    def one_rule(ctx, api, rate):  # all of them would take minutes
        context = prepare(ctx, api, rate)
        api.call("ascan/action/disableAllScanners")
        api.call("ascan/action/enableScanners", ids="40012")
        return context
    monkeypatch.setattr(zap, "_prepare", one_rule)
    Shop.outside, shop, found = serve(Outside), serve(Shop), []

    class Moved(Outside):  # like a site that redirects from http to https
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", shop + "app/")
            self.end_headers()
    ctx = Context(Client(parse_target(serve(Moved)), Session.parse("sid=supersecretvalue"), rate=20), found.append,
                  lambda text: None)
    assert ctx.pages
    Shop.seen.clear()
    assert zap.scan(ctx, 20, lambda stage, done: None).startswith("Finished") and ctx.attacked and not ctx.gaps
    assert {(f.cwe, f.url, f.param) for f in found} == {("CWE-79", shop + "app/search", "q")}
    paths = {(method, path.partition("?")[0]) for _, method, path, _ in Shop.seen}
    assert ("POST", "/app/comment") in paths  # a form that only a page away from the start page has
    assert not {path for _, path in paths} & {"/logout", "/app/deleteUser", "/app/resetAll"} and not Outside.seen
    assert {cookie for *_, cookie in Shop.seen} == {"sid=supersecretvalue"}
    times = [when for when, *_ in Shop.seen]
    assert all(later - first > 0.8 for first, later in zip(times, times[25:]))  # 20 a second, with a little slack


def test_a_file_that_ktscan_already_reported_is_not_listed_again():
    known = [make("exposed-status", "http://a.example/phpinfo.php", "x", "Python checks"),
             make("exposed-git", "http://a.example/.git/HEAD", "x", "Python checks")]

    def merged(kind, url):
        return _as_known(replace(make("banner", url, "seen", "OWASP ZAP"), kind=kind, title="Hidden"), known)
    same = merged("zap-40035", "http://a.example/phpinfo.php")
    assert (same.kind, same.evidence, same.source) == ("exposed-status", "Hidden\nseen", "OWASP ZAP")
    assert merged("nuclei-x", "http://a.example//.git/config?a").url == "http://a.example/.git/HEAD"
    assert merged("zap-40012", "http://a.example/phpinfo.php").kind == "zap-40012"  # another flaw on the same page
    assert merged("zap-40035", "http://a.example/other").kind == "zap-40035"
