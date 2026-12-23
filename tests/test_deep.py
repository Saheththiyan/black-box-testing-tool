"""The optional OWASP ZAP deep scan. The pure logic is always tested; the live scan runs only if ZAP is installed."""
import http.server
from urllib.parse import unquote

import pytest

from ktscan import zap
from ktscan.checks import Context
from ktscan.net import Client, Session, parse_target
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


# ---- Live scan: needs the zaproxy package, so it is skipped where ZAP is not installed ----

class Vulnerable(http.server.BaseHTTPRequestHandler):
    """Reflects the q parameter straight into the page, which is a reflected cross-site scripting flaw."""
    def do_GET(self):
        query = unquote(self.path.partition("?q=")[2])
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        body = '<html><body><a href="/search?q=test">search</a><p>You searched for: ' + query + "</p></body></html>"
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


@pytest.mark.skipif(not zap.program(), reason="OWASP ZAP (zaproxy) is not installed")
def test_live_deep_scan_finds_reflected_xss(serve, monkeypatch):
    monkeypatch.setattr(zap, "SPIDER_MINUTES", 1)
    real_prepare = zap._prepare

    def only_xss(ctx, z, rate):  # keep the scan quick and deterministic: run just the reflected-XSS rule
        context = real_prepare(ctx, z, rate)
        z.call("ascan/action/disableAllScanners")
        z.call("ascan/action/enableScanners", ids="40012")
        return context
    monkeypatch.setattr(zap, "_prepare", only_xss)

    url = serve(Vulnerable)
    found = []
    ctx = Context(Client(parse_target(url), rate=50), found.append, lambda text: None, max_pages=10)
    message = zap.scan(ctx, 50, lambda stage, done: None)
    assert "Finished" in message
    xss = [f for f in found if f.cwe == "CWE-79"]
    assert xss and xss[0].source == "OWASP ZAP" and "q" == xss[0].param
