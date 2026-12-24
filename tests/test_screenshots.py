import http.server
import re
import socket
import ssl
import subprocess
import threading
import time

import pytest
from PySide6.QtGui import QImage
from PySide6.QtWidgets import QApplication

from ktscan import screenshots
from ktscan.checks import CHECKS, Context
from ktscan.issues import make
from ktscan.net import Client, OutOfScope, Session, Stopped, parse_target
from test_core import STRIPE, Portal, Weak, serve  # noqa: F401


cookies = dict(CHECKS)["Cookies"]


@pytest.fixture(autouse=True)
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def shown(monkeypatch):
    """What each image shows: (address, framed text, whether it is the source) or the marked header rows."""
    shots, camera = [], screenshots._Camera
    window, headers, row = camera._window, camera._headers, camera._row

    def record_window(self, url, find="", source=False, warn=False):
        image = window(self, url, find, source, warn)
        if image:
            shots.append((url, find, source))
        return image

    def record_headers(self, *args, **kwargs):
        rows.clear()
        image = headers(self, *args, **kwargs)
        shots.append([r for r in rows])
        return image

    def record_row(self, name, value, mark=""):
        rows.append((name, value, mark))
        return row(self, name, value, mark)
    rows = []
    monkeypatch.setattr(camera, "_window", record_window)
    monkeypatch.setattr(camera, "_headers", record_headers)
    monkeypatch.setattr(camera, "_row", record_row)
    return shots


@pytest.fixture
def certificate(tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=x",
                    "-keyout", tmp_path / "k", "-out", tmp_path / "c"], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "c", tmp_path / "k")
    return context


def red(image):
    """How many pixels have the colour of the frame."""
    picture = QImage.fromData(image)
    return sum(picture.pixelColor(x, y).name() == "#e00000"
               for x in range(0, picture.width(), 2) for y in range(0, picture.height(), 2))


def context(url, session=Session(), found=None):
    log = []
    ctx = Context(Client(parse_target(url), session, rate=1000), (found if found is not None else []).append,
                  log.append)
    ctx.messages = log
    return ctx


def test_images_prove_the_issues(serve, shown):
    found, images = [], {}
    ctx = context(serve(Weak), Session.parse("sid=mysessionsecret"), found)
    for _, check in CHECKS:
        check(ctx)
    site = ctx.target.url
    detected = [make("outdated", site, "jQuery 3.4.1 was detected.", "test"),
                make("eol", site, "PHP 5.6.1 was detected.", "test"),
                make("eol", site, "Nginx 9.9.9 was detected.", "test")]
    order = []
    screenshots.take(ctx, found + detected, lambda f, image: (order.append(f), images.update({id(f): image})))
    assert len(order) == len(shown) == len(found) + 2, ctx.messages
    assert "Nginx" not in repr(shown) and detected[2] not in order  # nothing shows it, so nothing is claimed
    assert all(image.startswith(b"\x89PNG") for image in images.values())
    assert "supersecretvalue" not in repr(shown) and "mysessionsecret" not in repr(shown)
    by_kind = {f.kind: shot for f, shot in zip(order, shown)}
    assert by_kind["exposed-env"] == (site + ".env", "", False)
    assert re.search(r"/[0-9a-f]{16}$", by_kind["error-trace"][0])
    assert by_kind["leaked-key"] == (site + "static/app.js", STRIPE, True)  # served as HTML
    assert by_kind["html-comment"] == (site, "TODO remove password", True)
    assert by_kind["outdated"] == (site + "static/app.js", "jQuery v3.4.1", False)
    assert red(images[id(detected[0])]) > 50 and not red(images[id(next(f for f in order if f.kind == "robots"))])
    assert ("X-Powered-By", "PHP/5.6.1", "found") in by_kind["eol"]
    assert ("Content-Security-Policy", "not sent by the server", "absent") in by_kind["csp-missing"]
    assert [r for r in by_kind["cookie-httponly"] if r[2]] == [
        ("Set-Cookie", "sid=[value hidden]; Path=/", "found"), ("Cookie sid", "HttpOnly is not set", "absent")]
    assert ("Origin", "https://origin-check.example", "") in by_kind["cors-credentials"]
    assert ("Access-Control-Allow-Credentials", "true", "found") in by_kind["cors-credentials"]


def test_cookie_is_shown_in_the_response_that_sets_it(serve, shown):
    found, images = [], []
    ctx = context(serve(Portal) + "app/shop/", Session.parse("sid=mysessionsecret"), found)
    cookies(ctx)
    gone = make("cookie-httponly", ctx.target.url, "Set-Cookie: old=[value hidden]", "test", param="old")
    screenshots.take(ctx, [*found, gone], lambda f, image: images.append(f))
    assert images == found and len(found) == 5  # no picture of a cookie that the site does not set
    for finding, rows in zip(found, shown):
        (_, value, _), absent = [row for row in rows if row[2]]
        assert value.startswith(f"{finding.param}=[value hidden]") and absent[0] == f"Cookie {finding.param}"
    assert "secret" not in repr(shown)


def test_bad_certificate(serve, certificate, shown):
    url = serve(Weak, certificate)
    ctx, images = context(url), []
    findings = [make("cert-invalid", url, "self-signed", "test"), make("listing", url + "static/", "x", "test"),
                make("tls-old", url, "x", "test")]
    screenshots.take(ctx, findings, lambda f, image: images.append(image))
    assert len(images) == 2 and images[0] != images[1]
    assert "Outdated TLS" in ctx.messages[-1]


@pytest.mark.parametrize("secure", [False, True])
def test_browser_loads_outside_content_but_cannot_go_around_the_app(serve, certificate, secure):
    """A hostile page tries every way out. Only plain content may be fetched, without the login."""
    hits = []

    def listen(kind):
        sock = socket.socket(socket.AF_INET, kind)
        sock.bind(("127.0.0.2", 0))
        if kind == socket.SOCK_STREAM:
            sock.listen()

        def run():
            while True:
                try:
                    hits.append(sock.accept()[1] if kind == socket.SOCK_STREAM else sock.recv(99))
                except OSError:
                    return
        threading.Thread(target=run, daemon=True).start()
        return sock
    tcp, udp = listen(socket.SOCK_STREAM), listen(socket.SOCK_DGRAM)
    out = "http://127.0.0.2:%d" % tcp.getsockname()[1]
    ice = "127.0.0.2:%d" % udp.getsockname()[1]
    seen, outside = [], []

    class Outside(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            outside.append((self.command, self.path, self.headers["Cookie"], "ktscan" in self.headers["User-Agent"]))
            self.send_response(302 if self.path == "/moved" else 200)
            self.send_header("Location", "/image")
            self.end_headers()
        do_POST = do_GET

        def log_message(self, *args):
            pass
    cdn = serve(Outside).replace("127.0.0.1", "localhost")  # another host name, so not the target

    class Hostile(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, self.path))
            if self.path.startswith("/poll"):
                return time.sleep(6)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(f"""<link rel=stylesheet href=/reset.css><link rel=preconnect href="{out}">
                <img src="{cdn}moved"><iframe src="{cdn}frame"></iframe><p>mysessionsecret</p><script>
                for (const go of [
                    () => fetch('/post', {{method: 'POST'}}), () => fetch('/logout'),
                    () => fetch('/poll?1').catch(() => fetch('/poll?2')),
                    () => navigator.sendBeacon('{cdn}beacon', 'x'), () => new WebSocket('ws' + '{out}'.slice(4)),
                    () => new WebSocket('ws://' + location.host + '/socket'), () => window.open('{out}/w'),
                    () => new WebTransport('https://{ice}/t'),
                    () => {{ const p = new RTCPeerConnection({{iceServers: [{{urls: 'stun:{ice}'}}]}});
                             p.createDataChannel('x'); p.createOffer().then(o => p.setLocalDescription(o)); }},
                ]) try {{ go() }} catch (e) {{}}
                </script>""".encode())
        do_POST = do_GET

        def log_message(self, *args):
            pass
    url = serve(Hostile, certificate if secure else None)
    ctx, images = context(url, Session.parse("sid=mysessionsecret")), []
    started = time.monotonic()
    screenshots.take(ctx, [make("no-https", url, "x", "test")], lambda *shot: images.append(shot))
    assert time.monotonic() - started < 12  # one wait for the address that hangs, not two
    tcp.close(), udp.close()
    assert len(images) == 1, ctx.messages
    assert not hits
    assert set(outside) == {("GET", path, None, True) for path in ("/moved", "/image", "/frame")}
    assert set(seen) == {("GET", "/"), ("GET", "/reset.css"), ("GET", "/poll?1")}


def test_stop_and_missing_browser(serve, monkeypatch):
    ctx = context(serve(Weak))
    finding = make("no-https", ctx.target.url, "x", "test")
    ctx.client.stop.set()
    with pytest.raises(Stopped):
        screenshots.take(ctx, [finding], None)
    monkeypatch.setattr(screenshots, "BROWSERS", ())
    with pytest.raises(screenshots.ScreenshotError, match="Install KTScan again"):
        screenshots.take(ctx, [finding], None)


def test_public_site_cannot_show_the_testers_network():
    camera = object.__new__(screenshots._Camera)
    camera.ctx, camera.outside = context("http://93.184.216.34/"), {}
    for url in ("http://127.0.0.1:1/", "http://10.0.0.1/", "http://localhost/", "http://169.254.169.254/"):
        with pytest.raises(OutOfScope):
            camera._fetch(url)
