"""Takes screenshots as evidence: a real browser window on a virtual screen, or the response headers.

Requests to the target are answered through ctx.client, so the request limit and Stop button apply to them as well.
Content from other hosts is fetched without the pasted login. The browser itself can reach nothing, except that on
HTTPS it opens the page directly, because only then does its address bar tell the truth about the connection.
Reports are for the owner of the site, so secrets the site exposes are shown. The tester's own login is not.
"""
import ipaddress
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime
from html import escape
from pathlib import Path
from urllib.parse import unquote, urljoin

import requests
from bs4 import BeautifulSoup, Comment
from PySide6.QtCore import QBuffer, QRect, Qt
from PySide6.QtGui import QColor, QImage, QPainter, QPen

from .checks.crawl import FILES, RISKY
from .checks.disclosure import COMMENT_RE
from .checks.headers import hide_cookie, weak_cookies
from .checks.leaked_keys import find_keys
from .issues import COOKIES, HEADERS
from .net import Client, OutOfScope, join, parse_target

BROWSERS = ("chromium", "google-chrome")
SANDBOX = True
WIDTH, HEIGHT = 1280, 900
MAX_REQUESTS, MAX_SECONDS, MAX_WAIT = 300, 25, 3  # for one page; the last is for each request

# Issues that can be seen by opening the address.
ON_PAGE = {"exposed-env", "exposed-git", "exposed-status", "found-path", "listing", "login-http", "no-https", "robots"}
# The header whose absence is the issue.
ABSENT = {"csp-missing": "Content-Security-Policy", "hsts-missing": "Strict-Transport-Security",
          "framing": "X-Frame-Options", "nosniff-missing": "X-Content-Type-Options",
          "referrer-missing": "Referrer-Policy", "permissions-missing": "Permissions-Policy"}
FLAGS = {"cookie-secure": "Secure", "cookie-httponly": "HttpOnly", "cookie-samesite": "SameSite"}

STYLE = """
* { box-sizing: border-box; } body { margin: 0; width: 1280px; padding: 20px 24px; background: #fff; color: #17211e;
    font: 16px/1.5 system-ui, "DejaVu Sans", sans-serif; }
h2 { font-size: 17px; margin: 16px 0 6px; } h2:first-child { margin-top: 0; }
table { width: 100%; border-collapse: collapse; font: 15px/1.5 "DejaVu Sans Mono", monospace; }
td { border: 1px solid #d9e0dd; padding: 5px 10px; vertical-align: top; overflow-wrap: anywhere; }
td:first-child { width: 330px; font-weight: 600; }
.found td { background: #ffe88a; } .absent td { background: #fde4e1; color: #8c1d18; }
"""


class ScreenshotError(Exception):
    """No screenshots can be taken. The message is written for the user."""


@contextmanager
def _open_screen():
    """A virtual screen, so that the browser window never appears on the tester's own."""
    program = shutil.which("Xvfb")
    if not program:
        raise ScreenshotError("Screenshots need a new component. Install KTScan again to add it.")
    with tempfile.TemporaryDirectory() as folder:
        reader, writer = os.pipe()
        with subprocess.Popen([program, "-displayfd", str(writer), "-screen", "0", f"{WIDTH}x{HEIGHT}x24", "-nolisten",
                               "tcp", "-fbdir", folder], pass_fds=[writer], stderr=subprocess.DEVNULL) as process:
            os.close(writer)
            try:
                with os.fdopen(reader) as pipe:
                    number = pipe.readline().strip()  # empty if it could not start
                if not number:
                    raise ScreenshotError("The virtual screen for screenshots did not start.")
                yield f":{number}", Path(folder, "Xvfb_screen0")
            finally:
                process.terminate()


def _lockdown(target):
    """Routing covers what a page loads. This stops what it does not: preconnects, WebRTC and anything new."""
    direct = target.scheme == "https"
    host = f"[{target.host}]" if ":" in target.host else target.host
    return {"args": ["--host-resolver-rules=MAP * ~NOTFOUND" + (f", EXCLUDE {target.host}" if direct else ""),
                     "--webrtc-ip-handling-policy=disable_non_proxied_udp", "--force-webrtc-ip-handling-policy"],
            "proxy": {"server": "http://127.0.0.1:9", "bypass": "<-loopback>" + (f",{host}" if direct else "")}}


@contextmanager
def _open_browser(target):
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError:
        raise ScreenshotError("Screenshots need a new component. Install KTScan again to add it.") from None
    program = next(filter(None, map(shutil.which, BROWSERS)), None)
    if not program:
        raise ScreenshotError("Screenshots need Chromium. Install KTScan again to add it.")
    if SANDBOX and os.geteuid() == 0:
        raise ScreenshotError("Screenshots are off while the app runs as root, because the browser cannot protect "
                              "itself there. Start the app as a normal user.")
    with _open_screen() as (display, screen), sync_playwright() as playwright:
        # Without this a Wayland desktop would show the window to the tester.
        environment = {k: v for k, v in os.environ.items() if k != "WAYLAND_DISPLAY"} | {"DISPLAY": display}
        options = _lockdown(target)
        options["args"] += ["--ozone-platform=x11", f"--window-size={WIDTH},{HEIGHT}", "--window-position=0,0"]
        try:
            browser = playwright.chromium.launch(executable_path=program, chromium_sandbox=SANDBOX, headless=False,
                                                 env=environment, ignore_default_args=["--enable-automation"],
                                                 **options)
        except Error as error:
            reason = error.message.splitlines()[0]
            raise ScreenshotError(f"The browser for screenshots did not start: {reason}") from None
        yield browser, screen


def take(ctx, findings, on_image):
    """Call on_image(finding, PNG) for each finding that can be shown. One that fails is logged and the rest go on."""
    with _open_browser(ctx.target) as (browser, screen):
        from playwright.sync_api import Error
        camera = _Camera(ctx, browser, screen)
        for finding in findings:
            ctx.check_stop()
            try:
                image, reason = camera.shoot(finding), "there is nothing to show in a browser, or it is no longer there"
            except (Error, requests.RequestException, OutOfScope) as error:
                ctx.check_stop()
                image, reason = None, ctx.client.session.redact(str(error)).partition("\n")[0]
            if image:
                on_image(finding, image)
            else:
                ctx.log(f"No screenshot of “{finding.title}”: {reason}.")


class _Camera:
    def __init__(self, ctx, browser, screen):
        self.ctx, self.browser, self.screen = ctx, browser, screen
        self.paper = browser.new_context(java_script_enabled=False,
                                         viewport={"width": WIDTH, "height": HEIGHT}).new_page()
        self.responses = {}  # url: (response, time)
        self.outside = {}  # host: client without the login

    def shoot(self, finding):
        """A PNG that proves the finding, or None if there is nothing to show beyond the written evidence."""
        kind, url, evidence = finding.kind, finding.url, finding.evidence
        if "[hidden]" in url:
            return None  # the real address held a login secret and was not stored
        if kind == "error-trace":  # reported for the whole site, but seen at one address
            return self._window(re.match(r"Requested (\S+)|", evidence)[1] or url)
        if kind == "http-no-redirect":
            return self._window(evidence.split()[0])
        if kind == "cert-invalid":
            return self._window(url, warn=True)
        if kind in ON_PAGE:
            return self._window(url)
        if kind in ("leaked-key", "google-key"):
            return self._key(finding)
        if kind == "html-comment":
            comments = BeautifulSoup(self._live(url)[0].text, "html.parser").find_all(
                string=lambda text: isinstance(text, Comment) and COMMENT_RE.search(text))
            return self._source(url, comments[0]) if comments else None
        if kind in ("mixed-content", "no-integrity"):
            addresses = re.findall(r"https?://\S+", evidence)
            text = self._live(url)[0].text
            # A page may write //host/file or escape the address, so look for the part after the scheme.
            shown = (address.partition("://")[2] for address in addresses)
            return next((self._source(url, address) for address in shown if address in text), None)
        if kind.startswith("cors"):
            origin = re.match(r"Sent Origin: (\S+)|", evidence)[1] or "null"
            return self._headers(url, ("Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"),
                                 sent={"Origin": origin})
        if finding.category == COOKIES:
            return self._cookie(finding)
        if finding.category == HEADERS or kind == "banner":
            return self._headers(url, evidence, absent=ABSENT.get(kind))
        if detected := re.match(r"(.+?) (\S+) was detected", evidence):
            return self._version(*detected.groups())
        return None

    # What to show

    def _window(self, url, find="", source=False, warn=False):
        """A photo of the browser window at an address, or None if it leaves the target. If find is given, that text is
        selected and framed. source shows the page's code, and warn lets the browser stop at a bad certificate."""
        response = self.ctx.client.get(url)
        if response.is_redirect:
            return None
        session = self.ctx.client.session
        echoed = session.redact(response.text) != response.text
        shown_as = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
        readable = shown_as.startswith("text/") or shown_as.endswith(("html", "json", "xml", "javascript"))
        direct = response.url.startswith("https:") and readable and not echoed
        requested, blocked, deadline = 0, 0, time.monotonic() + MAX_SECONDS
        hanging = set()  # live-update addresses that answer only when there is news, and are asked again and again

        def answer(route):
            nonlocal requested, blocked
            requested += 1
            request = route.request
            if request.method != "GET" or _risky(request.url) or self._leaves(request):
                blocked += 1
                return route.abort()
            path = request.url.partition("?")[0]
            if requested == 1 and (direct or warn):
                if self.ctx.client.stop.is_set():
                    return route.abort()
                self.ctx.client._wait()
                login = {"Authorization": session.authorization} if session.authorization else {}
                return route.continue_(headers=request.headers | login)
            if requested > MAX_REQUESTS or time.monotonic() > deadline or path in hanging:
                return route.abort()
            try:
                found = response if requested == 1 else self._fetch(request.url)
            except requests.Timeout:
                hanging.add(path)
                return route.abort()
            except Exception:  # the page goes on without it; take() notices if it was the Stop button
                return route.abort()
            kind = found.headers.get("Content-Type", "")
            if requested == 1 and not readable:
                kind = "text/plain; charset=utf-8"  # show it instead of downloading it
            # Pages can echo the login back. Latin-1 maps every byte, so nothing else changes.
            body = self.ctx.client.session.redact(found.content.decode("latin-1")).encode("latin-1")
            headers = {"Content-Type": kind}
            if shared := found.headers.get("Access-Control-Allow-Origin"):  # fonts and modules need it
                headers["Access-Control-Allow-Origin"] = shared
            # The browser cannot be handed a redirect.
            route.abort() if found.is_redirect else route.fulfill(status=found.status_code, body=body, headers=headers)

        from playwright.sync_api import Error
        context = self.browser.new_context(no_viewport=True, service_workers="block", accept_downloads=False,
                                           ignore_https_errors=not warn)
        try:
            if direct and session.cookie:
                context.add_cookies([{"name": name.strip(), "value": value.strip(), "url": response.url}
                                     for name, _, value in (pair.partition("=") for pair in session.cookie.split(";"))
                                     if name.strip()])
            context.route("**/*", answer)
            context.route_web_socket("**/*", lambda socket: socket.close())
            page = context.new_page()
            try:
                page.goto(("view-source:" if source else "") + response.url, timeout=MAX_SECONDS * 1000)
            except Error:  # slow, so show what has loaded, or stopped at the certificate as wanted
                if not (warn or requested):
                    raise
            self.ctx.check_stop()
            if not warn and not self.ctx.client.in_scope(page.url.removeprefix("view-source:")):
                return None
            frame = page.evaluate(FIND, find) if find else None
            if find and not frame:
                return None
            page.bring_to_front()
            page.wait_for_timeout(700)  # lets scripts and the window itself finish drawing
            self.ctx.check_stop()
            note = f" · {blocked} requests that could change data were blocked" if blocked else ""
            return _photo(self.screen, frame, _now() + note)
        finally:
            context.close()

    def _leaves(self, request):
        """Whether the page itself, rather than a frame inside it, is going to another site."""
        from playwright.sync_api import Error
        if not request.is_navigation_request() or self.ctx.client.in_scope(request.url):
            return False
        try:
            return not request.frame.parent_frame
        except Error:  # a new window, which has no frame yet
            return True

    def _fetch(self, url):
        """Get something a page asks for, from the target or from another host as a normal browser would."""
        for _ in range(5):
            if self.ctx.client.in_scope(url):
                response = self.ctx.client.get(url, wait=MAX_WAIT)
            else:
                target = parse_target(url)
                if _is_private(target.host) and not _is_private(self.ctx.target.host):
                    raise OutOfScope(url)  # a public site has no business in the tester's own network
                if target.host not in self.outside:
                    self.outside[target.host] = Client(target, rate=100, stop=self.ctx.client.stop)
                response = self.outside[target.host].get(url, wait=MAX_WAIT)
            if not response.is_redirect:
                break
            url = join(response.url, response.headers["Location"])
        return response

    def _live(self, url):
        if url not in self.responses:
            self.responses[url] = self.ctx.client.get(url), _now()
        return self.responses[url]

    def _source(self, url, text):
        """The page's source with the first line of some text selected."""
        lines = [line.strip() for line in text.split("\n") if line.strip()]
        return self._window(url, lines[0][:100], source=True) if lines else None

    def _key(self, finding):
        """The leaked key where it stands in the file, or None if it is no longer there."""
        response, _ = self._live(finding.url)
        is_page = "html" in response.headers.get("Content-Type", "")
        if not is_page:
            response.encoding = "utf-8"
        text = response.text
        for place in find_keys(text).get((finding.kind, finding.param), []):
            numbers = re.match(r"line (\d+), column (\d+):.*?(\d+) characters", place).groups()
            line, column, length = map(int, numbers)
            key = text.split("\n")[line - 1][column - 1:column - 1 + length]
            return self._window(finding.url, key, source=is_page)

    def _cookie(self, finding):
        """The response that sets the cookie, or None if none does any more. It may be a redirect."""
        setter = re.search(r"^Set by (\S+)( for a visitor without the login)?", finding.evidence, re.M)
        address, without = setter.groups() if setter else (finding.url, None)
        if "[hidden]" in address:
            return None
        live = (self.ctx.client.get(address, login=False), _now()) if without else self._live(address)
        for response in (*live[0].history, live[0]):
            for kind, shown, name in weak_cookies(response):
                if (kind, name) == (finding.kind, finding.param):
                    return self._headers(response.url, shown, note=(f"Cookie {name}", f"{FLAGS[kind]} is not set"),
                                         live=(response, live[1]))

    def _headers(self, url, important, absent=None, note=None, sent=None, live=None):
        """The headers the server sent. Lines that occur in important are marked, and so is the one that is absent."""
        response, when = live or ((self.ctx.client.get(url, headers=sent), _now()) if sent else self._live(url))
        rows = []
        for name, value in response.raw.headers.items():
            if name.lower() == "set-cookie":
                value = hide_cookie(value).removeprefix("Set-Cookie: ")
            found = name in important if isinstance(important, tuple) else (
                important.search(value) if isinstance(important, re.Pattern) else f"{name}: {value}" in important)
            rows.append(self._row(name, value, "found" if found else ""))
        if absent and absent not in response.headers:
            note = absent, "not sent by the server"
        if note:
            rows.append(self._row(*note, "absent"))
        request = "".join(self._row(*pair) for pair in [("GET", response.url), *(sent or {}).items()])
        status = f"{response.status_code} {response.reason or ''}"
        self.paper.set_content(f"<!DOCTYPE html><style>{STYLE}</style><h2>Request</h2><table>{request}</table>"
                               f"<h2>Response: {self._safe(status)}</h2><table>{''.join(rows)}</table>")
        return _caption(QImage.fromData(self.paper.locator("body").screenshot()), when)

    def _row(self, name, value, mark=""):
        return f"<tr class='{mark}'><td>{self._safe(name)}</td><td>{self._safe(value)}</td></tr>"

    def _version(self, name, version):
        """The place where the site itself gives the version away, or None if it is not found."""
        # The name must come just before the number, or an unrelated number would pass as proof.
        word = re.escape(name.split()[0])
        clue = re.compile(rf"{word}(?:(?!{word}).){{0,60}}?(?<![\d.]){re.escape(version)}(?!\d)", re.I)
        for url, text in self.ctx.scripts:
            if match := clue.search(text):
                return self._window(url, match[0])
        for page in self.ctx.pages:
            if match := clue.search(page.text):
                seen = clue.search(BeautifulSoup(page.text, "html.parser").get_text(" "))
                return seen and self._window(page.url, seen[0]) or self._window(page.url, match[0], source=True)
        missing = urljoin(self.ctx.target.url, "/" + secrets.token_hex(8))  # many servers sign their error pages
        if match := clue.search(BeautifulSoup(self._live(missing)[0].text, "html.parser").get_text()):
            return self._window(missing, match[0])
        for page in self.ctx.pages:
            if any(clue.search(value) for value in page.headers.values()):
                return self._headers(page.url, clue)

    def _safe(self, text):
        return escape(self.ctx.client.session.redact(text))


# Selects the text as a person would with the mouse, and returns where it is inside the window.
FIND = """text => {
    getSelection().removeAllRanges();
    if (!window.find(text, true)) return null;
    const range = getSelection().getRangeAt(0);
    const node = range.startContainer.nodeType === 1 ? range.startContainer : range.startContainer.parentElement;
    let box = range.getBoundingClientRect();
    if (box.top < 0 || box.bottom > innerHeight || box.left < 0 || box.right > innerWidth) {
        node.scrollIntoView({block: 'center'});
        box = range.getBoundingClientRect();
        scrollBy(Math.max(0, box.left - 200), box.top - innerHeight / 3);
        box = range.getBoundingClientRect();
    }
    return [box.left, box.top + outerHeight - innerHeight, box.width, box.height];
}"""


def _photo(screen, frame, text):
    """Read the virtual screen, which is a file in X's own image format, and frame the evidence in red."""
    data = screen.read_bytes()
    header = struct.unpack(">25I", data[:100])
    start, width, height, stride = header[0] + header[19] * 12, header[4], header[5], header[12]
    image = QImage(data[start:start + stride * height], width, height, stride, QImage.Format.Format_RGB32).copy()
    if frame:
        painter = QPainter(image)
        painter.setPen(QPen(QColor("#e00000"), 3))
        painter.drawRect(QRect(*map(round, frame)).adjusted(-6, -5, 6, 5))
        painter.end()
    return _caption(image, text)


def _caption(image, text):
    """Add the time below the picture, outside it, and return a PNG."""
    result = QImage(image.width(), image.height() + 28, QImage.Format.Format_RGB32)
    result.fill(QColor("#212b28"))
    painter = QPainter(result)
    painter.drawImage(0, 0, image)
    painter.setPen(QColor("#ffffff"))
    font = painter.font()
    font.setPixelSize(14)
    painter.setFont(font)
    painter.drawText(QRect(12, image.height(), image.width() - 24, 28), Qt.AlignmentFlag.AlignVCenter,
                     f"{text} · KTScan")
    painter.end()
    buffer = QBuffer()
    buffer.open(QBuffer.OpenModeFlag.WriteOnly)
    result.save(buffer, "PNG")
    return bytes(buffer.data())


def _now():
    return datetime.now().astimezone().strftime("Captured %Y-%m-%d %H:%M:%S %Z")


def _is_private(host):
    # shortcut: the name is looked up again to connect, so a DNS server that changes its answer could get past this.
    # Connect to the address checked here if hostile targets become common.
    return any(not ipaddress.ip_address(info[4][0].partition("%")[0]).is_global
               for info in socket.getaddrinfo(host, None))


def _risky(url):
    """A page's own script must not log out or delete something either."""
    path, _, query = unquote(url).partition("?")
    return bool(RISKY.search(f"{path}?{query}")) and not FILES.search(path)
