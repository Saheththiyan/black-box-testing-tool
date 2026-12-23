"""Takes one screenshot per finding as evidence, with the address and time on the image.

The browser has no network access of its own. Requests to the target are answered through ctx.client, so the request
limit and Stop button apply to them as well. Content from other hosts is fetched for it without the pasted login.
Reports are for the owner of the site, so secrets the site exposes are shown. The tester's own login is not.
"""
import base64
import ipaddress
import os
import re
import shutil
import socket
import time
from contextlib import contextmanager
from datetime import datetime
from html import escape
from urllib.parse import unquote, urljoin

import requests

from .checks.crawl import FILES, RISKY
from .checks.headers import hide_cookie
from .checks.leaked_keys import find_keys
from .issues import COOKIES, HEADERS
from .net import Client, OutOfScope, parse_target

BROWSERS = ("chromium", "google-chrome")
SANDBOX = True
# Routing covers what a page loads. These stop what it does not: preconnects, WebRTC and anything new.
LOCKDOWN = {"args": ["--host-resolver-rules=MAP * ~NOTFOUND", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                     "--force-webrtc-ip-handling-policy"],
            "proxy": {"server": "http://127.0.0.1:9", "bypass": "<-loopback>"}}
VIEW = {"width": 1280, "height": 800}
MAX_LINES = 15  # of written evidence; a list of 100 CVEs would make an image nobody can read
MAX_REQUESTS, MAX_SECONDS, MAX_WAIT = 300, 25, 3  # for one page; the last is for each request

# Issues that can be seen on the page itself.
ON_PAGE = {"error-trace", "exposed-env", "exposed-git", "exposed-status", "listing", "login-http", "no-https", "robots"}

STYLE = """
* { box-sizing: border-box; } body { margin: 0; width: 1280px; background: #fff; color: #17211e;
    font: 16px/1.5 system-ui, "DejaVu Sans", sans-serif; }
.bar { background: #212b28; color: #fff; padding: 12px 18px; } .url, pre { overflow-wrap: anywhere; }
.url { background: #fff; color: #17211e; border-radius: 7px; padding: 7px 12px; font-size: 17px; }
.time { font-size: 14px; margin-top: 7px; } img { display: block; width: 1280px; } main { padding: 8px 22px 18px; }
h1 { font-size: 21px; margin: 12px 0; } h2 { font-size: 16px; margin: 18px 0 6px; }
pre { margin: 0; background: #f0f3f2; border-radius: 7px; padding: 12px 14px; white-space: pre-wrap;
      font: 15px/1.55 "DejaVu Sans Mono", monospace; }
mark { background: #ffd84d; color: #17211e; font-weight: 700; }
"""


class ScreenshotError(Exception):
    """No screenshots can be taken. The message is written for the user."""


@contextmanager
def _open_browser():
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError:
        raise ScreenshotError("Screenshots need a new component. Run ./install.sh again to add it.") from None
    program = next(filter(None, map(shutil.which, BROWSERS)), None)
    if not program:
        raise ScreenshotError("Screenshots need Chromium. Run ./install.sh again to add it.")
    if SANDBOX and os.geteuid() == 0:
        raise ScreenshotError("Screenshots are off while the app runs as root, because the browser cannot protect "
                              "itself there. Start the app as a normal user.")
    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(executable_path=program, chromium_sandbox=SANDBOX, **LOCKDOWN)
        except Error as error:
            reason = error.message.splitlines()[0]
            raise ScreenshotError(f"The browser for screenshots did not start: {reason}") from None
        yield browser


def take(ctx, findings, on_image, started):
    """Call on_image(finding, PNG) for each finding. One that fails is logged and the rest carry on."""
    with _open_browser() as browser:
        from playwright.sync_api import Error
        camera = _Camera(ctx, browser, started)
        for finding in findings:
            ctx.check_stop()
            try:
                on_image(finding, camera.shoot(finding))
            except (Error, requests.RequestException, OutOfScope) as error:
                ctx.check_stop()
                reason = ctx.client.session.redact(str(error)).partition("\n")[0]
                ctx.log(f"No screenshot of “{finding.title}”: {reason}")


class _Camera:
    def __init__(self, ctx, browser, started):
        self.ctx, self.browser, self.started = ctx, browser, started
        self.paper = browser.new_context(java_script_enabled=False, viewport=VIEW).new_page()
        self.responses = {}  # url: (response, time)
        self.outside = {}  # host: client without the login

    def shoot(self, finding):
        url = finding.url
        if finding.kind == "error-trace":  # reported for the whole site, but seen at one address
            url = re.match(r"Requested (\S+)|", finding.evidence)[1] or url
        if "[hidden]" not in url:  # otherwise the real address held a login secret and was not stored
            if finding.kind in ON_PAGE:
                image = self._page(url)
                if image:
                    return image
            elif finding.category == COOKIES or finding.kind == "banner" or (
                    finding.category == HEADERS and not finding.kind.startswith("cors")):
                return self._response(finding, url, lambda line: line in finding.evidence)
            elif finding.kind in ("leaked-key", "google-key"):
                image = self._key(finding)
                if image:
                    return image
            elif detected := re.match(r"(.+?) (\S+) was detected", finding.evidence):
                image = self._version(finding, *detected.groups())
                if image:
                    return image
        return self._draw(url, f"Found by the scan started {self.started}", self._text(finding))

    # What to show

    def _page(self, url):
        """The page as a browser shows it, or None if it leaves the target."""
        response = self.ctx.client.get(url)
        if response.is_redirect:
            return None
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
            if requested == 1 and "html" not in kind:
                kind = "text/plain; charset=utf-8"  # show it instead of downloading it
            # Pages can echo the login back. Latin-1 maps every byte, so nothing else changes.
            body = self.ctx.client.session.redact(found.content.decode("latin-1")).encode("latin-1")
            headers = {"Content-Type": kind}
            if shared := found.headers.get("Access-Control-Allow-Origin"):  # fonts and modules need it
                headers["Access-Control-Allow-Origin"] = shared
            # The browser cannot be handed a redirect.
            route.abort() if found.is_redirect else route.fulfill(status=found.status_code, body=body, headers=headers)

        from playwright.sync_api import TimeoutError
        context = self.browser.new_context(viewport=VIEW, service_workers="block", accept_downloads=False)
        try:
            context.route("**/*", answer)
            context.route_web_socket("**/*", lambda socket: socket.close())
            page = context.new_page()
            try:
                page.goto(response.url, timeout=MAX_SECONDS * 1000)
                page.wait_for_timeout(500)  # lets scripts draw the page
            except TimeoutError:
                pass  # show what has loaded
            self.ctx.check_stop()
            if not self.ctx.client.in_scope(page.url):
                return None
            picture = base64.b64encode(page.screenshot(animations="disabled", timeout=10000)).decode()
            note = f" · {blocked} requests that could change data were blocked" if blocked else ""
            return self._draw(page.url, _now() + note, f'<img src="data:image/png;base64,{picture}">')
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
            url = urljoin(response.url, response.headers["Location"])
        return response

    def _live(self, url):
        if url not in self.responses:
            self.responses[url] = self.ctx.client.get(url), _now()
        return self.responses[url]

    def _key(self, finding):
        """The leaked key where it stands in the file, or None if it is no longer there."""
        response, when = self._live(finding.url)
        if "javascript" in response.headers.get("Content-Type", ""):
            response.encoding = "utf-8"
        text, shown = response.text, []
        lines = text.split("\n")
        for place in find_keys(text).get((finding.kind, finding.param), [])[:20]:
            numbers = re.match(r"line (\d+), column (\d+):.*?(\d+) characters", place).groups()
            line, column, length = map(int, numbers)
            start = sum(len(before) + 1 for before in lines[:line - 1]) + column - 1
            end = start + length
            shown.append(f"<h2>Line {line}</h2><pre>{self._safe(text[max(0, start - 60):start])}"
                         f"<mark>{self._safe(text[start:end])}</mark>{self._safe(text[end:end + 120])}</pre>")
        return self._draw(response.url, when, self._text(finding) + "".join(shown)) if shown else None

    def _response(self, finding, url, important):
        """The status line and headers the server sent, with the important lines highlighted."""
        response, when = self._live(url)
        lines = [hide_cookie(value) if name.lower() == "set-cookie" else f"{name}: {value}"
                 for name, value in response.raw.headers.items()]
        shown = "\n".join(f"<mark>{self._safe(line)}</mark>" if important(line) else self._safe(line)
                          for line in lines)
        return self._draw(response.url, when, self._text(finding) + "<h2>Response from the server</h2><pre>"
                          f"{response.status_code} {self._safe(response.reason or '')}\n{shown}</pre>")

    def _version(self, finding, name, version):
        """Where the site gives the version away, or None if that place is not found."""
        # The name must come just before the number, or an unrelated number would pass as proof.
        clue = re.compile(rf"{re.escape(name.split()[0])}.{{0,60}}?(?<![\d.]){re.escape(version)}(?!\d)", re.I | re.S)
        for page in self.ctx.pages:
            if any(clue.search(value) for value in page.headers.values()):
                return self._response(finding, page.url, clue.search)
        for url, text in [*self.ctx.scripts, *((page.url, page.text) for page in self.ctx.pages)]:
            if match := clue.search(text):
                line = text.count("\n", 0, match.start()) + 1
                return self._draw(url, f"Found by the scan started {self.started}", self._text(finding)
                                  + f"<h2>Found in this file, line {line}</h2>"
                                  f"<pre><mark>{self._safe(match[0])}</mark></pre>")

    # Drawing

    def _safe(self, text):
        return escape(self.ctx.client.session.redact(text))

    def _text(self, finding):
        lines = finding.evidence.split("\n")
        if len(lines) > MAX_LINES:
            lines[MAX_LINES:] = [f"… {len(lines) - MAX_LINES} more lines in the written evidence"]
        return f"<h1>{self._safe(finding.title)}</h1><pre>{self._safe(chr(10).join(lines))}</pre>"

    def _draw(self, url, when, content):
        content = content if content.startswith("<img") else f"<main>{content}</main>"
        self.paper.set_content(f"<!DOCTYPE html><style>{STYLE}</style><div class=bar><div class=url>{self._safe(url)}"
                               f"</div><div class=time>{escape(when)} · KTScan</div></div>{content}")
        return self.paper.locator("body").screenshot()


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
