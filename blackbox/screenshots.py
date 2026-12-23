"""Takes one screenshot per finding as evidence, with the address and time on the image.

The browser has no network access of its own: every request a page makes is answered through ctx.client, so the target
scope, request limit and Stop button apply to it as well.
"""
import base64
import os
import re
import shutil
import time
from contextlib import contextmanager
from datetime import datetime
from html import escape
from urllib.parse import unquote

import requests

from .checks.crawl import FILES, RISKY
from .checks.headers import hide_cookie
from .issues import COOKIES, HEADERS
from .net import OutOfScope

BROWSERS = ("chromium", "google-chrome")
SANDBOX = True
# Routing covers what a page loads. These stop what it does not: preconnects, WebRTC and anything new.
LOCKDOWN = {"args": ["--host-resolver-rules=MAP * ~NOTFOUND", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                     "--force-webrtc-ip-handling-policy"],
            "proxy": {"server": "http://127.0.0.1:9", "bypass": "<-loopback>"}}
VIEW = {"width": 1280, "height": 800}
MAX_REQUESTS, MAX_SECONDS, MAX_WAIT = 100, 25, 3  # for one page; the last is for each request

# Issues that can be seen on the page itself. Files that hold secrets are left out on purpose: .env, phpinfo and
# leaked keys get an image of the masked evidence instead.
ON_PAGE = {"error-trace", "exposed-git", "listing", "login-http", "no-https", "robots"}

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
            if request.method != "GET" or not self.ctx.client.in_scope(request.url) or _risky(request.url):
                blocked += 1
                return route.abort()
            path = request.url.partition("?")[0]
            if requested > MAX_REQUESTS or time.monotonic() > deadline or path in hanging:
                return route.abort()
            try:
                found = response if requested == 1 else self.ctx.client.get(request.url, wait=MAX_WAIT)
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
            # A redirect that leaves the target is not followed, and the browser cannot be handed one.
            route.abort() if found.is_redirect else route.fulfill(status=found.status_code, body=body,
                                                                  headers={"Content-Type": kind})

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
            note = f" · {blocked} requests that leave the site or send data were blocked" if blocked else ""
            return self._draw(page.url, _now() + note, f'<img src="data:image/png;base64,{picture}">')
        finally:
            context.close()

    def _response(self, finding, url, important):
        """The status line and headers the server sent, with the important lines highlighted."""
        if url not in self.responses:
            self.responses[url] = self.ctx.client.get(url), _now()
        response, when = self.responses[url]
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
                # Only the match itself is shown, because the code around it may hold keys.
                return self._draw(url, f"Found by the scan started {self.started}", self._text(finding)
                                  + f"<h2>Found in this file, line {line}</h2>"
                                  f"<pre><mark>{self._safe(match[0])}</mark></pre>")

    # Drawing

    def _safe(self, text):
        return escape(self.ctx.client.session.redact(text))

    def _text(self, finding):
        return f"<h1>{self._safe(finding.title)}</h1><pre>{self._safe(finding.evidence)}</pre>"

    def _draw(self, url, when, content):
        content = content if content.startswith("<img") else f"<main>{content}</main>"
        self.paper.set_content(f"<!DOCTYPE html><style>{STYLE}</style><div class=bar><div class=url>{self._safe(url)}"
                               f"</div><div class=time>{escape(when)} · Black Box Testing Tool</div></div>{content}")
        return self.paper.locator("body").screenshot()


def _now():
    return datetime.now().astimezone().strftime("Captured %Y-%m-%d %H:%M:%S %Z")


def _risky(url):
    """A page's own script must not log out or delete something either."""
    path, _, query = unquote(url).partition("?")
    return bool(RISKY.search(f"{path}?{query}")) and not FILES.search(path)
