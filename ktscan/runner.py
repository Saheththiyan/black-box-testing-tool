"""Runs scans in the background, one job at a time, so the window never freezes."""
import threading

import requests
from PySide6.QtCore import QObject, Signal

from . import screenshots, zap
from .checks import CHECKS, Context
from .lookup import Lookup
from .net import Client, OutOfScope, Stopped


class Job(QObject):
    log = Signal(str)
    finding = Signal(object)
    technology = Signal(str, str, str, str)  # name, version, cpe, source
    page = Signal(str, str)  # address, and how it looks without the login (see _Crawl._access)
    coverage = Signal(object)  # what was checked and what was not, for the report
    screenshot = Signal(object, object)  # finding and PNG bytes
    progress = Signal(int, int, str)
    finished = Signal(str, str)  # status (done, failed, stopped) and a message for the user

    def __init__(self, key, title, scan_id):
        super().__init__()
        self.key, self.title, self.scan_id = key, title, scan_id

    def start(self):
        raise NotImplementedError

    def stop(self):
        raise NotImplementedError


class ThreadJob(Job):
    """A job written in Python. Subclasses implement work() and return the closing message."""

    def __init__(self, key, title, scan_id):
        super().__init__(key, title, scan_id)
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stopping.set()

    def _run(self):
        try:
            result = "done", self.work()
        except Stopped:
            result = "stopped", "Stopped."
        except ScanError as error:
            result = "failed", str(error)
        except Exception as error:  # a crash must show in the window, not leave the job "running" forever
            result = "failed", f"Unexpected error: {type(error).__name__}: {error}"
        self.finished.emit(*result)


class ScanError(Exception):
    """A failure with a message written for the user."""


def explain(error):
    if isinstance(error, requests.exceptions.ConnectTimeout):
        return "The site did not answer in time."
    if isinstance(error, requests.exceptions.SSLError):
        return "The secure connection failed. If the site has no HTTPS, start the URL with http://."
    if "NameResolution" in str(error) or "getaddrinfo" in str(error):
        return "The host name could not be found. Check the spelling and your network."
    if isinstance(error, requests.exceptions.ConnectionError):
        return "Could not connect. Check the address and port, and that the site is running."
    return f"The request failed: {error}"


class ChecksJob(ThreadJob):
    """The Python checks that run when a URL is scanned."""

    def __init__(self, scan_id, target, session, rate, nvd_key="", max_pages=30, take_screenshots=True, deep=False):
        super().__init__("checks", "Python checks", scan_id)
        self.lookup = Lookup(nvd_key, self.stopping, self.log.emit)
        self.client = Client(target, session, rate, self.stopping)
        self.max_pages = max_pages
        self.take_screenshots = take_screenshots
        self.deep, self.rate, self.deep_result = deep, rate, "Not run"

    def work(self):
        found = {}

        def add(finding):
            found.setdefault((finding.kind, finding.url, finding.param), finding)
            self.finding.emit(finding)
        ctx = Context(self.client, add, self.log.emit, self.technology.emit, self.lookup,
                      self.page.emit, self.max_pages)
        checks = {label: "Not reached" for label, _ in CHECKS}
        try:
            return self._run_checks(ctx, found, checks)
        finally:  # a scan that was stopped needs this most
            self.coverage.emit({"login": bool(self.client.session), "checks": checks, "skipped": ctx.skipped,
                                "gaps": list(dict.fromkeys(ctx.gaps)), "forms": sorted(ctx.forms),
                                "deep": self.deep_result if self.deep else None})

    def _run_checks(self, ctx, found, checks):
        session = self.client.session
        self.progress.emit(0, len(CHECKS), "Connecting")
        try:
            home = ctx.home
        except requests.RequestException as error:
            raise ScanError(session.redact(explain(error))) from None
        location = home.headers.get("Location", "")
        if home.is_redirect and not self.client.in_scope(requests.compat.urljoin(home.url, location)):
            raise ScanError(f"This address redirects to {location}, a different host. "
                            "Scan that address instead if you are authorised to test it.")
        for number, (label, check) in enumerate(CHECKS):
            self.progress.emit(number, len(CHECKS), label)
            self.log.emit(f"{label}…")
            try:
                check(ctx)
                checks[label] = "Done"
            except (requests.RequestException, OutOfScope, OSError) as error:
                checks[label] = f"Could not finish: {session.redact(str(error))[:200]}"
                self.log.emit(f"{label} could not finish: {session.redact(str(error))}")
        message = self._session_after(ctx, home)
        if self.deep:
            message += " " + self._deep_scan(ctx)
        if self.take_screenshots:
            self.progress.emit(len(CHECKS), len(CHECKS), "Taking screenshots")
            self.log.emit("Taking screenshots…")
            try:
                screenshots.take(ctx, found.values(), self.screenshot.emit)
            except screenshots.ScreenshotError as error:
                self.log.emit(str(error))
                message += f" No screenshots: {error}"
            except Stopped:  # every check has finished, so the scan itself is complete
                message += " You stopped it before all screenshots were taken."
        self.progress.emit(len(CHECKS), len(CHECKS), "Finished")
        return message

    def _deep_scan(self, ctx):
        """Run OWASP ZAP's active scan. Its failure is logged, not raised, so the normal results still stand."""
        self.log.emit("Deep scan (OWASP ZAP): sending test attacks…")
        try:
            self.deep_result = zap.scan(ctx, self.rate,
                                        lambda stage, done: self.progress.emit(done, 100, f"Deep scan: {stage}"))
            self.log.emit(f"Deep scan: {self.deep_result}")
            return f"Deep scan: {self.deep_result}"
        except Stopped:
            self.deep_result = "You stopped it, so some test attacks were not sent."
            raise
        except zap.ZapError as error:
            self.deep_result = f"Could not run: {error}"
            self.log.emit(f"Deep scan could not run: {error}")
            return f"Deep scan could not run: {error}"

    def _session_after(self, ctx, home):
        if self.client.session:
            if not {"login", "changes"} & set(ctx.access):
                return ("Finished, but no page was different with the login. It may have expired, so check it with "
                        "Test session.")
            after = self.client.get(self.client.target.url)
            if (after.status_code, after.url) != (home.status_code, home.url):
                return "Finished, but the login session seems to have ended during the scan. Results may be incomplete."
        return "Finished."


class ScreenshotJob(ThreadJob):
    """Takes the screenshot of one finding again."""

    def __init__(self, scan_id, target, session, rate, finding):
        super().__init__("screenshot", "Screenshot", scan_id)
        self.client = Client(target, session, rate, self.stopping)
        self.wanted = finding

    def work(self):
        images, messages = [], []
        ctx = Context(self.client, None, messages.append, max_pages=1)
        try:
            screenshots.take(ctx, [self.wanted], lambda _, image: images.append(image))
        except screenshots.ScreenshotError as error:
            raise ScanError(str(error)) from None
        if not images:
            raise ScanError(messages[-1])
        self.screenshot.emit(self.wanted, images[0])
        return "Screenshot saved."


class SessionTest(ThreadJob):
    """Compares the page with and without the pasted login."""

    def __init__(self, target, session):
        super().__init__("session", "Session test", 0)
        self.client = Client(target, session, stop=self.stopping)

    def work(self):
        try:
            plain = self.client.get(self.client.target.url, login=False)
            logged_in = self.client.get(self.client.target.url)
        except requests.RequestException as error:
            raise ScanError(explain(error)) from None
        if logged_in.status_code in (401, 403):
            raise ScanError(f"The site refused this session (status {logged_in.status_code}).")
        if (plain.status_code, plain.url) != (logged_in.status_code, logged_in.url):
            return "Session works: the page changes when logged in."
        if abs(len(plain.content) - len(logged_in.content)) > 40:
            return "Session probably works: the page content differs when logged in."
        raise ScanError("No difference with or without this session. Try the URL of a page that needs login.")


class Runner(QObject):
    """A queue that runs one job at a time."""
    changed = Signal()

    def __init__(self):
        super().__init__()
        self.current = None
        self.queue = []

    def submit(self, job):
        self.queue.append(job)
        self._next()

    def is_active(self, key):
        return any(job.key == key for job in [self.current, *self.queue] if job)

    def cancel(self, key):
        """Stop the job if it is running, or take it out of the queue."""
        for job in [j for j in self.queue if j.key == key]:
            self.queue.remove(job)
            job.finished.emit("stopped", "Removed from the queue.")
        if self.current and self.current.key == key:
            self.current.stop()
        self.changed.emit()

    def cancel_all(self):
        for job in [*self.queue, self.current]:
            if job:
                self.cancel(job.key)

    def _next(self):
        if not self.current and self.queue:
            self.current = self.queue.pop(0)
            self.current.finished.connect(self._done)
            self.current.start()
        self.changed.emit()

    def _done(self):
        self.current = None
        self._next()
