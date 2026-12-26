"""Runs scans in the background, one job at a time, so the window never freezes."""
import re
import threading
from copy import deepcopy
from dataclasses import replace

import requests
from PySide6.QtCore import QObject, Signal

from . import screenshots, tools, zap
from .checks import CHECKS, Context
from .issues import EXPOSED
from .lookup import Lookup
from .net import Client, OutOfScope, Stopped, join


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


def connect(ctx):
    """Open the entered address, or say why it cannot be tested."""
    try:
        home = ctx.home
    except requests.RequestException as error:
        raise ScanError(ctx.client.session.redact(explain(error))) from None
    location = home.headers.get("Location", "")
    if home.is_redirect and not ctx.client.in_scope(join(home.url, location)):
        raise ScanError(f"This address redirects to {location}, a different host. "
                        "Scan that address instead.")
    return home


# ZAP's rules about files that must not be public.
ZAP_FILES = ("zap-40034", "zap-40035", "zap-41")


def _as_known(finding, found):
    """If a tool reports a file that KTScan's own checks already did, return it as that same issue."""
    if finding.kind.startswith("nuclei-") or finding.kind in ZAP_FILES:
        for issue in found:
            if issue.kind in EXPOSED and _file(issue.url) == _file(finding.url):
                return replace(finding, kind=issue.kind, url=issue.url, param=issue.param,
                               evidence=f"{finding.title}\n{finding.evidence}")
    return finding


def _file(url):
    """The address, or for anything inside a Git repository the repository."""
    url = re.sub(r"(?<!:)//+", "/", url.partition("?")[0])
    folder, git, _ = url.partition("/.git/")
    return folder + git


class ChecksJob(ThreadJob):
    """One scan: the Python checks, then the extra tools and the deep scan if they are ticked."""

    def __init__(self, scan_id, target, session, rate, nvd_key="", max_pages=30, take_screenshots=True, deep=False,
                 extra=None):
        super().__init__("checks", "Python checks", scan_id)
        self.nvd_key, self.extra = nvd_key, dict(extra or {})  # extra holds the settings of each tool to run
        self.client = Client(target, session, rate, self.stopping)
        self.max_pages = max_pages
        self.take_screenshots = take_screenshots
        self.deep, self.rate = deep, rate
        self.deep_result = {"done": False, "text": "Not reached."}

    def work(self):
        found, known = {}, set()  # known are the addresses seen so far

        def add(finding):
            finding = _as_known(finding, found.values())
            found.setdefault((finding.kind, finding.url, finding.param), finding)
            known.add(finding.url)
            self.finding.emit(finding)

        def page(url, access):
            known.add(url)
            self.page.emit(url, access)
        ctx = Context(self.client, add, self.log.emit, self.technology.emit, self._lookup(), page, self.max_pages)
        ctx.known = known
        checks = {label: "Not reached" for label, _ in CHECKS}
        runs = [{"tool": tools.TOOLS[key].title, "text": "Not reached.", "gaps": [],
                 "command": self._command(key, self.client.target, bool(self.client.session))} for key in self.extra]
        try:
            return self._run_checks(ctx, found, checks, runs)
        finally:  # a scan that was stopped needs this most
            self._cover(ctx, checks, runs)

    def _lookup(self):
        return Lookup(self.nvd_key, self.stopping, self.log.emit)

    def _cover(self, ctx, checks, runs):
        # A copy, because the window saves it while the scan goes on.
        self.coverage.emit(deepcopy({
            "login": bool(self.client.session), "checks": checks, "skipped": ctx.skipped,
            "gaps": list(dict.fromkeys(ctx.gaps)), "forms": sorted(ctx.forms), "tools": runs,
            "deep": self.deep_result | {"attacked": ctx.attacked} if self.deep else None}))

    def _run_checks(self, ctx, found, checks, runs):
        session = self.client.session
        self.progress.emit(0, len(CHECKS), "Connecting")
        home = connect(ctx)
        for number, (label, check) in enumerate(CHECKS):
            self.progress.emit(number, len(CHECKS), label)
            self.log.emit(f"{label}…")
            try:
                check(ctx)
                checks[label] = "Done"
            except (requests.RequestException, OutOfScope, OSError) as error:
                checks[label] = f"Could not finish: {session.redact(str(error))[:200]}"
                self.log.emit(f"{label} could not finish: {session.redact(str(error))}")
        message, notes = self._session_after(ctx, home), []
        if self.take_screenshots:  # before the tools and the deep scan, which can get blocked or leave test data
            self.progress.emit(len(CHECKS), len(CHECKS), "Taking screenshots")
            self.log.emit("Taking screenshots…")
            try:
                screenshots.take(ctx, found.values(), self.screenshot.emit)
            except screenshots.ScreenshotError as error:
                self.log.emit(str(error))
                notes.append(f"No screenshots: {error}")
            except Stopped:  # every check has finished, so the scan itself is complete
                if self.extra or self.deep:
                    raise
                return f"{message} You stopped it before all screenshots were taken."
        for number, (key, run) in enumerate(zip(self.extra, runs), 1):
            self._run_tool(key, run, ctx)
            notes.append(f"{run['tool']}: {run['text'].removeprefix('Finished. ')}")
            self.log.emit(notes[-1])
            self._cover(ctx, checks, runs[:number])  # so that its results show while the scan goes on
        if self.deep:
            notes.append(self._deep_scan(ctx))
        if (self.extra or self.deep) and message == "Finished.":  # they can end the login too
            message = self._session_after(ctx, home)
        self.progress.emit(len(CHECKS), len(CHECKS), "Finished")
        return " ".join([message, *notes])

    def _command(self, key, site, login):
        return self.client.session.redact(tools.command_text(key, self.extra[key], site, self.rate, login))

    def _run_tool(self, key, run, scan):
        """Run one extra tool and note in run how it went. Its failure is noted, not raised, as in _deep_scan."""
        self.progress.emit(0, 0, run["tool"])
        self.log.emit(f"{run['tool']}…")
        # Its own context, so that what the checks found is not looked up and listed again as the tool's.
        ctx = Context(self.client, scan.add, self.log.emit, self.technology.emit, self._lookup())
        ctx.known, ctx.known_software = scan.known, scan.technologies
        run["text"] = "Stopped early."
        try:
            if key != "ports":  # a port scan does not need the site to work
                connect(ctx)
                site = tools.site_of(ctx)
                self.extra[key] = tools.fit(key, ctx, self.extra[key])
                run["command"] = self._command(key, site, bool(tools.login_for(ctx, site)))
            run["text"] = self.client.session.redact(
                tools.run(key, ctx, self.extra[key], self.rate, self.progress.emit))
        except (ScanError, tools.ToolError, requests.RequestException, OutOfScope, OSError) as error:
            run["text"] = self.client.session.redact(str(error))
        finally:
            run["gaps"] = list(dict.fromkeys(ctx.gaps))

    def _deep_scan(self, ctx):
        """Run OWASP ZAP's active scan. Its failure is logged, not raised, so the normal results still stand."""
        self.progress.emit(0, 100, "Deep scan: starting OWASP ZAP")
        self.log.emit("Deep scan with OWASP ZAP…")
        try:
            text = zap.scan(ctx, self.rate, lambda stage, done: self.progress.emit(done, 100, f"Deep scan: {stage}"))
            self.deep_result = {"done": True, "text": text}
        except Stopped:
            self.deep_result = {"done": False, "text": "Stopped early."}
            raise
        except (zap.ZapError, OSError) as error:
            self.deep_result = {"done": False, "text": self.client.session.redact(str(error))}
        message = f"Deep scan: {self.deep_result['text']}"
        self.log.emit(message)
        return message

    def _session_after(self, ctx, home):
        if self.client.session:
            if not {"login", "changes"} & set(ctx.access):
                return ("Finished, but no page was different with the login. It may have expired, so check it with "
                        "Test session.")
            try:
                after = self.client.get(self.client.target.url)
            except requests.RequestException:
                return "Finished, but the site stopped answering at the end of the scan. Results may be incomplete."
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


class TemplatesJob(ThreadJob):
    """Downloads the templates that nuclei needs."""

    def __init__(self):
        super().__init__("templates", "nuclei templates", 0)

    def work(self):
        self.progress.emit(0, 0, "Downloading the nuclei templates")
        try:
            return tools.download_templates(self.stopping)
        except (tools.ToolError, OSError) as error:
            raise ScanError(str(error)) from None


class WordCount(ThreadJob):
    """Counts the words in a wordlist, which can take seconds for a big one."""
    counted = Signal(int, int)  # words, and how many were left out because they are risky

    def __init__(self, path):
        super().__init__("words", "Word count", 0)
        self.path = path

    def work(self):
        try:
            usable, risky = tools.read_words(self.path, self.stopping)
        except ValueError as error:
            raise ScanError(str(error)) from None
        self.counted.emit(len(usable), risky)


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
