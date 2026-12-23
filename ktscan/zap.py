"""The optional deep scan: drives OWASP ZAP, which sends test attacks to the target and fills in its forms.

ZAP sends its own requests, so the limits that ctx.client gives every other check are set up inside ZAP here: only
the site's own origin, the same request limit, and none of the addresses that could log out or delete something.
"""
import atexit
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import requests

from .issues import Finding
from .net import Stopped, parse_target

START_SECONDS = 180  # an old computer needs a while to start Java
SPIDER_MINUTES, MAX_MINUTES = 5, 60
SOURCE = "OWASP ZAP"
MISSING = "The deep scan needs OWASP ZAP. Install it with: sudo apt install zaproxy."
# Rules left out: those that try to crash the server (30001, 30002, 40044), the one that opens its own browser and so
# escapes the limits above (40026), and those that repeat KTScan's own checks or only inform.
LEFT_OUT = "30001,30002,40044,40026,0,40034,10047,10058,10104,10106"
# What may not follow the origin. Wider than crawl.RISKY, because everything that this lets through is attacked.
KEEP_OFF = (r"[/?#].*(?i:(?:log|sign)[-_ ]?(?:out|off)|delete|remove|destroy|drop|unsubscribe|cancel|revoke|reset|disable"
            r"|deactivate|purge|end[-_ ]?session|(?:change|update|new|set)[-_ ]?pass).*")

_TAKEOVER = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
_READ = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
_VISITOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"
_LIMITED = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
_MINOR = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"
VECTORS = {"78": _TAKEOVER, "89": _TAKEOVER, "94": _TAKEOVER, "98": _TAKEOVER, "1336": _TAKEOVER, "22": _READ,
           "611": _READ, "643": _READ, "79": _VISITOR, "601": _VISITOR, "113": _VISITOR}
BY_RISK = {"High": _READ, "Medium": _LIMITED, "Low": _MINOR}  # for any other weakness


class ZapError(Exception):
    """The deep scan cannot run or go on. The message is written for the user."""


def program():
    return shutil.which("zaproxy")


class _Zap:
    def __init__(self, port, key):
        self.address = f"http://127.0.0.1:{port}/JSON/"
        self.http = requests.Session()
        self.http.trust_env = False
        self.http.headers["X-ZAP-API-Key"] = key

    def call(self, path, **values):
        """One API call, such as 'spider/action/scan'. Values go in the body, because URLs end up in logs."""
        try:
            response = self.http.request("POST" if values else "GET", f"{self.address}{path}/", data=values, timeout=60)
            answer = response.json()
        except (requests.RequestException, ValueError):
            raise ZapError(f"OWASP ZAP stopped answering ({path}).") from None
        if response.status_code != 200:
            raise ZapError(f"OWASP ZAP refused a step ({path}): {answer.get('message', response.status_code)}.")
        return answer

    def number(self, path, **values):
        return int(next(iter(self.call(path, **values).values())))


@contextmanager
def _running(ctx):
    if not program():
        raise ZapError(MISSING)
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    key = secrets.token_hex(16)
    # ZAP keeps every response here, so the folder is private and is deleted afterwards.
    with tempfile.TemporaryDirectory(prefix="ktscan-zap-", ignore_cleanup_errors=True) as folder:
        settings = Path(folder, "settings")
        settings.write_text(f"api.key={key}\n")  # not on the command line, where other users could see it
        command = [program(), "-daemon", "-silent", "-host", "127.0.0.1", "-port", str(port), "-dir",
                   str(Path(folder, "home")), "-configfile", str(settings)]
        # The attacks must end with KTScan, even if it crashes; setpriv kills ZAP if this process dies.
        if setpriv := shutil.which("setpriv"):
            command = [setpriv, "--pdeathsig", "KILL", *command]
        with subprocess.Popen(command, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            atexit.register(process.kill)  # closing the window ends this thread without running what follows
            try:
                zap, end = _Zap(port, key), time.monotonic() + START_SECONDS
                while True:
                    ctx.check_stop()
                    try:
                        zap.call("core/view/version")
                        break
                    except ZapError:
                        if process.poll() is not None or time.monotonic() > end:
                            raise ZapError("OWASP ZAP did not start.") from None
                        time.sleep(0.5)
                yield zap
            finally:
                process.kill()
                atexit.unregister(process.kill)


def _site(ctx):
    """Where the pages are, which is not the entered address if that redirects, such as from http to https."""
    return parse_target(ctx.home.url)


def _prepare(ctx, zap, rate):
    """Set the limits before the first request goes out."""
    site = _site(ctx)
    inside, keep_off = re.escape(site.origin) + r"(?:[/?#].*)?", re.escape(site.origin) + KEEP_OFF
    zap.call("core/action/setMode", mode="protect")  # ZAP then refuses to attack anything outside the context
    context = zap.call("context/action/newContext", contextName="target")["contextId"]
    zap.call("context/action/includeInContext", contextName="target", regex=inside)
    zap.call("context/action/excludeFromContext", contextName="target", regex=keep_off)
    for part in ("spider", "ascan"):
        zap.call(f"{part}/action/excludeFromScan", regex=keep_off)
    zap.call("network/action/addRateLimitRule", description="KTScan", enabled="true", matchRegex="true",
             matchString=".*", requestsPerSecond=rate, groupBy="rule")
    # As in net.Client, a login captured over HTTPS is not repeated over plain HTTP.
    login = {} if (ctx.target.scheme, site.scheme) == ("https", "http") else ctx.client.session.headers
    for name, value in login.items():
        zap.call("replacer/action/addRule", description=name, enabled="true", matchType="REQ_HEADER",
                 matchRegex="false", matchString=name, replacement=value, url=inside)
    zap.call("pscan/action/setEnabled", enabled="false")  # KTScan does the checks that only look
    zap.call("ascan/action/disableScanners", ids=LEFT_OUT)
    zap.call("ascan/action/setOptionThreadPerHost", Integer=4)
    zap.call("ascan/action/setOptionMaxScanDurationInMins", Integer=MAX_MINUTES)
    zap.call("ascan/action/setOptionMaxRuleDurationInMins", Integer=max(1, MAX_MINUTES // 4))
    zap.call("spider/action/setOptionMaxDuration", Integer=SPIDER_MINUTES)
    zap.call("spider/action/setOptionPostForm", Boolean="true")
    return context


def _wait(ctx, zap, part, scan, on_progress):
    while (done := zap.number(f"{part}/view/status", scanId=scan)) < 100:
        on_progress(done)
        if ctx.client.stop.wait(1):
            raise Stopped


def scan(ctx, rate, on_progress):
    """Attack the pages the crawl found and the forms on them. Returns a sentence for the report.

    What was found so far is kept if the user stops it or ZAP fails."""
    with _running(ctx) as zap:
        context = _prepare(ctx, zap, rate)
        origin = _site(ctx).origin
        for page in ctx.pages:
            ctx.check_stop()
            if re.fullmatch(re.escape(origin) + KEEP_OFF, page.url):
                ctx.skip("Left out of the deep scan, because test attacks there could change data", page.url)
            else:
                zap.call("core/action/accessUrl", url=page.url, followRedirects="false")
        try:
            on_progress("Finding forms", 0)
            ctx.attacked = True
            spider = zap.call("spider/action/scan", url=origin + "/", contextName="target")["scan"]
            _wait(ctx, zap, "spider", spider, lambda done: on_progress("Finding forms", done))
            on_progress("Sending test attacks", 0)
            started = time.monotonic()
            attack = zap.call("ascan/action/scan", contextId=context, recurse="true")["scan"]
            _wait(ctx, zap, "ascan", attack, lambda done: on_progress("Sending test attacks", done))
            if unfinished := _unfinished(zap, attack):
                ctx.gap(f"Test attacks that ran out of time: {', '.join(unfinished)}.")
            minutes = (time.monotonic() - started) / 60
        finally:
            _report(ctx, zap)
        if minutes >= MAX_MINUTES:
            return f"Stopped at its limit of {MAX_MINUTES} minutes, so some tests were not run."
        return f"Finished after {max(1, round(minutes))} minute(s)."


def _unfinished(zap, attack):
    """Names of the rules that a time limit cut short."""
    hosts = zap.call("ascan/view/scanProgress", scanId=attack)["scanProgress"]
    plugins = [plugin["Plugin"] for host in hosts if isinstance(host, dict) for plugin in host["HostProcess"]]
    return [name for name, _, _, state, *_ in plugins if state != "Complete"]


def _report(ctx, zap):
    try:
        alerts = zap.call("alert/view/alerts", contextName="target")["alerts"]
    except ZapError as error:
        return ctx.gap(str(error))
    groups = {}
    for alert in alerts:
        if alert["risk"] in BY_RISK and alert["confidence"] != "False Positive":
            address = urlunsplit(urlsplit(alert["url"])._replace(query="", fragment=""))
            groups.setdefault((alert["pluginId"], address, alert["param"]), []).append(alert)
    for (plugin, address, param), found in groups.items():
        ctx.add(_finding(ctx.client.session.redact, plugin, address, param, found))


def _finding(redact, plugin, address, param, found):
    first = found[0]
    lines = [f"{first['method']} {first['url']}"]
    lines += [f"{name}: {first[key][:600]}" for name, key in (
        ("Field", "param"), ("Sent", "attack"), ("Seen in the response", "evidence"), ("Details", "other"))
        if first.get(key)]
    if len(found) > 1:
        lines.append(f"{len(found) - 1} more request(s) to this address gave the same result.")
    cwe = first["cweid"]
    return Finding(
        kind=f"zap-{plugin}", title=first["name"], category="Found by test attacks", url=redact(address),
        evidence=redact("\n".join(lines))[:4000], source=SOURCE, fix=first["solution"].strip(),
        cwe=f"CWE-{cwe}" if cwe.isdigit() and cwe != "0" else "", param=redact(param),
        vector=VECTORS.get(cwe, BY_RISK[first["risk"]]) if first["risk"] != "Low" else _MINOR,
        confidence="Unconfirmed" if first["confidence"] == "Low" else "Likely")
