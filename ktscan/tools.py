"""The optional extra tools: a port scan (RustScan, then nmap), ffuf, dirb and nuclei.

They send their own requests, so the limits that ctx.client gives every other check are set up here for each of them:
only the host of the scan, the same request limit, no address that could log out or delete something, and no login on
a command line, where other users of the computer could see it.
"""
import atexit
import gzip
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import tempfile
import zlib
from contextlib import suppress
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import quote
from xml.etree import ElementTree

import requests
from bs4 import BeautifulSoup

from . import db, zap
from .checks.crawl import _risky, words
from .checks.technology import versions
from .issues import Finding
from .lookup import clean_version, full_cpe
from .net import USER_AGENT, OutOfScope, Stopped, parse_target
from .scoring import score_vector

SPEEDS = {"gentle": 50, "normal": 250, "fast": 1000}  # ports a second when none of them answers
MAX_PORTS = 200  # that are looked at closely
MAX_WORDS, MAX_WORD = 1_000_000, 200
MAX_FOUND, MAX_LISTED = 5000, 300  # addresses a tool may find before it is stopped, and that are then checked
WORDLIST_FOLDERS = ("/usr/share/dirb/wordlists", "/usr/share/wordlists", "/usr/share/seclists/Discovery/Web-Content")
FOUND = "OPEN_PORTS"  # stands for the ports that RustScan finds, in the nmap command
# nuclei templates that change data, guess passwords, overload the server or send what they find to other sites.
LEFT_OUT_TAGS = ("intrusive,dos,fuzz,fuzzing,bruteforce,brute-force,default-login,credential-stuffing,token-spray,osint,"
                 "file-upload,fileupload")
NUCLEI_REQUESTS = 13_000  # roughly what a run without tags sends


class ToolError(Exception):
    """A tool cannot run or go on. The message is written for the user."""


@dataclass(frozen=True)
class Option:
    """One control on a tool's card. The type of its default decides which control it is."""
    name: str
    label: str
    default: object
    choices: tuple = ()  # (text, value) pairs
    limits: tuple = (0, 0)
    hint: str = ""


@dataclass(frozen=True)
class Tool:
    title: str
    program: str
    about: str
    options: tuple
    flags: dict  # what "More flags" accepts: the flag, and the pattern its value must match, or None if it has no value


_NUMBERS = r"[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*"
_NAMES = r"[A-Za-z0-9_*][A-Za-z0-9_*-]*(?:,[A-Za-z0-9_*][A-Za-z0-9_*-]*)*"  # no dots or slashes: it could name a file
_PATTERN = r"(?!-)[^\x00-\x1f]{1,200}"
_WORDLIST = Option("wordlist", "Wordlist", "/usr/share/dirb/wordlists/common.txt")
_EXTENSIONS = Option("extensions", "Extensions", "", hint="Optional, such as php,txt,bak")

TOOLS = {
    "ports": Tool(
        "Port scan", "nmap",
        "Looks for open ports on the site's host and names the software behind them. RustScan finds the ports quickly "
        "and nmap identifies them. Without RustScan, nmap does both. If the site is behind a CDN, this scans the CDN.",
        (Option("ports", "Ports", "common", (("Common (1,000)", "common"), ("All (65,535)", "all"),
                                             ("My own list", "own"))),
         Option("list", "My own list", "", hint="80,443,8000-8100"),
         Option("speed", "Speed", "gentle", (("Gentle", "gentle"), ("Normal", "normal"), ("Fast", "fast"))),
         Option("versions", "Detect versions", True)),
        {"--version-light": None, "--version-all": None, "--version-intensity": "[0-9]", "--max-retries": "[0-9]|10",
         "--scan-delay": "[0-9]{1,5}(?:ms|s)"}),
    "ffuf": Tool(
        "ffuf", "ffuf",
        "Guesses the names of files and folders from a wordlist. Uses the login if there is one.",
        (_WORDLIST, _EXTENSIONS, Option("threads", "Threads", 10, limits=(1, 40)),
         Option("codes", "Status codes to show", "200-299,301,302,307,308,401,403,405"),
         Option("depth", "Levels of folders to search", 0, limits=(0, 5))),
        dict.fromkeys(("-fc", "-fl", "-fs", "-fw", "-ml", "-ms", "-mw"), _NUMBERS)
        | dict.fromkeys(("-fr", "-mr"), _PATTERN) | dict.fromkeys(("-ft", "-mt"), "[<>][0-9]+")
        | dict.fromkeys(("-fmode", "-mmode"), "and|or")
        | {"-ignore-body": None, "-http2": None, "-p": r"[0-9]+(?:\.[0-9]+)?(?:-[0-9]+(?:\.[0-9]+)?)?",
           "-recursion-strategy": "default|greedy", "-timeout": "[0-9]{1,3}"}),
    "dirb": Tool(
        "dirb", "dirb",
        "Also guesses the names of files and folders, one request at a time. It always runs logged out, because dirb "
        "takes a login only on its command line, where other users of this computer could see it.",
        (_WORDLIST, _EXTENSIONS, Option("recursive", "Search inside the folders it finds", False)),
        {"-b": None, "-f": None, "-i": None, "-N": "[0-9]{3}", "-t": None, "-w": None}),
    "nuclei": Tool(
        "nuclei", "nuclei",
        "Tests for thousands of known flaws, using templates written by its community. Many of them send test "
        "attacks. Templates known to change data, guess passwords or contact other sites are left out, but KTScan "
        "cannot promise that it recognises all of them. "
        "Uses the login if there is one.",
        (Option("severity", "Severity", "low,medium,high,critical",
                (("Low and above", "low,medium,high,critical"), ("Medium and above", "medium,high,critical"),
                 ("High and above", "high,critical"),
                 ("All, also informational", "info,low,medium,high,critical,unknown"))),
         Option("tags", "Only these tags", "", hint="Optional, such as wordpress,cve"),
         Option("without", "Leave out these tags", "", hint="Optional")),
        {"-author": _NAMES, "-eid": _NAMES, "-id": _NAMES, "-mhe": "[0-9]{1,4}", "-nmhe": None, "-retries": "[0-5]",
         "-spm": None, "-timeout": "[0-9]{1,3}"}),
}


# Settings and commands. These raise ValueError with a message fit for the UI.

def parse_flags(key, text):
    """The text in "More flags" as a list of arguments, if every one of them is on the tool's list."""
    allowed, flags = TOOLS[key].flags, []
    try:
        parts = shlex.split(text)
    except ValueError:
        raise ValueError("More flags: a quotation mark is not closed.") from None
    while parts:
        name, equals, value = parts.pop(0).partition("=")
        if name not in allowed:
            raise ValueError(f"More flags: {name} is not accepted. These are: {', '.join(allowed)}.")
        if allowed[name] is None:
            if equals:
                raise ValueError(f"More flags: {name} does not take a value.")
            flags.append(name)
            continue
        if not equals:
            value = parts.pop(0) if parts else ""
        if not re.fullmatch(allowed[name], value):
            raise ValueError(f"More flags: {name} needs a valid value, not “{value}”." if value else
                             f"More flags: {name} needs a value.")
        flags += [name, value]
    return flags


def _extensions(text):
    found = [part.lstrip(".") for part in re.split(r"[,\s]+", text) if part]
    for part in found:
        if not re.fullmatch(r"[A-Za-z0-9_~][A-Za-z0-9_~.-]{0,20}", part) or _risky(part):
            raise ValueError(f"Extensions: “{part}” cannot be used. Write them like this: php,txt,bak.")
    return ["." + part for part in dict.fromkeys(found)]


def _own_ports(text):
    ports = set()
    for part in re.split(r"[,\s]+", text.strip()):
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", part)
        first, last = (int(match[1]), int(match[2] or match[1])) if match else (0, 0)
        if not 1 <= first <= last <= 65535:
            raise ValueError("Write your own list of ports like this: 80,443,8000-8100.")
        ports |= set(range(first, last + 1))
    ports = sorted(ports)
    if 1 < len(ports) == ports[-1] - ports[0] + 1:  # one range
        return ports, f"{ports[0]}-{ports[-1]}"
    if len(ports) > 15_000:  # Linux limits how long one argument can be
        raise ValueError("This list of ports is too long. Use one range, or all ports.")
    return ports, ",".join(map(str, ports))


def _checked(name, pattern, text):
    text = re.sub(r"\s*,\s*", ",", text.strip().strip(","))
    if text and not re.fullmatch(pattern, text):
        raise ValueError(f"{name}: “{text}” cannot be used.")
    return text


def _folder(target):
    """The address that the guesses are added to. FUZZ is the word that ffuf replaces."""
    return f"{target.origin}{target.path.rpartition('/')[0]}/".replace("FUZZ", "%46UZZ")


def commands(key, values, target, rate, login=False, folder=None, address=None):
    """The command, or two for a port scan. Without a folder it is only for showing, and TEMP stands for the folder."""
    tool, place, base = TOOLS[key], folder or Path("TEMP"), _folder(target)
    for option in tool.options:
        if option.choices and values[option.name] not in [value for _, value in option.choices]:
            raise ValueError(f"{option.label}: choose one from the list.")
        if option.limits[1] and not option.limits[0] <= values[option.name] <= option.limits[1]:
            raise ValueError(f"{option.label}: use {option.limits[0]} to {option.limits[1]}.")
    flags = parse_flags(key, values["flags"])
    if key == "ports":
        return _port_commands(values, flags, target.host, address or target.host, place)
    if key == "nuclei":
        severity, tags = values["severity"], _checked("Only these tags", _NAMES, values["tags"])
        without = _checked("Leave out these tags", _NAMES, values["without"])
        return [["nuclei", "-u", base, "-t", f"{place}/templates.txt", "-type", "http", "-severity", severity,
                 *(["-tags", tags] if tags else []), "-exclude-tags", ",".join(filter(None, (LEFT_OUT_TAGS, without))),
                 # One request each so many milliseconds. Its limit for each second lets out twice as many at the start.
                 "-rate-limit", "1", "-rate-limit-duration", f"{_pause(rate)}ms", "-concurrency", "10",
                 "-bulk-size", "1", "-no-interactsh", "-disable-update-check", "-disable-redirects", "-no-stdin",
                 "-jsonl", "-omit-raw", "-omit-template", "-silent", "-no-color", "-stats", "-stats-json",
                 "-stats-interval", "2", "-metrics-port", "0", "-resolvers", f"{place}/resolvers.txt",
                 *(["-secret-file", f"{place}/login.yaml"] if login else []), *flags]]
    if not values["wordlist"]:
        raise ValueError("Choose a wordlist.")
    source = Path(values["wordlist"])
    # The report shows this command, so it must not give away the names of the tester's own folders.
    listed = f"{folder}/words.txt" if folder else str(source) if source.is_relative_to("/usr/share") else source.name
    extensions = _extensions(values["extensions"])
    if key == "dirb":
        return [["dirb", base, listed, "-a", USER_AGENT, "-z", str(_pause(rate)),
                 *([] if values["recursive"] else ["-r"]),
                 *(["-X", ",".join(["", *extensions])] if extensions else []), *flags]]
    codes = _checked("Status codes to show", f"{_NUMBERS}|all", values["codes"])
    if not codes:
        raise ValueError("Enter the status codes to show, such as 200-299,403.")
    return [["ffuf", "-u", f"{base}FUZZ", "-w", listed, "-rate", str(rate), "-t", str(values["threads"]), "-mc", codes,
             "-ac", "-json", "-noninteractive", "-H", f"User-Agent: {USER_AGENT}",
             *(["-e", ",".join(extensions)] if extensions else []),
             *(["-recursion", "-recursion-depth", str(values["depth"])] if values["depth"] else []),
             *(["-config", f"{place}/login.toml"] if login else []), *flags]]


def _pause(rate):
    return -(-1000 // rate)  # milliseconds, rounded up


def _port_commands(values, flags, host, address, place):
    speed, choice, found = str(SPEEDS[values["speed"]]), values["ports"], []
    if choice == "own":
        _, own = _own_ports(values["list"])
    if shutil.which("rustscan"):
        ports = {"common": ["--top"], "all": ["--range", "1-65535"]}.get(choice) or \
            ["--range" if "-" in own else "--ports", own]
        found = [["rustscan", "--addresses", address, "--no-config", "--no-banner", "--accessible", "--scripts", "none",
                  "--batch-size", speed, "--timeout", "1000", *ports]]
        ports = ["-p", FOUND]
    else:
        ports = {"common": ["--top-ports", "1000"], "all": ["-p", "1-65535"]}.get(choice) or ["-p", own]
    return [*found, ["nmap", "-Pn", "-n", "-sT", *(["-6"] if ":" in address else []), "-v", "--stats-every", "2s",
                     "--datadir", "/usr/share/nmap", "--max-rate", speed, *(["-sV"] if values["versions"] else []),
                     *ports, "-oX", f"{place}/ports.xml", *flags, host]]


def command_text(key, values, target, rate, login=False):
    return "\n".join(shlex.join(command) for command in commands(key, values, target, rate, login))


def estimate(key, values, rate, count=None):
    """Roughly how long a run takes, or "" if that cannot be said. count is the number of words in the wordlist."""
    if key == "ports":
        ports = {"common": 1000, "all": 65535}.get(values["ports"]) or len(_own_ports(values["list"])[0])
        return f"Finding the ports takes {_duration(ports / SPEEDS[values['speed']])} at most."
    if key == "nuclei":
        return "" if values["tags"].strip() else f"Takes {_duration(NUCLEI_REQUESTS / rate)} at your request limit."
    if count is None:
        return ""
    more = " Every folder it finds adds the same again." if values.get("depth") or values.get("recursive") else ""
    requests_sent = count * (1 + len(_extensions(values["extensions"])))
    return f"Takes {_duration(requests_sent / rate)} at your request limit.{more}"


def _duration(seconds):
    for size, name in ((86400, "days"), (3600, "hours"), (60, "minutes")):
        if seconds >= 1.5 * size:
            return f"about {round(seconds / size)} {name}"
    return "about a minute"


def missing(key):
    """What to install, or "" if the tool is there."""
    program = TOOLS[key].program
    return "" if shutil.which(program) else f"{program} is not installed. Install it with: sudo apt install {program}."


# Wordlists

def wordlists():
    """The lists on this computer, as {path: name to show}. The same list can be linked from several folders."""
    found, seen, visited = {}, set(), set()
    for top in WORDLIST_FOLDERS:
        for folder, inside, files in os.walk(top, followlinks=True):
            real = os.path.realpath(folder)
            # The link to SecLists holds all of it, but only its web content fits here.
            inside[:] = [] if real in visited else sorted(name for name in inside if name.lower() != "seclists")
            visited.add(real)
            for name in sorted(files):
                path = os.path.join(folder, name)
                if name.endswith((".txt", ".lst", ".gz")) and (real := os.path.realpath(path)) not in seen \
                        and os.path.isfile(real):
                    seen.add(real)
                    found[path] = path.removeprefix("/usr/share/")
    return found


def read_words(path, stop):
    """Return (the usable words, ready to be part of an address; how many were left out because they are risky)."""
    usable, risky, whole = {}, 0, True
    try:
        if not Path(path).is_file():
            raise ValueError(f"The wordlist {path} does not exist.")
        with open(path, "rb") as file:
            packed = file.read(2) == b"\x1f\x8b"
        with (gzip.open if packed else open)(path, "rb") as file:
            while line := file.readline(4096):  # a file that is not a wordlist can have lines without an end
                start, whole = whole, line.endswith(b"\n")
                text = _decoded(line).strip().lstrip("/")
                if stop.is_set():
                    raise Stopped
                if not start or not text or text.startswith("#") or len(text) > MAX_WORD:
                    continue
                if _risky(text):
                    risky += 1
                    continue
                usable[quote(re.sub(r"%(?![0-9A-Fa-f]{2})", "%25", text), safe="/%:@!$&'()*+,;=~?")] = None
                if len(usable) > MAX_WORDS:
                    raise ValueError(f"This wordlist has more than {MAX_WORDS:,} words. Choose a smaller one.")
    except (OSError, EOFError, zlib.error):
        raise ValueError(f"The wordlist {path} could not be read.") from None
    if not usable:
        raise ValueError(f"The wordlist {path} has no usable words.")
    return list(usable), risky


def _decoded(line):
    try:
        return line.decode("utf-8-sig")
    except UnicodeDecodeError:
        return line.decode("latin-1")


# nuclei's templates

def _nuclei_home():
    """KTScan's own home for nuclei, so that the user's settings, API keys and templates for it are not used."""
    return db.DATA_DIR / "nuclei"


def _templates():
    """The folder of the downloaded web templates and their version, as nuclei itself notes them after a download."""
    try:
        state = json.loads((_nuclei_home() / ".config/nuclei/.templates-config.json").read_text())
        folder = Path(state["nuclei-templates-directory"], "http")
        return folder, state["nuclei-templates-version"] if folder.is_dir() else ""
    except (OSError, ValueError, KeyError, TypeError):
        return None, ""


def templates_version():
    """The version of the downloaded templates, or "" if there are none."""
    return _templates()[1]


def download_templates(stop):
    if text := missing("nuclei"):
        raise ToolError(text)
    _nuclei_home().mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix="ktscan-", ignore_cleanup_errors=True) as folder:
        _execute(stop, ["nuclei", "-update-templates", "-no-color"], folder, lambda line: False, _nuclei_home())
    if not templates_version():
        raise ToolError("The nuclei templates could not be downloaded. Check your internet connection.")
    return f"Downloaded the nuclei templates, version {templates_version()}."


_REQUESTS = re.compile(r"^(?:http|requests|flow|variables):", re.M)
_RAW = re.compile(r"^[ \t]*(?:- )?[\"']?([A-Z]{3,9})[ \t]+(\S+)", re.M)  # GET /path
_METHOD = re.compile(r"^[ \t]*(?:- )?method:[ \t]*[\"']?(\w*)", re.M)
_PATHS = re.compile(r"^[ \t]*(?:- )?path:(.*(?:\n[ \t]*(?:- .*|#.*)?(?=\n|\Z))*)", re.M)
_OTHER_HOST = re.compile(r"^\s*@(?:Host|tls-sni)\b|self-contained: true", re.M | re.I)
_READS = {"GET", "HEAD", "OPTIONS", "POST"}
_CHANGES = {"PUT", "DELETE", "PATCH", "PURGE", "MOVE", "COPY", "MKCOL"}
# RootURL has no slash at its end, so what follows could still change the host: {{RootURL}}@other.example
_ON_SITE = re.compile(r"/|\{\{BaseURL\}\}|\{\{RootURL\}\}(?=[/?#]|$)")


def stays_on_site(template):
    """Whether every request in a nuclei template goes to the target and does not look like it changes something.

    nuclei has no such limit of its own, and some templates send the keys they find to GitHub, Slack or Stripe."""
    start = _REQUESTS.search(template)
    if not start or _OTHER_HOST.search(template):
        return False
    text = template[start.start():]
    raw = _RAW.findall(text)
    if not _READS.issuperset(_METHOD.findall(text)) or _CHANGES & {verb for verb, _ in raw}:
        return False
    addresses = [address for verb, address in raw if verb in _READS]
    for block in _PATHS.findall(text):
        first, *items = [line.strip() for line in block.split("\n")]
        if first:  # written in another way, so it cannot be judged
            return False
        items = [item.removeprefix("- ").strip("\"' ") for item in items if item and item[0] != "#"]
        if any(item.startswith("/") for item in items):  # only raw requests are written like this
            return False
        addresses += items
    return bool(addresses) and all(_ON_SITE.match(address) and not _risky(address) for address in addresses)


# Running

def run(key, ctx, values, rate, progress):
    """Run one tool and report what it finds. Returns a sentence for the report.

    What was found so far is kept if the user stops it or it fails."""
    if text := missing(key):
        raise ToolError(text)
    # Holds the login and the tool's own files, so it is private and is deleted afterwards.
    with tempfile.TemporaryDirectory(prefix="ktscan-", ignore_cleanup_errors=True) as folder:
        try:
            return {"ports": _scan_ports, "nuclei": _run_nuclei}.get(key, _guess)(
                ctx, key, values, rate, progress, Path(folder))
        except ValueError as error:
            raise ToolError(str(error)) from None


# Ends the tool, and all that it started, if KTScan dies. nmap on Kali has extra rights, which make Linux drop such a
# request made for nmap itself, so this small shell gets the signal and passes it on.
_WATCH = 'trap "kill -KILL 0" TERM; "$@" & wait $!'


def _execute(stop, command, folder, on_line, home=None):
    """Run a command and pass on each line it prints. on_line returns whether it understood the line."""
    unknown = []
    # Nothing else from the user's environment, which could name a proxy, an API key or a settings file.
    environment = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(home or folder), "LANG": "C.UTF-8",
                   "TMPDIR": str(folder)}
    command = ["sh", "-c", _WATCH, "sh", "stdbuf", "-o0", *command]  # dirb keeps its results back without stdbuf
    if setpriv := shutil.which("setpriv"):
        command = [setpriv, "--pdeathsig", "TERM", *command]

    def handle(line):
        text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]", "", line.decode(errors="replace")).strip()
        if text and not on_line(text) and re.search(r"\w", text):
            unknown[:] = [*unknown[-2:], text[:300]]

    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
                          cwd=folder, env=environment, start_new_session=True) as process:
        def end():
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
        atexit.register(end)  # closing the window ends this thread without running what follows
        try:
            rest = {process.stdout: b"", process.stderr: b""}
            for stream in rest:
                os.set_blocking(stream.fileno(), False)
            while True:
                ended, silent = process.poll() is not None, True
                for stream in rest:
                    if data := stream.read(1 << 16):
                        silent = False
                        *lines, last = re.split(rb"[\r\n]+", rest[stream] + data)
                        rest[stream] = last[-(1 << 20):]
                        for line in lines:
                            handle(line)
                if stop.is_set():
                    raise Stopped
                if silent and ended:
                    break
                if silent:
                    stop.wait(0.2)
            for line in rest.values():
                handle(line)
        finally:
            end()
            atexit.unregister(end)
    if process.returncode:
        program = command[command.index("-o0") + 1]
        raise ToolError(f"{program} stopped with an error: {' '.join(unknown) or f'code {process.returncode}'}")


def _private(path, text):
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
        file.write(text)


def site_of(ctx):
    """The folder to test. If the entered address redirects, such as from http to https, that is on the new origin."""
    home, path = parse_target(ctx.home.url), ctx.target.path
    if home.path.startswith(path.rstrip("/") + "/"):  # /app is a folder if it leads to /app/
        path = path.rstrip("/") + "/"
    return replace(home, path=path, query="")


def login_for(ctx, site):
    """The headers to log in with. As in net.Client, a login captured over HTTPS is not repeated over plain HTTP."""
    if ctx.client.session and (ctx.target.scheme, site.scheme) == ("https", "http"):
        ctx.gap("The login was not used, because it was captured over HTTPS and the site answers over plain HTTP.")
        return {}
    return ctx.client.session.headers


# Port scan

def _address(host):
    """One address for both tools. IPv4 comes first, as nmap does it."""
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        raise ToolError("The host name could not be found. Check the spelling and your network.") from None
    return min(found, key=lambda info: info[0] == socket.AF_INET6)[4][0]


def _scan_ports(ctx, key, values, rate, progress, folder):
    address, host = _address(ctx.target.host), ctx.target.host
    if re.fullmatch(r"[\d.-]+", host):  # nmap would read 10.0.0.1-9 as nine computers
        host = address
    steps = commands(key, values, replace(ctx.target, host=host), rate, folder=folder, address=address)
    ports = {}  # number: what is known about it, where "sure" means that nmap saw it open

    def on_line(text):
        if match := re.fullmatch(r"Open (\S+):(\d+)", text):
            if match[1].strip("[]") == address:
                ports[int(match[2])] = {"sure": False}
        elif match := re.match(r"Discovered open port (\d+)/tcp", text):
            ports[int(match[1])] = {"sure": True}
        elif match := re.search(r"About ([\d.]+)% done", text):
            progress(int(float(match[1])), 100, "nmap: identifying the services" if len(steps) > 1 else "nmap")
        else:
            return False
        return True

    try:
        for step in steps:
            progress(0, 0, "RustScan: looking for open ports" if step[0] == "rustscan" else "nmap")
            if FOUND in step:
                if not ports:
                    return "Finished. RustScan found no open ports."
                if len(ports) > MAX_PORTS:
                    ctx.gap(f"{len(ports)} ports looked open, which usually means that a firewall answers for all of "
                            f"them. Only the first {MAX_PORTS} were looked at.")
                    for number in sorted(ports)[MAX_PORTS:]:
                        del ports[number]
                step = [",".join(map(str, sorted(ports))) if part == FOUND else part for part in step]
            _execute(ctx.client.stop, step, folder, on_line)
        ports = _services(folder / "ports.xml")
    finally:
        _report_ports(ctx, ports)
    versions(ctx)
    return f"Finished. {len(ports)} open port(s) found."


def _services(path):
    try:
        root = ElementTree.parse(path).getroot()
    except (OSError, ElementTree.ParseError):
        raise ToolError("The results of nmap could not be read.") from None
    found = {}
    for port in root.iterfind("host/ports/port"):
        if port.find("state").get("state") == "open":
            service = port.find("service")
            details = dict(service.attrib) if service is not None else {}
            names = [cpe.text or "" for cpe in port.iterfind("service/cpe")]
            found[int(port.get("portid"))] = details | {
                "sure": True, "cpe": next((name for name in names if name.startswith("cpe:/a:")), "")}
    return found


def _report_ports(ctx, ports):
    ctx.source = "nmap"
    if len(ports) > MAX_PORTS:
        ctx.gap(f"{len(ports)} ports looked open. Only the first {MAX_PORTS} are listed.")
    for number, service in sorted(ports.items())[:MAX_PORTS]:
        name, product, version = (service.get(part, "").strip()[:100] for part in ("name", "product", "version"))
        lines = [f"{ctx.target.host} accepts connections on port {number}/tcp."]
        if not service["sure"]:
            lines.append("RustScan saw this. nmap did not get to check it.")
        if name:
            lines.append(f"Service: {name}{' over TLS' if service.get('tunnel') == 'ssl' else ''}"
                         + (" (a guess from the port number)" if service.get("method") == "table" else ""))
        if product:
            lines.append(f"Software: {product} {version} {service.get('extrainfo', '')[:200]}".strip())
            cpe = service["cpe"]
            ctx.technologies.append((product, version, cpe))
            ctx.on_technology(product, version, full_cpe(product, clean_version(version), cpe) or cpe, ctx.source)
        ctx.report("open-port", ctx.target.origin + "/", "\n".join(lines), param=f"{number}/tcp",
                   title=f"Port {number} is open" + (f" ({product or name})" if product or name else ""),
                   confidence="Confirmed" if service["sure"] else "Unconfirmed")


# ffuf and dirb

def _guess(ctx, key, values, rate, progress, folder):
    progress(0, 0, "Reading the wordlist")
    site = site_of(ctx)
    login = login_for(ctx, site) if key == "ffuf" else {}
    if key == "dirb" and ctx.client.session:
        ctx.gap("dirb ran without the login.")
    command, = commands(key, values, site, rate, bool(login), folder)
    usable, risky = read_words(values["wordlist"], ctx.client.stop)
    (folder / "words.txt").write_text("\n".join(usable) + "\n")
    if risky:
        ctx.gap(f"{risky} word(s) in the wordlist were not tried, because they could log out or change data.")
    if login:
        # The two formats write text between quotation marks in the same way.
        _private(folder / "login.toml", "[http]\nheaders = " + json.dumps([f"{n}: {v}" for n, v in login.items()]))
    total = len(usable) * (1 + len(_extensions(values["extensions"])))
    base, found, state = _folder(site), {}, {"sent": 0, "errors": 0}

    def note(url, seen):
        if url.startswith(base) and url != base:
            found.setdefault(url, f"{key} saw {seen}")
        if len(found) > MAX_FOUND:
            raise ToolError(f"Stopped after {MAX_FOUND} addresses were found. This site probably answers every "
                            "address. Hide those answers with a filter, such as -fs with their size.")

    def ffuf_line(text):
        if (start := text.find('{"input"')) >= 0:
            with suppress(ValueError, KeyError, TypeError):
                result = json.loads(text[start:])
                note(result["url"], f"status {result['status']} and {result['length']} bytes")
        elif match := re.search(r"Progress: \[(\d+)/(\d+)\] :: Job \[(\d+)/(\d+)\].*Errors: (\d+)", text):
            sent, all_of_it, job, jobs, state["errors"] = map(int, match.groups())
            progress(sent, all_of_it, "ffuf" if jobs == 1 else f"ffuf: folder {job} of {jobs}")
        else:
            return False
        return True

    def dirb_line(text):
        if text.startswith("--> Testing:"):
            state["sent"] += 1
            if not state["sent"] % 20:
                progress(min(state["sent"], total), total, "dirb")
        elif match := re.fullmatch(r"\+ (\S+) \(CODE:(\d+)\|SIZE:(\d+)\)", text):
            note(match[1], f"status {match[2]} and {match[3]} bytes")
        elif match := re.fullmatch(r"==> DIRECTORY: (\S+)", text):
            note(match[1], "a folder")
        elif text.startswith("---- Entering directory"):
            state["sent"] = 0
        elif text.startswith("(!) FATAL"):
            raise ToolError(f"dirb stopped with an error: {text[4:]}")
        elif text.startswith("(!) WARNING"):
            ctx.gap(f"dirb: {text[4:]}")
        else:
            return False
        return True

    ctx.source = key
    try:
        _execute(ctx.client.stop, command, folder, ffuf_line if key == "ffuf" else dirb_line)
    finally:
        listed = _check_found(ctx, found, bool(login), progress)
    if state["errors"] > total / 2:
        raise ToolError(f"{state['errors']} requests got no answer, so the results are not complete. The site may have "
                        "stopped answering, or it blocks this many requests.")
    if state["errors"]:
        ctx.gap(f"{state['errors']} request(s) sent by ffuf got no answer.")
    return listed


def _check_found(ctx, found, login, progress):
    """Request each address again and list it, unless a made-up address next to it gets the same answer."""
    fakes, listed, same, waiting = {}, 0, 0, list(found.items())
    if len(waiting) > MAX_LISTED:
        ctx.gap(f"{len(waiting)} addresses were found. Only the first {MAX_LISTED} were checked and listed.")
        del waiting[MAX_LISTED:]
    try:
        for number, (url, _) in enumerate(waiting):
            progress(number, len(waiting), "Checking what was found")
            folder, name, end = _split(url)
            try:
                if (folder, end) not in fakes:
                    fake = secrets.token_hex(8)
                    fakes[folder, end] = fake, ctx.client.get(f"{folder}{fake}{end}", login=login, redirects=0)
                page = ctx.client.get(url, login=login, redirects=0)
            except (requests.RequestException, OutOfScope):
                ctx.gap(f"No answer when checking {url}")
                continue
            fake, other = fakes[folder, end]
            if page.status_code == 404 or _answer(page, name) == _answer(other, fake):
                same += 1
                continue
            listed += 1
            where = page.headers.get("Location", "").partition("?")[0] if page.is_redirect else ""
            ctx.report("found-path", url, f"GET {url} answered {page.status_code} with {len(page.content)} bytes"
                       + (f" and a redirect to {where}" if where else "")
                       + f".\nA made-up address in the same place answered {other.status_code}"
                       + (", with other content." if other.status_code == page.status_code else "."))
    except Stopped:
        for url, seen in waiting[number:]:
            ctx.report("found-path", url, f"{seen}. It was stopped before KTScan could check this address itself, and "
                       "some sites answer every address.", confidence="Unconfirmed")
        raise
    return f"Finished. {listed} address(es) listed." + (
        f" {same} more got the same answer as a made-up address, so they were left out." if same else "")


def _split(url):
    """('http://a/b/', 'c', '.php') for http://a/b/c.php and ('http://a/', 'b', '/') for http://a/b/."""
    url = url.partition("?")[0]
    slash = "/" if url.endswith("/") else ""
    folder, _, name = url.rstrip("/").rpartition("/")
    dot = name.rfind(".")
    end = slash or (name[dot:] if dot > 0 else "")
    return folder + "/", name.removesuffix(end), end


def _answer(page, name):
    """What an answer says, without the name that was asked for and without numbers, such as the time."""
    mention = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)")
    text = mention.sub("", page.text)
    said = words(BeautifulSoup(text, "html.parser"))
    return page.status_code, mention.sub("", page.headers.get("Location", "")), said or text


# nuclei

def _run_nuclei(ctx, key, values, rate, progress, folder):
    templates, version = _templates()
    if not version:
        raise ToolError("nuclei needs its templates first. Press Download templates.")
    progress(0, 0, "Choosing the templates")
    site = site_of(ctx)
    login = login_for(ctx, site)
    command, = commands(key, values, site, rate, bool(login), folder)
    chosen = []
    for path in sorted(templates.rglob("*.yaml")):
        ctx.check_stop()
        if stays_on_site(path.read_text(errors="replace")):
            chosen.append(str(path))
    (folder / "templates.txt").write_text("\n".join(chosen))
    (folder / "resolvers.txt").write_text(_resolvers())
    if login:
        _private(folder / "login.yaml", json.dumps({"static": [{  # YAML can also be written as JSON
            "type": "Header", "domains": [site.netloc],
            "headers": [{"key": name, "value": value} for name, value in login.items()]}]}))
    groups, percent = {}, 100

    def on_line(text):
        nonlocal percent
        if not text.startswith("{"):
            return False
        with suppress(ValueError, KeyError, TypeError, AttributeError):
            data = json.loads(text)
            if "percent" in data:
                percent = min(int(data["percent"]), 100)
                progress(percent, 100, f"nuclei: {data['requests']} requests sent")
            elif ctx.client.in_scope(data["matched-at"]) and data["info"]["name"]:
                address = data["matched-at"].partition("?")[0]
                groups.setdefault((str(data["template-id"]), address), []).append(data)
        return True

    try:
        _execute(ctx.client.stop, command, folder, on_line, _nuclei_home())
    finally:
        for (template, address), found in groups.items():
            ctx.add(_nuclei_finding(ctx.client.session.redact, template, address, found))
    if percent < 95:
        raise ToolError(f"nuclei gave up after {percent}% of its tests, because the site stopped answering.")
    return f"Finished. {len(groups)} issue(s) found."


def _resolvers():
    """This computer's own DNS servers. nuclei would ask Google's and Cloudflare's for the name of the target."""
    try:
        found = re.findall(r"^\s*nameserver\s+([\w.:]+)", Path("/etc/resolv.conf").read_text(), re.M)
    except OSError:
        found = []
    return "\n".join(found or ["127.0.0.1"])


_BY_SEVERITY = {"critical": zap._TAKEOVER, "high": zap._READ, "medium": zap._LIMITED, "low": zap._MINOR}


def _nuclei_finding(redact, template, address, found):
    first = found[0]
    info = first["info"]
    about = info.get("classification") or {}
    names = dict.fromkeys(str(match["matcher-name"]) for match in found if match.get("matcher-name"))
    links = info.get("reference") or []
    lines = [f"nuclei's template {template} matched {first['matched-at']}"]
    if names:
        lines.append(f"What matched: {', '.join(names)}")
    if any(match.get("extracted-results") for match in found):
        lines.append("The template also read a value from the answer. It is not shown here, because it can be a secret.")
    lines += [str(info.get("description") or "").strip(), *map(str, links if isinstance(links, list) else [links])]
    cwe = str((about.get("cwe-id") or [""])[0]).upper()
    severity = str(info.get("severity"))
    vector = _BY_SEVERITY.get(severity, "")
    if vector and (published := str(about.get("cvss-metrics") or "")):
        with suppress(ValueError):
            score_vector(published)
            vector = published
    return Finding(
        kind=f"nuclei-{template}", title=redact(str(info["name"]))[:200], category="Found by nuclei",
        url=redact(address), evidence=redact("\n".join(filter(None, lines)))[:4000], source="nuclei",
        fix=redact(str(info.get("remediation") or "").strip()) or
        "Check this by hand, then update or reconfigure the software that it names.",
        cwe=cwe if re.fullmatch(r"CWE-\d+", cwe) else "", vector=vector, confidence="Likely")
