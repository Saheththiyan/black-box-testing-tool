"""The optional extra tools. Small stand-ins print what the real ones printed, and the real ones run if installed."""
import gzip
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from ktscan import report, tools
from ktscan.checks import Context
from ktscan.db import Database
from ktscan.issues import make
from ktscan.net import Client, Session, Stopped, parse_target
from test_core import Strict, Weak, serve  # noqa: F401
from test_ui import scan, wait_for, window  # noqa: F401

SECRET = "supersecretvalue"
WORDS = "admin\nlogin\nlogout\nnothing\ndelete-all\n"


class Site(Weak):
    """Has /admin/, which leads to a login page, and a page that answers 403. Everything else is missing."""
    seen = []

    def do_GET(self):
        Site.seen.append((time.monotonic(), self.path, self.headers.get("Cookie"), self.headers.get("User-Agent")))
        status, body, where = {"/": (200, "Home", ""), "/admin": (301, "moved", "/admin/"), "/login": (403, "no", ""),
                               "/admin/": (200, "Admin", ""), "/admin/login": (200, "Log in here", ""),
                               "/.git/config": (200, "[core]\n\trepositoryformatversion = 0\n", "")
                               }.get(self.path, (404, "missing", ""))
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        if where:
            self.send_header("Location", f"http://{self.headers['Host']}{where}")
        self.end_headers()
        self.wfile.write(body.encode())
    do_POST = do_HEAD = do_GET

    def version_string(self):
        return "nginx/1.18.0"


@pytest.fixture
def bin_folder(tmp_path, monkeypatch):
    """A PATH with only the basics, so that the real tools are not found."""
    folder = tmp_path / "bin"
    folder.mkdir()
    for name in ("sh", "stdbuf", "setpriv", "env", "sleep", "cat"):
        (folder / name).symlink_to(shutil.which(name))
    monkeypatch.setenv("PATH", str(folder))
    return folder


@pytest.fixture
def fake(bin_folder, tmp_path):
    """Make a stand-in for a tool. The code is Python, and "args" holds its arguments. Returns what it was given."""
    def make(name, code):
        note = tmp_path / f"{name}.json"
        file = bin_folder / name
        file.write_text(f"#!{sys.executable}\nimport json, os, sys, time\nargs = sys.argv[1:]\n"
                        f"files = {{p: [oct(os.stat(p).st_mode), open(p).read()] for a in args for p in a.split(',')"
                        " if os.path.isfile(p)}\n"
                        f"open({str(note)!r}, 'w').write(json.dumps([args, dict(os.environ), files]))\n"
                        "def say(*text): print(*text, flush=True)\n" + code)
        file.chmod(0o755)
        return lambda: json.loads(note.read_text())
    return make


@pytest.fixture
def wordlist(tmp_path):
    path = tmp_path / "words.txt"
    path.write_text(WORDS)
    return str(path)


def settings(key, **over):
    return {option.name: option.default for option in tools.TOOLS[key].options} | {"flags": ""} | over


def context(url, cookie="", rate=100):
    found = []
    return Context(Client(parse_target(url), Session.parse(cookie), rate), found.append, lambda text: None), found


def run(key, ctx, rate=100, **values):
    return tools.run(key, ctx, settings(key, **values), rate, lambda *args: None)


# Settings and commands

@pytest.mark.parametrize("key, text", [
    ("ports", "--max-retries 2 --version-intensity=5 --scan-delay 20ms"), ("ffuf", "-fc 404,500-599 -fr 'not found'"),
    ("ffuf", "-ft >100 -p 0.1-0.5"), ("dirb", "-f -N 403"), ("nuclei", "-id CVE-2024-* -retries 0")])
def test_flags_on_the_list_are_accepted(key, text):
    assert tools.parse_flags(key, text)[0] == text.split()[0]


@pytest.mark.parametrize("key, text", [
    # nmap: other targets, files, scripts, speed, and short flags with their value attached
    ("ports", "10.0.0.1"), ("ports", "-oN/tmp/x"), ("ports", "-oN /tmp/x"), ("ports", "-iL /etc/passwd"),
    ("ports", "--script=vuln"), ("ports", "-sC"), ("ports", "-A"), ("ports", "-T5"), ("ports", "--min-rate 9999"),
    ("ports", "--max-retries 2 example.com"), ("ports", "--max-ret 2"), ("ports", "--"), ("ports", "-"),
    ("ports", "--max-retries"), ("ports", "--max-retries -oN"), ("ports", "--version-light=1"), ("ports", "-p-"),
    ("ports", "--max-retries ٣"), ("ports", "--proxies http://x"), ("ports", "--resume x"),
    # ffuf
    ("ffuf", "-u http://other.example/FUZZ"), ("ffuf", "-x http://proxy"), ("ffuf", "-replay-proxy http://p"),
    ("ffuf", "-o /tmp/x"), ("ffuf", "-od /tmp"), ("ffuf", "-rate 9999"), ("ffuf", "-t 500"), ("ffuf", "-r"),
    ("ffuf", "-config /tmp/c"), ("ffuf", "-request /tmp/r"), ("ffuf", "-input-cmd id"), ("ffuf", "-H Host:x"),
    ("ffuf", "-fc=404;id"), ("ffuf", "-fr -o"), ("ffuf", "--fc 404"), ("ffuf", "-X DELETE"), ("ffuf", "-w /etc/passwd"),
    # dirb
    ("dirb", "-o /tmp/x"), ("dirb", "-p proxy:80"), ("dirb", "-z 0"), ("dirb", "-c a=b"), ("dirb", "-H x"),
    ("dirb", "-x /etc/passwd"), ("dirb", "-N403"), ("dirb", "http://other.example/"),
    # nuclei
    ("nuclei", "-t /tmp/x.yaml"), ("nuclei", "-u http://other.example"), ("nuclei", "-l /tmp/x"), ("nuclei", "-code"),
    ("nuclei", "-itags dos"), ("nuclei", "-headless"), ("nuclei", "-iserver x"), ("nuclei", "-p http://x"),
    ("nuclei", "-rl 999"), ("nuclei", "-o /tmp/x"), ("nuclei", "-id /etc/passwd"), ("nuclei", "-id ids.txt"),
    ("nuclei", "-fr"), ("nuclei", "-dashboard"), ("nuclei", "-config x"),
    ("ffuf", "-fr 'open"), ("ffuf", "$(id)"), ("ffuf", "`id`"), ("ffuf", "; id")])
def test_other_flags_are_refused(key, text):
    with pytest.raises(ValueError, match="More flags"):
        tools.parse_flags(key, text)


def test_commands_stay_on_the_target_and_within_the_limits(bin_folder):
    target = parse_target("https://a.example:8443/FUZZ/page.php?x=1")

    def command(key, rate=10, **values):
        return tools.commands(key, settings(key, **values), target, rate, login=True)[-1]
    ffuf = command("ffuf", extensions="php, .bak", depth=2, wordlist="/home/tester/mine.txt")
    assert ffuf[ffuf.index("-u") + 1] == "https://a.example:8443/%46UZZ/FUZZ"
    assert ffuf[ffuf.index("-rate") + 1] == "10" and ffuf[ffuf.index("-e") + 1] == ".php,.bak"
    assert "/home/tester" not in str(ffuf) and "TEMP/login.toml" in ffuf
    dirb = command("dirb", rate=3)
    assert dirb[dirb.index("-z") + 1] == "334" and "-c" not in dirb and "-r" in dirb  # rounded up, so never faster
    assert "-r" not in command("dirb", recursive=True)
    nuclei = command("nuclei", rate=20, without="wordpress")
    for flag in ("-no-interactsh", "-disable-update-check", "-disable-redirects"):
        assert flag in nuclei
    assert nuclei[nuclei.index("-rate-limit-duration") + 1] == "50ms" and nuclei[nuclei.index("-type") + 1] == "http"
    assert {"intrusive", "dos", "fuzz", "bruteforce", "wordpress"} <= set(
        nuclei[nuclei.index("-exclude-tags") + 1].split(","))
    nmap = command("ports")
    assert nmap[-1] == "a.example" and nmap[nmap.index("--max-rate") + 1] == "50"
    assert nmap[nmap.index("--top-ports") + 1] == "1000"


@pytest.mark.parametrize("key, over", [
    ("ports", {"ports": "own", "list": "80;id"}), ("ports", {"ports": "own", "list": ""}),
    ("ports", {"ports": "own", "list": "0-70000"}), ("ports", {"ports": "own", "list": "90-80"}),
    ("ports", {"ports": "own", "list": ",".join(map(str, range(1, 40001, 2)))}), ("ports", {"speed": "insane"}),
    ("ffuf", {"extensions": "php,-o"}), ("ffuf", {"extensions": "a/b"}), ("ffuf", {"extensions": "delete"}),
    ("ffuf", {"codes": "2xx"}), ("ffuf", {"codes": ""}), ("ffuf", {"threads": 4000}), ("ffuf", {"wordlist": ""}),
    ("nuclei", {"tags": "/etc/passwd"}), ("nuclei", {"severity": "x"}), ("nuclei", {"without": "a b"})])
def test_bad_settings_are_refused(key, over):
    with pytest.raises(ValueError):
        tools.commands(key, settings(key, **over), parse_target("http://a.example/"), 10)


def test_estimates():
    assert "takes about a minute at most" in tools.estimate("ports", settings("ports"), 10)
    assert "22 minutes" in tools.estimate("ports", settings("ports", ports="all"), 10)
    assert "about 2 hours" in tools.estimate("ffuf", settings("ffuf", extensions="php,txt"), 10, 24000)
    assert tools.estimate("dirb", settings("dirb"), 10) == ""


# Wordlists

def test_words_are_cleaned(tmp_path):
    path, stop = tmp_path / "list", threading.Event()
    lines = [b"# a comment", b"admin", b"/admin", b"", b"logout.php", b"deleteUser", b"caf\xe9", "é".encode(), b"a b",
             b"100%", b"%2e%2e", b"x" * 300, b"y" * 9000, b"a\x00b", b"last"]
    expected = ["admin", "caf%C3%A9", "%C3%A9", "a%20b", "100%25", "%2e%2e", "a%00b", "last"]
    path.write_bytes(b"\n".join(lines))
    assert tools.read_words(str(path), stop) == (expected, 2)
    path.write_bytes(gzip.compress(b"\r\n".join(lines)))
    assert tools.read_words(str(path), stop) == (expected, 2)


def test_bad_wordlists_are_explained(tmp_path, monkeypatch):
    path, stop = tmp_path / "list", threading.Event()
    for content, message in ((None, "does not exist"), (b"", "no usable"), (b"\x1f\x8bbroken", "could not be read"),
                             (gzip.compress(b"abc\n" * 9999)[:-20], "could not be read"), (b"a\nb\nc\nd\n", "more than")):
        if content is not None:
            path.write_bytes(content)
        monkeypatch.setattr(tools, "MAX_WORDS", 3)
        with pytest.raises(ValueError, match=message):
            tools.read_words(str(path), stop)
    with pytest.raises(ValueError, match="does not exist"):
        tools.read_words("/dev/zero", stop)


def test_wordlists_are_found_once(tmp_path, monkeypatch):
    dirb, kali = tmp_path / "dirb/wordlists", tmp_path / "wordlists"
    seclists = tmp_path / "seclists"
    for file in (dirb / "common.txt", dirb / "vulns/apache.txt", dirb / "README", kali / "rockyou.txt.gz",
                 seclists / "Passwords/a.txt", seclists / "Discovery/Web-Content/raft.txt"):
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()
    (kali / "dirb").symlink_to(dirb)
    (kali / "seclists").symlink_to(seclists)
    (dirb / "loop").symlink_to(dirb)
    (dirb / "broken.txt").symlink_to(tmp_path / "gone")
    monkeypatch.setattr(tools, "WORDLIST_FOLDERS", (dirb, kali, seclists / "Discovery/Web-Content", tmp_path / "none"))
    assert [Path(path).name for path in tools.wordlists()] == ["common.txt", "apache.txt", "rockyou.txt.gz", "raft.txt"]


# ffuf and dirb

FFUF = '''
base, words = args[args.index("-u") + 1][:-4], open(args[args.index("-w") + 1]).read().split()
sys.stderr.write("\\r\\x1b[2K:: Progress: [3/9] :: Job [1/1] :: 49 req/sec :: Duration: [0:00:06] :: Errors: 0 ::")
for word, status in (("admin", 301), ("login", 403), ("nothing", 200)):
    if word in words:
        say(json.dumps({"input": {"FFUFHASH": "N2YyYWExMWU=", "FUZZ": "YWRtaW4="}, "position": 1, "status": status,
                        "length": 5, "words": 1, "lines": 1, "content-type": "text/html", "redirectlocation": "",
                        "url": base + word, "duration": 268378, "scraper": {}, "resultfile": "", "host": "x"}))
say('{"input": broken'), say(json.dumps({"input": {}, "status": 200, "length": 1, "url": "http://other.example/x"}))
'''
# As dirb 2.22 prints it.
DIRB = '''
base = args[0]
print("-----------------\\nDIRB v2.22    \\nBy The Dark Raver\\n-----------------\\n\\nGENERATED WORDS: 2\\n")
print(f"---- Scanning URL: {base} ----")
print(f"\\r   \\r--> Testing: {base}admin\\r    \\r==> DIRECTORY: {base}admin/")
print(f"\\r   \\r--> Testing: {base}login\\r    \\r+ {base}login (CODE:403|SIZE:2)")
print(f"---- Entering directory: {base}admin/ ----\\n+ {base}admin/login (CODE:200|SIZE:11)")
print("-----------------\\nDOWNLOADED: 4 - FOUND: 2")
'''


def test_ffuf_finds_paths_and_keeps_the_login_private(serve, fake, wordlist, monkeypatch):
    called = fake("ffuf", FFUF)
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.example")
    monkeypatch.setenv("PDCP_API_KEY", "key")
    site = serve(Site)
    ctx, found = context(site, f"sid={SECRET}; q=\"x\"")
    Site.seen.clear()
    text = run("ffuf", ctx, wordlist=wordlist)
    assert text.startswith("Finished. 2 address(es) listed. 1 more")
    assert [f.url for f in found] == [site + "admin", site + "login"]
    assert "answered 301" in found[0].evidence and "a redirect to" in found[0].evidence
    assert "made-up address in the same place answered 404" in found[0].evidence
    assert all(f.severity == "Info" and f.source == "ffuf" and f.confidence == "Confirmed" for f in found)
    assert not any("other.example" in str(f) for f in found)

    args, environment, files = called()
    login = args[args.index("-config") + 1]
    assert SECRET not in str(args) + str(environment) and SECRET in files[login][1] and files[login][0].endswith("600")
    assert files[login][1] == '[http]\nheaders = ["Cookie: sid=%s; q=\\"x\\""]' % SECRET
    assert not {"HTTP_PROXY", "PDCP_API_KEY"} & set(environment)
    assert environment["HOME"] == environment["TMPDIR"] == str(Path(login).parent) != os.environ["HOME"]
    assert not Path(login).parent.exists()
    assert "logout" not in files[args[args.index("-w") + 1]][1] and "delete" not in files[args[args.index("-w") + 1]][1]
    assert any(gap.startswith("2 word(s)") for gap in ctx.gaps)
    assert {cookie for _, _, cookie, _ in Site.seen} == {f'sid={SECRET}; q="x"'}


def test_a_login_from_https_is_not_sent_over_http(serve, wordlist):
    ctx, _ = context("https://a.example/", f"sid={SECRET}")
    assert tools.login_for(ctx, parse_target("http://a.example/")) == {} and "plain HTTP" in ctx.gaps[0]
    assert tools.login_for(ctx, parse_target("https://a.example/")) == {"Cookie": f"sid={SECRET}"}


def test_a_site_that_answers_everything_lists_nothing(serve, fake, wordlist):
    fake("ffuf", FFUF)
    ctx, found = context(serve(Strict))
    assert "0 address(es) listed. 3 more got the same answer" in run("ffuf", ctx, wordlist=wordlist) and not found


def test_dirb_runs_logged_out(serve, fake, wordlist):
    called, site = fake("dirb", DIRB), serve(Site)
    ctx, found = context(site, f"sid={SECRET}")
    Site.seen.clear()
    run("dirb", ctx, wordlist=wordlist)
    assert [f.url for f in found] == [site + "admin/", site + "login", site + "admin/login"]
    assert SECRET not in str(called()) and "dirb ran without the login." in ctx.gaps
    assert {cookie for _, path, cookie, _ in Site.seen if path != "/"} == {None}


def test_the_folder_of_the_scan_is_the_one_that_is_searched(serve):
    site = serve(Site)
    assert tools.site_of(context(site + "admin")[0]).url == site + "admin/"  # it leads to /admin/
    assert tools._folder(tools.site_of(context(site + "admin/login?a=1")[0])) == site + "admin/"
    assert tools._folder(tools.site_of(context(site)[0])) == site


def test_too_many_results_stop_the_tool(serve, fake, wordlist, monkeypatch):
    fake("dirb", "for n in range(10**6): print(f'+ {args[0]}{n} (CODE:200|SIZE:1)')")
    monkeypatch.setattr(tools, "MAX_FOUND", 50)
    monkeypatch.setattr(tools, "MAX_LISTED", 2)
    ctx, found = context(serve(Site))
    with pytest.raises(tools.ToolError, match="answers every address"):
        run("dirb", ctx, wordlist=wordlist)


def test_failures_are_explained(serve, fake, bin_folder, wordlist):
    site = serve(Site)
    with pytest.raises(tools.ToolError, match="sudo apt install ffuf"):
        run("ffuf", context(site)[0], wordlist=wordlist)
    fake("ffuf", "sys.exit('Encountered error: \\x1b[31mbad flag')")
    with pytest.raises(tools.ToolError, match="ffuf stopped with an error: Encountered error: bad flag"):
        run("ffuf", context(site)[0], wordlist=wordlist)
    fake("dirb", "say('(!) FATAL: Too many errors connecting to host'); sys.exit(255)")
    with pytest.raises(tools.ToolError, match="Too many errors connecting"):
        run("dirb", context(site)[0], wordlist=wordlist)
    fake("ffuf", "say(':: Progress: [6/6] :: Job [1/1] :: 9 req/sec :: Duration: [0:00:06] :: Errors: 6 ::')")
    with pytest.raises(tools.ToolError, match="6 requests got no answer"):
        run("ffuf", context(site)[0], wordlist=wordlist)


def alive(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    except OSError:
        return False


STARTS_ANOTHER = "import subprocess; child = subprocess.Popen(['sleep', '60']); "


def test_stop_ends_the_tool_and_keeps_what_it_found(serve, fake, wordlist, tmp_path):
    fake("ffuf", FFUF + STARTS_ANOTHER + f"open({str(tmp_path / 'pids')!r}, 'w').write(f'{{os.getpid()}} {{child.pid}}')"
         "\ntime.sleep(60)")
    ctx, found = context(serve(Site))

    def stop():
        while not (tmp_path / "pids").exists() or not (tmp_path / "pids").read_text():
            time.sleep(0.05)
        time.sleep(0.5)
        ctx.client.stop.set()
    threading.Thread(target=stop).start()
    started = time.monotonic()
    with pytest.raises(Stopped):
        run("ffuf", ctx, wordlist=wordlist)
    assert time.monotonic() - started < 10
    assert [f.confidence for f in found] == ["Unconfirmed"] * 3 and "status 301" in found[0].evidence
    time.sleep(0.2)
    assert not any(alive(pid) for pid in (tmp_path / "pids").read_text().split())


@pytest.mark.parametrize("crash", [True, False])
def test_the_tool_ends_when_the_app_does(fake, tmp_path, crash):
    """Whether the app crashes or is closed, which ends its threads without any clean-up."""
    fake("dirb", STARTS_ANOTHER + "say(os.getpid(), child.pid); time.sleep(60)")
    code = ("import threading; from ktscan import tools; "
            "threading.Thread(daemon=True, target=tools._execute, args=(threading.Event(), ['dirb'], "
            f"{str(tmp_path)!r}, lambda text: print(text, flush=True))).start(); input()")
    with subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, cwd=Path(__file__).parent.parent) as app:
        pids = app.stdout.readline().split()
        assert len(pids) == 2 and all(map(alive, pids))
        app.send_signal(signal.SIGKILL) if crash else app.communicate("\n")
    end = time.monotonic() + 5
    while any(map(alive, pids)) and time.monotonic() < end:
        time.sleep(0.05)
    assert not any(map(alive, pids))


# Port scan

RUSTSCAN = '''
say("File limit higher than batch size. Can increase speed by increasing batch size '-b 1048476'.")
address = args[args.index("--addresses") + 1]
say(f"Open {address}:8000"), say(f"Open {address}:9100"), say(f"Open {address}:43026")
say(f"{address} -> [8000,9100,43026]")
'''
# As nmap 7.99 writes it. 43026 was closed again when nmap looked.
NMAP = r'''
say("Discovered open port 8000/tcp on 127.0.0.1"), say("Service scan Timing: About 50.00% done; ETC: 14:40 (0:00:06)")
open(args[args.index("-oX") + 1], "w").write("""<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><ports>
<port protocol="tcp" portid="43026"><state state="closed" reason="conn-refused"/><service name="x" method="table"/></port>
<port protocol="tcp" portid="8000"><state state="open" reason="syn-ack"/><service name="http" product="nginx"
version="1.18.0" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe></service></port>
<port protocol="tcp" portid="9100"><state state="open"/><service name="jetdirect" method="table" conf="3"/></port>
</ports></host></nmaprun>""")
'''


def test_rustscan_feeds_nmap(fake, monkeypatch):
    rustscan, nmap, asked, seen = fake("rustscan", RUSTSCAN), fake("nmap", NMAP), [], []
    ctx, found = context("http://localhost:8000/", f"sid={SECRET}")
    ctx.on_technology = lambda *tech: seen.append(tech)
    monkeypatch.setattr(ctx.lookup, "assess", lambda *args: asked.append(args) or [])
    assert run("ports", ctx, ports="own", list="8000-8002,9100,43026") == "Finished. 2 open port(s) found."
    args = rustscan()[0]
    assert args[args.index("--addresses") + 1] == "127.0.0.1" and "--no-config" in args
    assert args[args.index("--ports") + 1] == "8000,8001,8002,9100,43026"
    args = nmap()[0]
    assert args[args.index("-p") + 1] == "8000,9100,43026" and args[-1] == "localhost" and "-sV" in args
    assert SECRET not in str(nmap()) + str(rustscan())
    first, second = found
    assert first.title == "Port 8000 is open (nginx)" and "nginx 1.18.0" in first.evidence and first.severity == "Info"
    assert second.param == "9100/tcp" and "a guess from the port number" in second.evidence
    assert seen == [("nginx", "1.18.0", "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", "nmap")]
    assert asked[0][:3] == ("nginx", "1.18.0", "cpe:/a:igor_sysoev:nginx:1.18.0")


def test_nmap_alone_and_no_open_ports(fake):
    nmap = fake("nmap", NMAP)
    ctx, found = context("http://127.0.0.1:8000/")
    run("ports", ctx, ports="all", versions=False)
    assert "1-65535" in nmap()[0] and "-sV" not in nmap()[0] and len(found) == 2
    fake("rustscan", "")
    assert "no open ports" in run("ports", ctx)


def test_a_port_that_nmap_did_not_check_is_unconfirmed(fake):
    fake("rustscan", RUSTSCAN), fake("nmap", "say('Discovered open port 9100/tcp on 127.0.0.1'); sys.exit('broken')")
    ctx, found = context("http://127.0.0.1:8000/")
    with pytest.raises(tools.ToolError, match="broken"):
        run("ports", ctx)
    assert [(f.param, f.confidence) for f in found] == [
        ("8000/tcp", "Unconfirmed"), ("9100/tcp", "Confirmed"), ("43026/tcp", "Unconfirmed")]


def test_a_host_that_looks_like_a_range_is_not_scanned_as_one(fake, monkeypatch):
    nmap = fake("nmap", NMAP)
    monkeypatch.setattr(tools.socket, "getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", ("192.0.2.7", 0))])
    run("ports", context("http://192.0.2.1-9/")[0])
    assert nmap()[0][-1] == "192.0.2.7"


# nuclei

GOOD = "id: a\n\ninfo:\n  name: A\n  reference:\n    - https://x.example\n\nhttp:\n  - method: GET\n    path:\n"


@pytest.mark.parametrize("template, stays", [
    (GOOD + '      - "{{BaseURL}}/.git/config"\n      - "{{RootURL}}/x"\n\n    matchers:\n      - "http://word"\n', True),
    (GOOD + "      - '{{BaseURL}}/logout?next=x'\n", False), (GOOD + '      - "https://api.example/x"\n', False),
    (GOOD + '      - "{{RootURL}}"\n      - "{{BaseURL}}?a=1"\n', True), (GOOD + '      - "/a"\n', False),
    (GOOD + '      - "{{RootURL}}@other.example/"\n', False), (GOOD + '      - "{{RootURL}}.other.example"\n', False),
    (GOOD + '      - "{{BaseURL}}/a"\n      - "{{found}}"\n', False), (GOOD + '      - "http://{{Host}}:81"\n', False),
    (GOOD.replace("GET", "DELETE") + '      - "{{BaseURL}}/a"\n', False), ("id: a\ninfo:\n  name: x\n", False),
    ("self-contained: true\n" + GOOD + '      - "{{BaseURL}}/a"\n', False),
    ("http:\n  - raw:\n      - |\n        POST /login HTTP/1.1\n        Host: {{Hostname}}\n", True),
    ("http:\n  - raw:\n      - |\n        PUT /x HTTP/1.1\n        Host: {{Hostname}}\n", False),
    ("http:\n  - raw:\n      - |\n        GET {{location}} HTTP/1.1\n        Host: {{Hostname}}\n", False),
    ("http:\n  - raw:\n      - |\n        GET http://169.254.169.254/ HTTP/1.1\n", False),
    ("http:\n  - raw:\n      - |\n        GET / HTTP/1.1\n      - |\n        @Host: https://api.github.com:443\n"
     "        GET /user HTTP/1.1\n        Authorization: token {{token}}\n", False)])
def test_templates_that_leave_the_site_or_change_it_are_left_out(template, stays):
    assert tools.stays_on_site(template) is stays


# As nuclei 3.11 prints it, with a value that it read from the site added.
MATCH = {"template": "http/exposures/configs/git-config.yaml", "template-id": "git-config", "info": {
    "name": "Git Configuration - Detect", "author": ["pdteam"], "tags": ["config", "git", "exposure", "vuln"],
    "description": "Git configuration was detected.", "severity": "medium", "metadata": {"max-request": 1},
    "classification": {"cve-id": None, "cwe-id": ["cwe-200"],
                       "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "cvss-score": 5.3}},
    "type": "http", "host": "127.0.0.1", "matched-at": "BASE.git/config?a=1", "extracted-results": ["hunter2secret"],
    "curl-command": f"curl -H 'Cookie: sid={SECRET}'", "matcher-status": True}


@pytest.fixture
def templates():
    """Two downloaded templates, of which one leaves the site."""
    home = tools._nuclei_home()
    for name, path in (("good", "{{BaseURL}}/.git/config"), ("bad", "https://api.example/")):
        file = home / f".local/nuclei-templates/http/{name}.yaml"
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(GOOD + f'      - "{path}"\n')
    (home / ".config/nuclei").mkdir(parents=True)
    (home / ".config/nuclei/.templates-config.json").write_text(json.dumps(
        {"nuclei-templates-directory": str(home / ".local/nuclei-templates"), "nuclei-templates-version": "v10"}))


def test_nuclei_findings(serve, fake, templates):
    bare = {"template-id": "x", "matched-at": "BASEx", "info": {"name": "X", "severity": "critical"}}
    lines = [MATCH, MATCH, bare, bare | {"matched-at": "http://other.example/"}, {"template-id": 1},
             bare | {"template-id": "i", "info": MATCH["info"] | {"name": "I", "severity": "info"}},
             {"duration": "0:00:11", "percent": "100", "requests": "555"}]
    called = fake("nuclei", f"for line in {json.dumps([json.dumps(line) for line in lines])}:\n"
                            "    say(line.replace('BASE', args[1]))\nsay('{broken')")
    site = serve(Site)
    ctx, found = context(site, f"sid={SECRET}")
    assert run("nuclei", ctx) == "Finished. 3 issue(s) found."
    git, bare, info = found
    assert (git.kind, git.severity, git.cwe, git.source) == ("nuclei-git-config", "Medium", "CWE-200", "nuclei")
    assert git.url == site + ".git/config" and "a=1" in git.evidence and git.vector.startswith("CVSS:3.1")
    assert "hunter2" not in repr(found) and SECRET not in repr(found) and "can be a secret" in git.evidence
    assert bare.severity == "Critical" and info.severity == "Info" and not info.vector
    args, environment, files = called()
    assert Path(environment["HOME"]) == tools._nuclei_home() and SECRET not in str(args)
    assert re.findall(r"\w+(?=\.yaml)", files[args[args.index("-t") + 1]][1]) == ["good"]
    mode, login = files[args[args.index("-secret-file") + 1]]
    login, = json.loads(login)["static"]
    assert mode.endswith("600") and login["domains"] == [parse_target(site).netloc]
    assert login["headers"] == [{"key": "Cookie", "value": f"sid={SECRET}"}]


def test_nuclei_needs_templates_and_says_if_it_gave_up(serve, fake):
    fake("nuclei", "")
    with pytest.raises(tools.ToolError, match="Download templates"):
        run("nuclei", context(serve(Site))[0])
    with pytest.raises(tools.ToolError, match="could not be downloaded"):
        tools.download_templates(threading.Event())


def test_nuclei_that_gave_up_is_not_called_finished(serve, fake, templates):
    fake("nuclei", """say('{"percent": "37", "requests": "228"}')""")
    with pytest.raises(tools.ToolError, match="gave up after 37%"):
        run("nuclei", context(serve(Site))[0])


# In the app

def shown(window):
    """The Results table on the Tools page: {tool and its closing message: rows}."""
    tops = [window.tools.results.topLevelItem(n) for n in range(window.tools.results.topLevelItemCount())]
    return {top.text(0): [[top.child(n).text(c) for c in (0, 2, 3)] for n in range(top.childCount())] for top in tops}


def test_ticked_tools_run_in_the_scan_and_show_their_results(window, serve, fake, wordlist, tmp_path):
    called = fake("ffuf", FFUF)
    fake("dirb", "sys.exit(1)")
    fake("nmap", "say('Discovered open port 80/tcp on 127.0.0.1'); sys.exit(1)")
    site, card = serve(Site), window.tools.cards["ffuf"]
    for key in ("ffuf", "dirb"):
        window.tools.cards[key]._choose_list(wordlist)
    window.preferences.pages.setValue(1)
    scan(window, site)
    assert not shown(window) and "Tool results" not in report.to_html(window.db.scan(window.scan_id), [], [], [])
    before = window.issues.model.rowCount()

    for key in ("ports", "ffuf", "dirb"):
        window.ticks[key].setChecked(True)
    window.login_toggle.setChecked(True)
    window.cookie.setText(f"sid={SECRET}")
    window.go("tools")
    card.flags.setText("-o /tmp/x")
    assert "not accepted" in card.note.text() and not card.command.toPlainText()
    window.scan_button.click()
    assert "not accepted" in window.message.text() and not window.runner.current and len(window.db.scans()) == 1
    card.flags.setText("-fc 500")
    assert "-fc 500" in card.command.toPlainText() and SECRET not in card.command.toPlainText()
    scan(window, site)
    assert window.db.scan(window.scan_id)["status"] == "done"  # a tool that fails does not fail the scan
    assert window.issues.model.rowCount() == before + 3 and SECRET not in str(called()[0])
    ports, ffuf, dirb = shown(window).items()
    assert ports[0].startswith("Port scan: nmap stopped with an error") and ports[1][0][:2] == ["Port 80 is open", "80/tcp"]
    assert ffuf[0].startswith("ffuf: Finished. 2 address(es) listed.") and len(ffuf[1]) == 2
    assert ffuf[1][0][2].startswith("answered ")
    assert dirb == ("dirb: dirb stopped with an error: code 1", [])
    assert "ffuf: 2 address(es) listed." in window.overview.status.text()

    window.export_report(tmp_path / "r.html")
    html = (tmp_path / "r.html").read_text()
    results = html.partition("<h2>Tool results</h2>")[2].partition("<h2>")[0]
    for text in ("<h3>Port scan</h3>", "<td>80/tcp</td>", "<h3>ffuf</h3>", "answered 403", "-fc 500", "ran without the login"):
        assert text in results, text
    assert SECRET not in html and "Security headers" in html
    window.open_scan(window.scan_id - 1)
    assert not shown(window) and window.tools.no_results.isVisibleTo(window.tools)


def test_a_ticked_tool_that_cannot_run_stops_the_scan_before_it_starts(window, fake, wordlist):
    window.url.setText("http://a.example/")
    window.ticks["nuclei"].setChecked(True)
    window.scan_button.click()
    assert "sudo apt install nuclei. Or untick nuclei." in window.message.text()
    fake("nuclei", "")
    window.scan_button.click()
    assert "Download templates" in window.message.text() and not window.db.scans()
    assert type(window)(window.db, window.settings).ticks["nuclei"].isChecked()  # remembered


def test_stopping_during_a_tool_keeps_what_it_found(window, serve, fake, wordlist):
    fake("nmap", "say('Discovered open port 80/tcp on 127.0.0.1'); time.sleep(60)")
    fake("ffuf", FFUF)
    window.tools.cards["ffuf"]._choose_list(wordlist)
    window.preferences.pages.setValue(1)
    for key in ("ports", "ffuf"):
        window.ticks[key].setChecked(True)
    window.url.setText(serve(Site))
    window.scan_button.click()
    wait_for(lambda: window.overview.status.text() == "nmap")
    end = time.monotonic() + 1
    wait_for(lambda: time.monotonic() > end)
    window.scan_button.click()
    wait_for(lambda: not window.runner.current and not window.refresh_timer.isActive())
    assert window.db.scan(window.scan_id)["status"] == "stopped"
    ports, ffuf = shown(window).items()
    assert ports[0] == "Port scan: Stopped early." and ports[1][0][1] == "80/tcp"
    assert ffuf == ("ffuf: Not reached.", [])


def test_settings_are_remembered_and_restored(window, bin_folder, wordlist):
    window.go("tools")
    card = window.tools.cards["ffuf"]
    assert "sudo apt install ffuf" in card.missing.text()
    card._choose_list(wordlist)
    card.fields["threads"][0].setValue(3)
    card.fields["depth"][0].setValue(2)
    window.tools.cards["ports"].fields["versions"][0].setChecked(False)
    wait_for(lambda: "3 words, without 2" in card.note.text())
    again = type(window.tools)(window.settings)
    assert again.cards["ffuf"].values() | {"threads": 3, "depth": 2, "wordlist": wordlist} == again.cards["ffuf"].values()
    assert again.cards["ports"].values()["versions"] is False
    card.restore()
    assert card.values()["threads"] == 10 and card.values()["wordlist"] != wordlist


def test_tool_results_in_reports():
    """Also of scans from older versions, which can have only tool runs, and several of the same tool."""
    db = Database(":memory:")
    number = db.new_scan("http://a.example/")
    assert not report.tools_html(db.scan(number), [])
    run = {"tool": "ffuf", "command": "ffuf <x>", "text": "Stopped early.", "gaps": ["a & b"]}
    db.set_coverage(number, {"tools": [run, run | {"text": "Finished."}, run | {"tool": "dirb"}]})
    for source, evidence in (("ffuf", "GET <1>\nmore"), ("dirb", "GET <2>\nmore")):
        db.add_finding(number, make("found-path", "http://a.example/<b>", evidence, source))
    db.add_finding(number, make("robots", "http://a.example/", "other", "Python checks"))
    html = report.tools_html(db.scan(number), db.findings(number))
    ffuf, dirb = html.split("<h3>")[1:]
    assert "Stopped early." in ffuf and "Finished." in ffuf and "ffuf &lt;x&gt;" in ffuf and "a &amp; b" in ffuf
    assert ffuf.count("<tr><td>") == 1 and "<td>http://a.example/&lt;b&gt;</td><td>GET &lt;1&gt;</td>" in ffuf
    assert "<td>GET &lt;2&gt;</td>" in dirb and "other" not in html
    assert "Not recorded for this scan" in report.coverage_html(db.scan(number))


# The real tools. The site is on this computer.

def installed(name):
    return pytest.mark.skipif(not shutil.which(name), reason=f"{name} is not installed")


def paced(rate):
    times = [when for when, *_ in Site.seen]
    return all(later - first > 0.8 for first, later in zip(times, times[round(rate * 1.3):]))


@installed("ffuf")
@pytest.mark.parametrize("over", [{}, {"extensions": "php", "depth": 1, "flags": "-fs 99999 -timeout 5"}])
def test_real_ffuf(serve, wordlist, over):
    site = serve(Site)
    ctx, found = context(site, f"sid={SECRET}", rate=20)
    ctx.home
    Site.seen.clear()
    Path(wordlist).write_text(WORDS + "".join(f"none{n}\n" for n in range(50)))
    assert run("ffuf", ctx, 20, wordlist=wordlist, **over).startswith("Finished")
    assert {site + "admin", site + "login"} | ({site + "admin/login"} if over else set()) <= {f.url for f in found}
    assert {cookie for _, _, cookie, _ in Site.seen} == {f"sid={SECRET}"} and paced(20)
    assert not any("logout" in path or "delete" in path for _, path, *_ in Site.seen)


@installed("dirb")
def test_real_dirb(serve, wordlist):
    site = serve(Site)
    ctx, found = context(site, f"sid={SECRET}", rate=20)
    ctx.home
    Site.seen.clear()
    assert run("dirb", ctx, 20, wordlist=wordlist, recursive=True, extensions="php", flags="-f").startswith("Finished")
    assert {f.url for f in found} == {site + "admin/", site + "login", site + "admin/login"}
    assert {cookie for _, _, cookie, _ in Site.seen} == {None} and paced(20)
    assert not any("logout" in path or "delete" in path for _, path, *_ in Site.seen)


@installed("nmap")
def test_real_port_scan(serve):
    """With RustScan too, if it is installed."""
    site = serve(Site)
    ctx, found = context(site)
    port = parse_target(site).port
    if run("ports", ctx, ports="own", list=f"{port},1", flags="--version-light").startswith("Finished"):
        assert [f.param for f in found] == [f"{port}/tcp"] and "nginx 1.18.0" in found[0].evidence
        assert ctx.technologies == [("nginx", "1.18.0", "cpe:/a:igor_sysoev:nginx:1.18.0")]


@installed("nuclei")
def test_real_nuclei(serve, templates):
    """With one template written here, because the real ones are a big download."""
    file = tools._nuclei_home() / ".local/nuclei-templates/http/good.yaml"
    file.write_text(GOOD.replace("name: A", "name: A\n  author: x\n  severity: low") + '      - "{{BaseURL}}/.git/config"\n'
                    '    matchers:\n      - type: word\n        words: ["repositoryformatversion"]\n')
    site = serve(Site)
    ctx, found = context(site, f"sid={SECRET}")
    ctx.home
    Site.seen.clear()
    assert run("nuclei", ctx) == "Finished. 1 issue(s) found."
    assert found[0].url == site + ".git/config" and found[0].severity == "Low"
    assert {cookie for _, _, cookie, _ in Site.seen} == {f"sid={SECRET}"}
