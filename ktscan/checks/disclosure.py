import re
import secrets
from itertools import product
from urllib.parse import urljoin, urlsplit

import requests
from bs4 import BeautifulSoup, Comment

from ..net import join
from . import crawl

BANNERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "X-Drupal-Cache",
           "X-Runtime", "Via")
TRACE_RE = re.compile(
    r"Traceback \(most recent call last\)|\bat [\w$.<>]+\([\w$]+\.java:\d+\)|\n?\s*at .{1,200}\.js:\d+:\d+"
    r"|<b>(?:Fatal error|Warning|Parse error)</b>:.{1,300} on line|\bSystem\.\w+Exception\b|DEBUG = True"
    r"|Whitelabel Error Page|SQLSTATE\[|You have an error in your SQL syntax|ORA-\d{5}|/(?:var/www|usr/src/app|home/\w+)/",
    re.I)
COMMENT_RE = re.compile(
    r"passw|secret|api.?key|token|credential|todo|fixme|hack\b|debug|internal|staging"
    r"|\b(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2,3}\b", re.I)
LISTING_RE = re.compile(r"<title>\s*(?:Index of /|Directory listing for /|listing directory )", re.I)

# path, issue kind, pattern that must appear at the start of the file. The pattern stops pages that answer
# every address with "200 OK" from being reported.
FILES = [
    ("/.git/HEAD", "exposed-git", re.compile(rb"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)")),
    ("/.env", "exposed-env", re.compile(rb"\A(?:\s*#[^\n]*\n|\s*\n)*(?:export )?[A-Z][A-Z0-9_]*\s*=", re.I)),
    ("/server-status", "exposed-status", re.compile(rb"Apache Server Status for")),
    ("/phpinfo.php", "exposed-status", re.compile(rb"<title>[^<]*phpinfo\(\)")),
    ("/actuator/env", "exposed-status", re.compile(rb'\A\s*\{.*"propertySources"', re.S)),
    ("/debug/pprof/", "exposed-status", re.compile(rb"Types of profiles available")),
]
MAX_FOLDERS = 20


def banners(page):
    for name in BANNERS:
        value = page.headers.get(name)
        if value:
            yield "banner", f"{name}: {value}", name


def comments(page):
    if "html" not in page.headers.get("Content-Type", ""):
        return
    soup = BeautifulSoup(page.text, "html.parser")
    found = [c.strip() for c in soup.find_all(string=lambda s: isinstance(s, Comment)) if COMMENT_RE.search(c)]
    if found:
        yield "html-comment", "\n---\n".join(text[:400] for text in found[:10]), ""


def error_pages(ctx):
    for path in (f"/{secrets.token_hex(8)}", f"/{secrets.token_hex(4)}.php?id[]=%27"):
        response = ctx.client.get(path)
        match = TRACE_RE.search(response.text)
        if match and not TRACE_RE.search(ctx.home.text):
            start = max(0, match.start() - 150)
            return ctx.report("error-trace", ctx.target.origin + "/",
                              f"Requested {response.url} (status {response.status_code})\n\n"
                              + response.text[start:match.end() + 350], confidence="Likely")


def robots(ctx):
    response = ctx.client.get("/robots.txt")
    # Both have been read by now, and most sites have them, so the tools that guess need not list them.
    ctx.known |= {ctx.target.origin + "/robots.txt", ctx.target.origin + "/sitemap.xml"}
    if response.status_code == 200 and "html" not in response.headers.get("Content-Type", ""):
        paths = re.findall(r"^\s*Disallow:\s*(/\S+)", response.text, re.I | re.M)
        if paths:
            ctx.report("robots", response.url, "\n".join(dict.fromkeys(paths[:40])))


def _folders(ctx):
    """The folders of the entered address and of every page found, because an app can sit in any of them."""
    def above(*urls):
        paths = [urlsplit(url).path.split("/")[:-1] for url in urls]
        return {"/".join(parts[:end]): True for parts in paths for end in range(1, len(parts) + 1)}
    found = above(*(page.url for page in ctx.pages))
    folders = list(above(ctx.target.url, ctx.home.url) | dict.fromkeys(sorted(found, key=lambda path: path.count("/"))))
    if len(folders) > MAX_FOLDERS:
        ctx.gap(f"Exposed files were looked for in only {MAX_FOLDERS} of the site's {len(folders)} folders.")
    return folders[:MAX_FOLDERS]


def exposed_files(ctx):
    for folder, (path, kind, pattern) in product(_folders(ctx), FILES):
        response = ctx.client.get(ctx.target.origin + folder + path)
        if response.status_code != 200 or not pattern.search(response.content[:200_000]):
            continue
        if kind == "exposed-env":
            names = re.findall(r"^\s*(?:export )?([A-Za-z][A-Za-z0-9_]*)\s*=", response.text, re.M)
            evidence = "Variables found: " + ", ".join(names[:40])
        elif kind == "exposed-git":
            evidence = response.text[:200]
        else:
            evidence = f"The page answered 200 OK with {len(response.content)} bytes of diagnostics."
        ctx.report(kind, response.url, evidence)


def directory_listing(ctx):
    """Look at the folders that hold the pages' own assets."""
    folders = {}  # path: address
    for page in ctx.pages:
        for tag in BeautifulSoup(page.text, "html.parser").find_all(["script", "link", "img"]):
            url = join(page.url, tag.get("src") or tag.get("href") or "")
            path = urlsplit(url).path
            if ctx.client.in_scope(url) and path.count("/") > 1:
                folder = path.rpartition("/")[0] + "/"
                # The same folder on another port or over plain HTTP is mostly the same one, so it is not listed twice.
                if folder not in folders or urlsplit(url)[:2] == urlsplit(page.url)[:2]:
                    folders[folder] = urljoin(url, folder)
    for url in list(folders.values())[:20]:
        try:
            response = ctx.client.get(url)
        except requests.RequestException:  # such as another port that does not answer
            ctx.log(f"Could not read {ctx.client.session.redact(url)}")
            ctx.skip(crawl.NO_ANSWER, url)
            continue
        if response.status_code == 200 and LISTING_RE.search(response.text):
            ctx.report("listing", response.url, response.text[:600])
