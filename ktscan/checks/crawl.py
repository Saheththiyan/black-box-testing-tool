"""Finds the site's own pages from links, the sitemap and scripts. Only visits pages; never submits forms."""
import json
import re
from collections import Counter
from urllib.parse import unquote, urldefrag, urlsplit

import requests
from bs4 import BeautifulSoup

from ..net import OutOfScope, join

# Following these could end the session or change data, because some sites act on a plain link.
RISKY = re.compile(r"(?<![a-z])(?:log|sign)[-_ ]?(?:out|off)(?![a-z])|(?<![a-z])(?:delete|remove|destroy|drop|unsubscribe"
                   r"|cancel|revoke|reset|disable|deactivate|purge|end[-_ ]?session)(?![a-z])", re.I)
# Scripts also name addresses that are meant for form data rather than for visiting, so more is skipped there.
ACTION = re.compile(r"(?<![a-z.])(?:add|apply|approve|book|buy|change|checkout|clear|confirm|create|do|edit|execute|import"
                    r"|insert|install|invite|order|pay|post|publish|purchase|register|restart|run|save|send|set|start|stop"
                    r"|submit|subscribe|sync|transfer|trigger|update|upload|vote|withdraw)(?![a-z])", re.I)
FILES = re.compile(r"\.(?:7z|avi|bmp|css|csv|docx?|eot|exe|gif|gz|ico|iso|jpe?g|js|json|map|mov|mp[34]|pdf|png|pptx?|rar"
                   r"|rss|svg|tar|tiff?|ttf|txt|wav|webm|webp|woff2?|xlsx?|xml|zip)$", re.I)
# A quoted address on this site: "/account/view" or "index.jsp?content=news".
IN_SCRIPT = re.compile(r"""(["'`])((?:/(?!/)|(?=[\w./-]+\.(?:html?|php|jsp|aspx?|do|cfm)\b))[\w./%-]*(?:\?[\w./%=&;+-]*)?)\1""")
MAX_FROM_SCRIPTS = 200
SAME_LIMIT = 3  # in a row; calendars and filters can offer endless addresses that all show the same thing
NEW_WORDS = 3  # a variation with fewer words of its own than this shows the same thing

RISK, NEEDS_LOGIN, NO_ANSWER = "Could log out or change data", "Needs a login or more rights", "Could not be read"
LIMIT, REPEATS = "Over the page limit", "Variation of a page that kept showing nothing new"


def _origin(url):
    return urlsplit(url)[:2]


def _risky(text, pattern=RISKY):
    return bool(pattern.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "-", unquote(text))))  # deleteUser reads as delete-User


def links(soup, url):
    """Yield (address, whether the link text looks risky)."""
    base = soup.find("base", href=True)
    start = join(url, base["href"]) or url if base else url
    for tag in soup.find_all(["a", "area", "iframe", "frame"]):
        href = tag.get("href") or tag.get("src")
        if href and (address := join(start, href)):
            yield urldefrag(address).url, _risky(tag.get_text(" ", strip=True))


def in_script(text, url):
    """Yield (address, whether it looks like an action) for the addresses on this site that a script mentions."""
    for match in IN_SCRIPT.finditer(text):
        if len(match[2]) > 1:
            yield join(url, match[2]), _risky(match[2], ACTION)


def in_description(ctx, page):
    """Yield (address, whether it looks like an action) for what an OpenAPI or Swagger description says can be read."""
    needs_values = elsewhere = 0
    try:
        api = json.loads(page.text)
        base = api["servers"][0]["url"] if api.get("servers") else api.get("basePath") or ""
        for path, methods in api["paths"].items():
            if "get" not in methods:
                continue
            url, given = join(page.url, base.rstrip("/") + path), [methods, methods["get"]]
            if "{" in url or any(value.get("required") for part in given for value in part.get("parameters") or []):
                needs_values += 1
            elif _origin(url) != _origin(page.url):
                elsewhere += 1
            else:
                yield url, _risky(f"{path} {methods['get'].get('operationId') or ''}", ACTION)
    except (ValueError, LookupError, TypeError, AttributeError, RecursionError):
        return  # not a description, or a broken one
    if needs_values:
        ctx.gap(f"{needs_values} API address(es) were not requested, because they need values that only you know.")
    if elsewhere:
        ctx.gap(f"{elsewhere} API address(es) are on another host or port. Scan that address too.")


def _group(url):
    """Addresses that differ only in numbers or in the query are variations of one page."""
    return re.sub(r"\d+", "0", urlsplit(url).path)


def words(soup):
    """What a page says, without the numbers, so that two dates in a calendar look the same."""
    return set(re.findall(r"[^\W\d_]{3,}", soup.get_text(" ").lower()))


def _asks_password(soup):
    return bool(soup.find("input", type=re.compile("^password$", re.I)))


class _Crawl:
    def __init__(self, ctx, limit):
        self.ctx, self.limit = ctx, limit
        self.pages, self.seen, self.queue = [], {ctx.home.url, ctx.target.url}, []
        self.known = {}  # group: words seen on its pages so far
        self.visits, self.same, self.said = Counter(), Counter(), set()
        self.scripts, self.from_scripts = set(), 0

    def add(self, urls, from_script=False):
        for url, risky in urls:
            if url in self.seen or _origin(url) != _origin(self.ctx.home.url) or len(url) > 2000:
                continue
            if from_script and self.from_scripts >= MAX_FROM_SCRIPTS:
                return
            parts = urlsplit(url)
            if FILES.search(parts.path):
                continue
            self.seen.add(url)
            if risky or _risky(f"{parts.path}?{parts.query}"):
                self.ctx.skip(RISK, url)
            else:
                self.from_scripts += from_script
                self.queue.append((url, from_script, _group(url)))

    def next(self):
        """Links come before addresses from scripts, and pages not seen yet before variations of a page."""
        best = min(self.queue, key=lambda waiting: (waiting[1], self.visits[waiting[2]]))
        self.queue.remove(best)
        return best

    def keep(self, page, soup):
        """Add a page to the results and queue what it mentions."""
        self.seen.add(page.url)
        self.pages.append(page)
        said, known = words(soup), self.known.setdefault(_group(page.url), set())
        if self.visits[_group(page.url)] == 1:
            self.same[_group(page.url)] = 0
        else:
            if len(said - known) >= NEW_WORDS:
                self.same[_group(page.url)] = 0
        known |= said
        self.said.add(frozenset(said))
        access = self._access(page, soup)
        self.ctx.access.append(access)
        self.ctx.on_page(self.ctx.client.session.redact(page.url), access)
        for form in soup.find_all("form"):
            self.ctx.forms.add(self.ctx.client.session.redact(join(page.url, form.get("action") or "")))
        if self.limit == 1:
            return
        self.add(links(soup, page.url))
        for tag in soup.find_all("script"):
            url = join(page.url, tag.get("src") or "")
            if not tag.get("src"):
                self.add(in_script(tag.get_text(), page.url), True)
            elif url not in self.scripts and self.ctx.client.in_scope(url):
                self.scripts.add(url)
                # A script's relative addresses count from the page that loads it.
                self.add(in_script(self.ctx.read_script(url) or "", page.url), True)

    def _access(self, page, soup):
        """How a page looks without the login: 'login' if it is not there, 'changes' if it differs, or 'public'."""
        client = self.ctx.client
        if not client.session:
            return ""
        try:
            plain = client.get(page.url, login=False)
        except (requests.RequestException, OutOfScope):
            return ""
        page.without_login = plain  # sites set their login cookie only for a visitor who does not have it yet
        if plain.status_code == 429 or plain.status_code >= 500:
            return ""  # the site had a problem, which says nothing about the login
        without = BeautifulSoup(plain.text, "html.parser")
        if ((plain.status_code, plain.url) != (page.status_code, page.url)
                or _asks_password(without) and not _asks_password(soup)):
            return "login"
        return "public" if words(without) == words(soup) else "changes"

    def run(self):
        ctx, home = self.ctx, self.ctx.home
        self.visits[_group(home.url)] += 1
        self.keep(home, BeautifulSoup(home.text, "html.parser"))
        if self.limit > 1:
            self.add(_sitemap(ctx))
            self.add(in_description(ctx, home), True)
        while self.queue and len(self.pages) < self.limit:
            url, from_script, group = self.next()
            if self.same[group] >= SAME_LIMIT:
                ctx.skip(REPEATS, url)
                continue
            self.same[group] += 1  # keep() starts again from 0 if this shows something new
            try:
                page = ctx.client.get(url)
            except (requests.RequestException, OutOfScope):
                ctx.log(f"Could not read {ctx.client.session.redact(url)}")
                ctx.skip(NO_ANSWER, url)
                continue
            if page.status_code in (401, 403):
                ctx.skip(NEEDS_LOGIN, url)
            kind = page.headers.get("Content-Type", "").lower()
            if page.status_code == 200 and "json" in kind and page.url not in ctx.apis:
                ctx.apis.append(page.url)
            if page.status_code != 200 or "html" not in kind:
                continue
            soup = BeautifulSoup(page.text, "html.parser")
            if page.url != url and _asks_password(soup):
                ctx.skip(NEEDS_LOGIN, url)
            known = next((known for known in self.pages if known.url == page.url), None)
            if page.url != url and known:  # redirected to a page we already have
                known.history = known.history + page.history  # these redirects can set cookies too
                continue
            if from_script and frozenset(words(soup)) in self.said:
                continue  # many apps answer every address with the same page
            self.visits[_group(page.url)] += 1
            self.keep(page, soup)
            self.same[group] = self.same[_group(page.url)]  # differs from its own group after a redirect
        for url, *_ in self.queue:
            ctx.skip(LIMIT, url)


def crawl(ctx, limit):
    """Return the entered page followed by the HTML pages reachable from it, up to the limit."""
    if ctx.home.status_code >= 400:
        ctx.log(f"Note: the page answered {ctx.home.status_code}, so results describe an error page.")
    found = _Crawl(ctx, limit)
    found.run()
    if risky := ctx.skipped.get(RISK):
        ctx.log(f"Skipped {risky['count']} links that could log out or change data.")
    if found.queue:
        ctx.log(f"Stopped at the limit of {limit} pages. You can raise it in Settings.")
    ctx.log(f"Pages found: {len(found.pages)}")
    return found.pages


def _sitemap(ctx):
    try:
        text = ctx.client.get("/sitemap.xml").text
    except (requests.RequestException, OutOfScope):
        return []
    found = re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", text)[:500]
    return [(url, False) for address in found if (url := join("", address.replace("&amp;", "&")))]
