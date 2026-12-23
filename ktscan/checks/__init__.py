"""Python checks. Each is a function taking a Context; CHECKS lists them in running order."""
from functools import cached_property
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

from ..issues import make
from ..lookup import Lookup
from ..net import MAX_BODY, Stopped

MAX_SCRIPTS = 60


class Context:
    """What a check gets to work with: the locked HTTP client and callbacks for reporting."""
    source = "Python checks"

    def __init__(self, client, on_finding, on_log, on_technology=lambda *args: None, lookup=None,
                 on_page=lambda url: None, max_pages=30):
        self.client = client
        self.target = client.target
        self.log = on_log
        self.on_technology = on_technology
        self.add = on_finding
        self.on_page, self.max_pages = on_page, max_pages
        self.lookup = lookup or Lookup(log=on_log)
        self.technologies = []  # (name, version, cpe)

    @cached_property
    def home(self):
        return self.client.get(self.target.url)

    @cached_property
    def pages(self):
        return crawl.crawl(self, self.max_pages)

    def check_stop(self):
        if self.client.stop.is_set():
            raise Stopped

    @cached_property
    def scripts(self):
        """(url, text) of the scripts the pages load from the target host."""
        every = {}
        for page in self.pages:
            soup = BeautifulSoup(page.text, "html.parser")
            links = [tag["src"] for tag in soup.find_all("script", src=True)]
            links += [tag["href"] for tag in soup.find_all("link", href=True, rel="modulepreload")]
            every |= dict.fromkeys(urljoin(page.url, link) for link in links)
        urls = [url for url in every if self.client.in_scope(url)]
        if len(every) > len(urls):
            self.log(f"{len(every) - len(urls)} script(s) on other hosts were not read.")
        if len(urls) > MAX_SCRIPTS:
            self.log(f"Only the first {MAX_SCRIPTS} of {len(urls)} scripts were read.")
        found = []
        for url in urls[:MAX_SCRIPTS]:
            try:
                response = self.client.get(url)
            except requests.RequestException:
                self.log(f"Could not read {self.client.session.redact(url)}")
                continue
            if len(response.content) >= MAX_BODY:
                self.log(f"Only the first {MAX_BODY // 1024 // 1024} MB of {self.client.session.redact(url)} was read.")
            if response.status_code == 200:
                response.encoding = "utf-8"  # what browsers assume in practice; guessing is slow on large files
                found.append((url, response.text))
        return found

    def report(self, kind, url, evidence, **overrides):
        # Responses can echo the session back, so hide it before anything is stored.
        evidence = self.client.session.redact(evidence)
        self.add(make(kind, self.client.session.redact(url), evidence, self.source, **overrides))


from . import content, crawl, disclosure, headers, leaked_keys, technology, tls  # noqa: E402


def each_page(check):
    """Run a check on every page, and report a problem seen on many pages as one issue that lists them."""
    def run(ctx):
        groups = {}
        for page in ctx.pages:
            ctx.check_stop()
            for kind, evidence, param in check(page):
                groups.setdefault((kind, param), {}).setdefault(page.url, evidence)
        for (kind, param), found in groups.items():
            first, evidence = next(iter(found.items()))
            if len(found) == len(ctx.pages) > 1:  # the report already lists every page once
                evidence = f"Seen on all {len(found)} pages. Example from the first:\n{evidence[:1500]}"
            elif len(found) > 1:
                more = f"\n…and {len(found) - 50} more" if len(found) > 50 else ""
                evidence = (f"Seen on {len(found)} of {len(ctx.pages)} pages. Example from the first:\n{evidence[:1500]}"
                            "\n\nPages:\n" + "\n".join(list(found)[:50]) + more)
            ctx.report(kind, first, evidence, param=param)
    return run


CHECKS = [
    ("Finding pages", lambda ctx: ctx.pages),
    ("Security headers", each_page(headers.security_headers)),
    ("Cookies", each_page(headers.cookies)),
    ("Cross-origin access", headers.cors),
    ("Software banners", each_page(disclosure.banners)),
    ("Page comments", each_page(disclosure.comments)),
    ("Page content", each_page(content.page_content)),
    ("Leaked keys in pages", each_page(leaked_keys.keys_in_page)),
    ("Leaked keys in JavaScript", leaked_keys.keys_in_scripts),
    ("Error pages", disclosure.error_pages),
    ("robots.txt", disclosure.robots),
    ("Exposed files", disclosure.exposed_files),
    ("Directory listing", disclosure.directory_listing),
    ("Encryption", tls.encryption),
    ("Technologies", technology.technologies),
    ("Deprecated versions and known CVEs", technology.versions),
]
