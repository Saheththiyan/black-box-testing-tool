"""Python checks. Each is a function taking a Context; CHECKS lists them in running order."""
from functools import cached_property
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

from ..issues import make
from ..lookup import Lookup
from ..net import MAX_BODY

MAX_SCRIPTS = 30


class Context:
    """What a check gets to work with: the locked HTTP client and callbacks for reporting."""
    source = "Python checks"

    def __init__(self, client, on_finding, on_log, on_technology=lambda *args: None, lookup=None):
        self.client = client
        self.target = client.target
        self.log = on_log
        self.on_technology = on_technology
        self.add = on_finding
        self.lookup = lookup or Lookup(log=on_log)
        self.technologies = []  # (name, version, cpe)

    @cached_property
    def home(self):
        return self.client.get(self.target.url)

    @cached_property
    def scripts(self):
        """(url, text) of the scripts the page loads from the target host."""
        soup = BeautifulSoup(self.home.text, "html.parser")
        links = [tag["src"] for tag in soup.find_all("script", src=True)]
        links += [tag["href"] for tag in soup.find_all("link", href=True, rel="modulepreload")]
        every = dict.fromkeys(urljoin(self.home.url, link) for link in links)
        urls = [url for url in every if self.client.in_scope(url)]
        if len(every) > len(urls):
            self.log(f"{len(every) - len(urls)} scripts on other hosts were not read.")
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


from . import disclosure, headers, leaked_keys, technology, tls  # noqa: E402

CHECKS = [
    ("Security headers", headers.security_headers),
    ("Cookies", headers.cookies),
    ("Cross-origin access", headers.cors),
    ("Software banners", disclosure.banners),
    ("Page comments", disclosure.comments),
    ("Leaked keys in JavaScript", leaked_keys.leaked_keys),
    ("Error pages", disclosure.error_pages),
    ("robots.txt", disclosure.robots),
    ("Exposed files", disclosure.exposed_files),
    ("Directory listing", disclosure.directory_listing),
    ("Encryption", tls.encryption),
    ("Technologies", technology.technologies),
    ("Deprecated versions and known CVEs", technology.versions),
]
