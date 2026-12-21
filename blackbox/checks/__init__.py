"""Python checks. Each is a function taking a Context; CHECKS lists them in running order."""
from functools import cached_property

from ..issues import make


class Context:
    """What a check gets to work with: the locked HTTP client and callbacks for reporting."""
    source = "Python checks"

    def __init__(self, client, on_finding, on_log, on_technology=lambda *args: None):
        self.client = client
        self.target = client.target
        self.log = on_log
        self.on_technology = on_technology
        self._on_finding = on_finding

    @cached_property
    def home(self):
        return self.client.get(self.target.url)

    def report(self, kind, url, evidence, **overrides):
        # Responses can echo the session back, so hide it before anything is stored.
        evidence = self.client.session.redact(evidence)
        self._on_finding(make(kind, self.client.session.redact(url), evidence, self.source, **overrides))


from . import disclosure, headers, tls  # noqa: E402

CHECKS = [
    ("Security headers", headers.security_headers),
    ("Cookies", headers.cookies),
    ("Cross-origin access", headers.cors),
    ("Software banners", disclosure.banners),
    ("Page comments", disclosure.comments),
    ("Error pages", disclosure.error_pages),
    ("robots.txt", disclosure.robots),
    ("Exposed files", disclosure.exposed_files),
    ("Directory listing", disclosure.directory_listing),
    ("Encryption", tls.encryption),
]
