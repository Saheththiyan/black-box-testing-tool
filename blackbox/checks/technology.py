import re
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

from ..lookup import fingerprint_cpes

# Version comments that popular libraries keep at the top of their files, even when minified.
LIBRARIES = {
    "jQuery": r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)",
    "jQuery UI": r"jQuery UI - v(\d+\.\d+\.\d+)",
    "Bootstrap": r"Bootstrap(?:\.js|:[\w.-]+\.js)? v(\d+\.\d+\.\d+)",
    "AngularJS": r"AngularJS v(\d+\.\d+\.\d+)",
    "Vue.js": r"Vue\.js v(\d+\.\d+\.\d+)",
    "Moment.js": r"moment\.js\s*(?:\n|\s|//|!)*version\s*:\s*(\d+\.\d+\.\d+)",
    "Lodash": r"lodash (?:\(Custom Build\) )?(?:lodash\.com/license \| )?v?(\d+\.\d+\.\d+)",
}


def technologies(ctx):
    """Fingerprint the page we already fetched, then read version comments in the site's own scripts."""
    import tldextract
    import wappalyzer.core.analyzer as analyzer
    # The library would download a domain list we do not need; use its built-in copy.
    analyzer.tldextract.extract = tldextract.TLDExtract(suffix_list_urls=())

    # "fast" analyses this response only and sends no requests of its own, so the scope lock holds.
    found = {name: details["version"] for name, details in
             analyzer.analyze_from_response(ctx.home, "fast").items()}
    for name, version in _script_versions(ctx):
        found[name] = version
    for name, version in found.items():
        ctx.technologies.append((name, version, fingerprint_cpes().get(name.lower(), "")))
        ctx.on_technology(name, version, fingerprint_cpes().get(name.lower(), ""), ctx.source)
    ctx.log(f"Technologies found: {len(found)}")


def _script_versions(ctx):
    soup = BeautifulSoup(ctx.home.text, "html.parser")
    scripts = dict.fromkeys(urljoin(ctx.home.url, tag["src"]) for tag in soup.find_all("script", src=True))
    for url in [u for u in scripts if ctx.client.in_scope(u)][:15]:
        try:
            text = ctx.client.get(url).text
        except requests.RequestException:
            continue
        for name, pattern in LIBRARIES.items():
            match = re.search(pattern, text)
            if match:
                yield name, match[1]


def versions(ctx):
    """Check each detected version for end of support and known CVEs."""
    known = [tech for tech in ctx.technologies if tech[1]]
    if not known:
        return ctx.log("No version numbers were visible, so there is nothing to look up.")
    for name, version, cpe in known:
        for finding in ctx.lookup.assess(name, version, cpe, ctx.target.origin + "/", ctx.source):
            ctx.add(finding)
