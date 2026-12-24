import re

import requests

from . import crawl

MAX_APIS = 20


def _csp(value):
    directives = {}
    for part in value.split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0].lower(), [word.lower() for word in words[1:]])
    return directives


def security_headers(page):
    headers, url = page.headers, page.url
    policy = headers.get("Content-Security-Policy", "")
    csp = _csp(policy)
    if not policy:
        yield "csp-missing", "The response has no Content-Security-Policy header.", ""
    else:
        scripts = csp.get("script-src", csp.get("default-src"))
        if scripts is None:
            yield "csp-weak", f"No script-src or default-src directive.\nContent-Security-Policy: {policy}", ""
        else:
            # Browsers ignore 'unsafe-inline' when a nonce or hash is present.
            strict = any(source.startswith(("'nonce-", "'sha")) for source in scripts)
            bad = [s for s in scripts if s in ("'unsafe-eval'", "*", "http:", "https:", "data:")
                   and not ("'strict-dynamic'" in scripts and s in ("*", "http:", "https:"))
                   or (s == "'unsafe-inline'" and not strict)]
            if bad:
                yield "csp-weak", f"Unsafe sources: {', '.join(bad)}\nContent-Security-Policy: {policy}", ""

    if url.startswith("https:"):
        hsts = headers.get("Strict-Transport-Security")
        if hsts is None:
            yield "hsts-missing", "The HTTPS response has no Strict-Transport-Security header.", ""
        else:
            age = re.search(r'max-age\s*=\s*"?(\d+)', hsts, re.I)
            if not age or int(age[1]) < 15768000:
                yield "hsts-weak", f"Strict-Transport-Security: {hsts}", ""

    frame = headers.get("X-Frame-Options", "")
    if "frame-ancestors" not in csp and frame.strip().upper() not in ("DENY", "SAMEORIGIN"):
        yield "framing", f"No frame-ancestors directive. X-Frame-Options: {frame or 'not set'}", ""
    if headers.get("X-Content-Type-Options", "").strip().lower() != "nosniff":
        yield "nosniff-missing", "X-Content-Type-Options is not set to nosniff.", ""
    if "Referrer-Policy" not in headers:
        yield "referrer-missing", "The response has no Referrer-Policy header.", ""
    if "Permissions-Policy" not in headers:
        yield "permissions-missing", "The response has no Permissions-Policy header.", ""


def hide_cookie(line):
    name, _, rest = line.partition("=")
    return f"Set-Cookie: {name.strip()}=[value hidden];{';'.join(rest.split(';')[1:])}"


def cookies(page):
    yield from weak_cookies(page)
    for response in page.history:
        for kind, shown, name in weak_cookies(response):
            yield kind, f"{shown}\nSet by {response.url}", name
    if without := getattr(page, "without_login", None):
        for response in (*without.history, without):
            for kind, shown, name in weak_cookies(response):
                yield kind, f"{shown}\nSet by {response.url} for a visitor without the login", name


def weak_cookies(response):
    """Yield (issue kind, the header without its value, cookie name) for one response."""
    for line in response.raw.headers.getlist("Set-Cookie"):
        name, _, rest = line.partition("=")
        name = name.strip()
        flags = {part.partition("=")[0].strip().lower() for part in rest.split(";")[1:]}
        shown = hide_cookie(line)
        if "secure" not in flags and response.url.startswith("https:"):
            yield "cookie-secure", shown, name
        if "httponly" not in flags:
            yield "cookie-httponly", shown, name
        if "samesite" not in flags:
            yield "cookie-samesite", shown, name


def cors(ctx):
    if len(ctx.apis) > MAX_APIS:
        ctx.gap(f"Cross-origin access was tested on only the first {MAX_APIS} of {len(ctx.apis)} API addresses.")
    groups = {}
    for url in dict.fromkeys([ctx.target.url, *ctx.apis[:MAX_APIS]]):
        try:
            kind, evidence = _cors(ctx, url)
        except requests.RequestException:
            if url == ctx.target.url:
                raise
            ctx.log(f"Could not read {ctx.client.session.redact(url)}")
            ctx.skip(crawl.NO_ANSWER, url)
            continue
        if kind:
            groups.setdefault(kind, {})[url] = evidence
    for kind, found in groups.items():
        (first, evidence), *others = found.items()
        if others:
            evidence += "\n\nThe same at:\n" + "\n".join(url for url, _ in others)
        ctx.report(kind, first, evidence)


def _cors(ctx, url):
    """The kind of issue at an address and its evidence, or two empty texts."""
    for origin in ("https://origin-check.example", "null"):
        headers = ctx.client.get(url, headers={"Origin": origin}).headers
        allowed = headers.get("Access-Control-Allow-Origin", "")
        credentials = headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        evidence = (f"Sent Origin: {origin}\nAccess-Control-Allow-Origin: {allowed}\n"
                    f"Access-Control-Allow-Credentials: {str(credentials).lower()}")
        if allowed == origin and credentials:
            return "cors-credentials", evidence
        if allowed in ("*", origin):
            return "cors-open", evidence
    return "", ""
