import re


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
    for line in page.raw.headers.getlist("Set-Cookie"):
        name, _, rest = line.partition("=")
        name = name.strip()
        flags = {part.partition("=")[0].strip().lower() for part in rest.split(";")[1:]}
        shown = hide_cookie(line)
        if "secure" not in flags and page.url.startswith("https:"):
            yield "cookie-secure", shown, name
        if "httponly" not in flags:
            yield "cookie-httponly", shown, name
        if "samesite" not in flags:
            yield "cookie-samesite", shown, name


def cors(ctx):
    for origin in ("https://origin-check.example", "null"):
        headers = ctx.client.get(ctx.target.url, headers={"Origin": origin}).headers
        allowed = headers.get("Access-Control-Allow-Origin", "")
        credentials = headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        evidence = (f"Sent Origin: {origin}\nAccess-Control-Allow-Origin: {allowed}\n"
                    f"Access-Control-Allow-Credentials: {str(credentials).lower()}")
        if allowed == origin and credentials:
            return ctx.report("cors-credentials", ctx.target.url, evidence)
        if allowed in ("*", origin):
            return ctx.report("cors-open", ctx.target.url, evidence)
