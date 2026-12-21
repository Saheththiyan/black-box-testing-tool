import re


def _csp(value):
    directives = {}
    for part in value.split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0].lower(), [word.lower() for word in words[1:]])
    return directives


def security_headers(ctx):
    response = ctx.home
    headers, url = response.headers, response.url
    if response.status_code >= 400:
        ctx.log(f"Note: the page answered {response.status_code}, so header results describe an error page.")

    policy = headers.get("Content-Security-Policy", "")
    csp = _csp(policy)
    if not policy:
        ctx.report("csp-missing", url, "The response has no Content-Security-Policy header.")
    else:
        scripts = csp.get("script-src", csp.get("default-src"))
        if scripts is None:
            ctx.report("csp-weak", url, f"No script-src or default-src directive.\nContent-Security-Policy: {policy}")
        else:
            # Browsers ignore 'unsafe-inline' when a nonce or hash is present.
            strict = any(source.startswith(("'nonce-", "'sha")) for source in scripts)
            bad = [s for s in scripts if s in ("'unsafe-eval'", "*", "http:", "https:", "data:")
                   and not ("'strict-dynamic'" in scripts and s in ("*", "http:", "https:"))
                   or (s == "'unsafe-inline'" and not strict)]
            if bad:
                ctx.report("csp-weak", url, f"Unsafe sources: {', '.join(bad)}\nContent-Security-Policy: {policy}")

    if url.startswith("https:"):
        hsts = headers.get("Strict-Transport-Security")
        if hsts is None:
            ctx.report("hsts-missing", url, "The HTTPS response has no Strict-Transport-Security header.")
        else:
            age = re.search(r'max-age\s*=\s*"?(\d+)', hsts, re.I)
            if not age or int(age[1]) < 15768000:
                ctx.report("hsts-weak", url, f"Strict-Transport-Security: {hsts}")

    frame = headers.get("X-Frame-Options", "")
    if "frame-ancestors" not in csp and frame.strip().upper() not in ("DENY", "SAMEORIGIN"):
        ctx.report("framing", url, f"No frame-ancestors directive. X-Frame-Options: {frame or 'not set'}")
    if headers.get("X-Content-Type-Options", "").strip().lower() != "nosniff":
        ctx.report("nosniff-missing", url, "X-Content-Type-Options is not set to nosniff.")
    if "Referrer-Policy" not in headers:
        ctx.report("referrer-missing", url, "The response has no Referrer-Policy header.")
    if "Permissions-Policy" not in headers:
        ctx.report("permissions-missing", url, "The response has no Permissions-Policy header.")


def cookies(ctx):
    response = ctx.home
    for line in response.raw.headers.getlist("Set-Cookie"):
        name, _, rest = line.partition("=")
        name = name.strip()
        flags = {part.partition("=")[0].strip().lower() for part in rest.split(";")[1:]}
        attributes = ";".join(rest.split(";")[1:])
        shown = f"Set-Cookie: {name}=[value hidden];{attributes}"
        if "secure" not in flags and response.url.startswith("https:"):
            ctx.report("cookie-secure", response.url, shown, param=name)
        if "httponly" not in flags:
            ctx.report("cookie-httponly", response.url, shown, param=name)
        if "samesite" not in flags:
            ctx.report("cookie-samesite", response.url, shown, param=name)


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
