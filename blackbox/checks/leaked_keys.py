"""Looks for well-known secret formats in the page and the site's own public JavaScript."""
import base64
import json
import re

# Only formats with a recognisable shape. Guessing at names like "password" reports far too much harmless code.
SECRETS = {
    "AWS access key ID": r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b",
    "AWS secret access key": r"(?i:aws.{0,20}secret.{0,20}|secret_?access_?key.{0,5})[\"'`]([A-Za-z0-9/+]{40})[\"'`]",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})",
    "GitLab token": r"\bglpat-[\w-]{20,}",
    "Slack token": r"\bxox[abeoprs]-[\w-]{20,}",
    "Slack webhook": r"https://hooks\.slack\.com/services/T\w{6,}/B\w{6,}/\w{16,}",
    "Stripe secret key": r"\b[sr]k_live_[A-Za-z0-9]{20,}",
    "OpenAI key": r"\bsk-(?:proj|svcacct|admin)-[\w-]{32,}",
    "Anthropic key": r"\bsk-ant-[\w-]{32,}",
    "SendGrid key": r"\bSG\.[\w-]{22}\.[\w-]{43}",
    "npm token": r"\bnpm_[A-Za-z0-9]{36}\b",
    # Crypto libraries contain the header alone, so key data must follow it.
    "Private key": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:\\r|\\n|\s|[\"'`+])+[A-Za-z0-9+/=]{40,}",
}
GOOGLE = r"\bAIza[\w-]{35}(?![\w-])"
JWT = r"\beyJ[\w-]{10,}\.(eyJ[\w-]{10,})\.[\w-]{20,}"
PLACEHOLDER = re.compile(r"example|your|xxxx|0000|1234567890|placeholder", re.I)


def _is_service_role(match):
    """Supabase's service_role token bypasses all access rules. Its anon token is meant to be public."""
    payload = match[1]
    try:
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except ValueError:
        return False
    return isinstance(data, dict) and data.get("role") == "service_role"


def _matches(text):
    for name, pattern in SECRETS.items():
        for match in re.finditer(pattern, text):
            yield "leaked-key", name, match
    for match in re.finditer(GOOGLE, text):
        yield "google-key", "Google API key", match
    for match in re.finditer(JWT, text):
        if _is_service_role(match):
            yield "leaked-key", "Supabase service_role token", match


def find_keys(text):
    """Return {(issue kind, key type): [masked description, ...]}."""
    found, seen = {}, set()
    for kind, name, match in _matches(text):
        value = match[match.lastindex or 0] if name == "AWS secret access key" else match[0]
        if value in seen or PLACEHOLDER.search(value) or len(set(value[-16:])) < 6:
            continue
        seen.add(value)
        line = text.count("\n", 0, match.start()) + 1
        column = match.start() - text.rfind("\n", 0, match.start())
        # A report may be shared, so show just enough to find the key, never the key.
        shown = "" if name in ("Private key", "AWS secret access key") else f"starts with {value[:4]}, "
        found.setdefault((kind, name), []).append(f"line {line}, column {column}: {shown}{len(value)} characters")
    return found


def _describe(text):
    for (kind, name), places in find_keys(text).items():
        yield kind, (f"{name} found (value not stored):\n" + "\n".join(places[:20])
                     + "\n\nThe key was not tried, so it may be inactive."), name


def keys_in_page(page):
    yield from _describe(page.text)


def keys_in_scripts(ctx):
    for url, text in ctx.scripts:
        for kind, evidence, name in _describe(text):
            ctx.report(kind, url, evidence, param=name)
