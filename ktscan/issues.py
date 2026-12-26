"""The catalogue of issue types: wording, fix, CWE and default CVSS 4.0 vector for each."""
from dataclasses import dataclass

from .scoring import score_vector


@dataclass(frozen=True)
class Rule:
    title: str
    category: str
    fix: str
    cwe: str = ""
    vector: str = ""  # empty means informational
    confidence: str = "Confirmed"


@dataclass
class Finding:
    kind: str
    title: str
    category: str
    url: str
    evidence: str
    source: str
    fix: str = ""
    cwe: str = ""
    vector: str = ""
    param: str = ""
    confidence: str = "Confirmed"  # Confirmed, Likely or Unconfirmed
    # Set only when a published score has no vector we can calculate from.
    score: float = -1
    severity: str = ""

    def __post_init__(self):
        if self.score < 0:
            self.score, self.severity = score_vector(self.vector)


HEADERS, COOKIES = "Missing or weak headers", "Cookies"
DISCLOSURE, TLS = "Information disclosure", "Encryption"
OUTDATED, VULNERABLE = "Deprecated version", "Known vulnerable component"
CONTENT = "Page content"
PORTS = "Open ports"
PROTECTION = "Site protection"

_WEAK = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"
_CLICK = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N"
_NETWORK = "CVSS:4.0/AV:A/AC:H/AT:P/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"
_COOKIE = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
_LEAK = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
_SECRET = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"

RULES = {
    "csp-missing": Rule("Content-Security-Policy header is missing", HEADERS,
                        "Send a Content-Security-Policy that limits where scripts can load from.", "CWE-693", _WEAK),
    "csp-weak": Rule("Content-Security-Policy allows unsafe scripts", HEADERS,
                     "Remove 'unsafe-inline', 'unsafe-eval' and wildcards from script-src; use nonces or hashes.",
                     "CWE-693", _WEAK),
    "hsts-missing": Rule("Strict-Transport-Security header is missing", HEADERS,
                         "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.", "CWE-319", _NETWORK),
    "hsts-weak": Rule("Strict-Transport-Security lifetime is too short", HEADERS,
                      "Raise max-age to at least 15768000 (six months).", "CWE-319", _NETWORK),
    "framing": Rule("Page can be framed by other sites (clickjacking)", HEADERS,
                    "Send Content-Security-Policy: frame-ancestors 'self', or X-Frame-Options: SAMEORIGIN.",
                    "CWE-1021", _CLICK),
    "nosniff-missing": Rule("X-Content-Type-Options header is missing", HEADERS,
                            "Send X-Content-Type-Options: nosniff.", "CWE-693", _WEAK),
    "referrer-missing": Rule("Referrer-Policy header is missing", HEADERS,
                             "Send Referrer-Policy: strict-origin-when-cross-origin."),
    "permissions-missing": Rule("Permissions-Policy header is missing", HEADERS,
                                "Send a Permissions-Policy that turns off browser features the site does not use."),
    "cors-credentials": Rule("Any website can read logged-in responses (CORS)", HEADERS,
                             "Allow only trusted origins; never reflect Origin together with "
                             "Access-Control-Allow-Credentials.", "CWE-942",
                             "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"),
    "cors-open": Rule("Any website can read responses (CORS)", HEADERS,
                      "Restrict Access-Control-Allow-Origin unless this content is meant to be public.", "CWE-942"),
    "cookie-secure": Rule("Cookie is missing the Secure flag", COOKIES,
                          "Add the Secure attribute.", "CWE-614", _COOKIE),
    "cookie-httponly": Rule("Cookie is missing the HttpOnly flag", COOKIES,
                            "Add HttpOnly unless page scripts need to read the cookie.", "CWE-1004", _COOKIE),
    "cookie-samesite": Rule("Cookie is missing the SameSite attribute", COOKIES,
                            "Add SameSite=Lax or SameSite=Strict.", "CWE-1275", _COOKIE),
    "banner": Rule("Response header reveals software details", DISCLOSURE,
                   "Remove the header or strip the version from it.", "CWE-200"),
    "error-trace": Rule("Error page reveals internal details", DISCLOSURE,
                        "Show a generic error page and log the details on the server.", "CWE-209", _LEAK),
    "html-comment": Rule("HTML comment may reveal internal details", DISCLOSURE,
                         "Remove developer comments from production pages.", "CWE-615", confidence="Likely"),
    "robots": Rule("robots.txt lists hidden paths", DISCLOSURE,
                   "Protect sensitive paths with access control; do not rely on robots.txt.", "CWE-200"),
    "listing": Rule("Directory listing is enabled", DISCLOSURE,
                    "Turn off automatic directory indexes on the web server.", "CWE-548", _LEAK),
    "exposed-git": Rule("Git repository is exposed", DISCLOSURE,
                        "Block access to /.git and rotate any secret stored in the repository.", "CWE-527", _SECRET),
    "exposed-env": Rule("Environment file is exposed", DISCLOSURE,
                        "Block access to the file and rotate every secret in it.", "CWE-538",
                        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:H/SA:N"),
    "exposed-status": Rule("Server diagnostics page is exposed", DISCLOSURE,
                           "Restrict this page to administrators or remove it.", "CWE-200", _LEAK),
    "no-https": Rule("Site is served without encryption", TLS,
                     "Serve the site over HTTPS and redirect all HTTP requests to it.", "CWE-319",
                     "CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:P/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"),
    "http-no-redirect": Rule("HTTP is not redirected to HTTPS", TLS,
                             "Redirect every HTTP request to HTTPS.", "CWE-319", _NETWORK),
    "cert-invalid": Rule("TLS certificate is not trusted", TLS,
                         "Install a valid certificate for this host name from a trusted authority.", "CWE-295",
                         "CVSS:4.0/AV:A/AC:H/AT:P/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"),
    "cert-expiring": Rule("TLS certificate expires soon", TLS, "Renew the certificate and automate renewal."),
    "leaked-key": Rule("Secret key is exposed in public code", DISCLOSURE,
                       "Revoke this key now and issue a new one, since anyone may have copied it. Keep the new key on "
                       "the server and have the browser call your server instead.", "CWE-798", _SECRET, "Likely"),
    "google-key": Rule("Google API key is visible in public code", DISCLOSURE,
                       "This is normal for Maps and Firebase. In the Google Cloud console, restrict the key to your "
                       "own domain and to only the APIs it needs.", "CWE-200", confidence="Likely"),
    "eol": Rule("Software is no longer supported", OUTDATED, "Upgrade to a supported version.", "CWE-1104",
                "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"),
    "outdated": Rule("Software is not the latest release", OUTDATED, "Install the latest release.", "CWE-1104"),
    "login-http": Rule("Password is sent without encryption", TLS,
                       "Serve the login page over HTTPS and send the form to an https:// address.", "CWE-319",
                       "CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:P/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"),
    "mixed-content": Rule("HTTPS page loads content over HTTP", TLS, "Load everything from https:// addresses.",
                          "CWE-319", _NETWORK),
    "no-integrity": Rule("Outside script is loaded without an integrity check", CONTENT,
                         "Add integrity and crossorigin attributes to the script tag, or host the script yourself. "
                         "Scripts that change often, such as analytics, cannot use this.", "CWE-353", _WEAK),
    "open-port": Rule("Port is open", PORTS,
                      "Close the port, or let only the addresses that need it through the firewall."),
    "found-path": Rule("Address found by guessing its name", DISCLOSURE,
                       "Remove it if it is not needed, or restrict who can open it."),
    "tls-old": Rule("Outdated TLS version is accepted", TLS, "Accept only TLS 1.2 and TLS 1.3.", "CWE-327", _NETWORK),
    "tls-weak-cipher": Rule("Weak encryption cipher is accepted", TLS,
                            "Accept only ciphers that use AES-GCM or ChaCha20.", "CWE-327", _NETWORK),
    "tls-no-forward-secrecy": Rule("Encryption without forward secrecy is accepted", TLS,
                                   "Accept only ciphers that start with ECDHE or DHE, so that a stolen key cannot open "
                                   "traffic that was recorded earlier.", "CWE-327"),
    "tls-heartbleed": Rule("Server is vulnerable to Heartbleed", TLS,
                           "Update OpenSSL, then replace the certificate, its key and every password.", "CWE-126",
                           _SECRET),
    "tls-setting": Rule("TLS is set up in an unsafe way", TLS,
                        "Turn off TLS compression and insecure renegotiation.", "CWE-327", _NETWORK),
    "tls-weak-key": Rule("TLS certificate is weak", TLS,
                         "Get a new certificate with a key of at least 2048 bits, signed with SHA-256.", "CWE-326",
                         _NETWORK),
    "firewall": Rule("A firewall protects the site", PROTECTION,
                     "Nothing to fix. To test the site itself, let this computer through the firewall and scan again."),
    "wp-component": Rule("WordPress plugin or theme has known flaws", VULNERABLE,
                         "Update it, or remove it if it is not used. The score is only a default: follow the links and "
                         "set the score of the worst flaw.", "CWE-1395", _LEAK, "Likely"),
    "wp-file": Rule("Sensitive WordPress file is exposed", DISCLOSURE,
                    "Delete the file, and change every password and key in it.", "CWE-538", _SECRET, "Likely"),
    "wp-details": Rule("WordPress reveals internal details", DISCLOSURE,
                       "Block access to this address, and turn off debugging on the live site.", "CWE-200", _LEAK,
                       "Likely"),
    "wp-feature": Rule("WordPress feature is open to everyone", DISCLOSURE,
                       "Turn it off or restrict it if the site does not need it.", confidence="Likely"),
}
# Files that must not be public at all, so whatever a tool reports about such an address is the same issue.
EXPOSED = ("exposed-env", "exposed-git", "exposed-status")


def make(kind, url, evidence, source, **overrides):
    """Build a Finding from the catalogue."""
    rule = RULES[kind]
    fields = {"title": rule.title, "category": rule.category, "fix": rule.fix, "cwe": rule.cwe, "vector": rule.vector,
              "confidence": rule.confidence}
    return Finding(kind=kind, url=url, evidence=evidence.strip()[:4000], source=source, **(fields | overrides))
