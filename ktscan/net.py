"""Target parsing, session secrets and the scope-locked HTTP client every Python check uses."""
import ipaddress
import re
import threading
import time
from dataclasses import dataclass, field
from http.cookiejar import DefaultCookiePolicy
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import requests
import urllib3

# Certificate problems are reported by the TLS check; the other checks must still be able to run.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) ktscan"
MAX_BODY = 2 * 1024 * 1024
MAX_TARGETS = 5  # they run one after another, so a long list would take many hours
HOST_RE = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))*\.?")


class OutOfScope(Exception):
    pass


class Stopped(Exception):
    pass


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    path: str = "/"
    query: str = ""

    @property
    def netloc(self):
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = {"http": 80, "https": 443}[self.scheme]
        return host if self.port == default else f"{host}:{self.port}"

    @property
    def origin(self):
        return f"{self.scheme}://{self.netloc}"

    @property
    def url(self):
        return urlunsplit((self.scheme, self.netloc, self.path, self.query, ""))


def join(base, address):
    """urljoin for addresses written by a site, which can be malformed. Returns "" for those."""
    try:
        url = urljoin(base, address.strip())
        urlsplit(url)
        return url
    except ValueError:
        return ""


def parse_target(text):
    """Turn what the user typed into a Target, or raise ValueError with a message fit for the UI."""
    text = text.strip()
    if not text:
        raise ValueError("Enter a URL to scan.")
    if re.search(r"[\s\x00-\x1f\x7f\\]", text):
        raise ValueError("The URL contains spaces or characters that are not allowed. To scan several addresses, start "
                         "each one with http:// or https://.")
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        port = parts.port
        host = (parts.hostname or "").lower()
    except ValueError:
        raise ValueError("That does not look like a valid URL.") from None
    if parts.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs can be scanned.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Remove the username and password from the URL. Use the logged-in scan panel instead.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            host = host.encode("idna").decode()
        except UnicodeError:
            raise ValueError("That host name is not valid.") from None
        if not HOST_RE.fullmatch(host):
            raise ValueError("That host name is not valid.") from None
    if port == 0:
        raise ValueError("Port 0 is not valid.")
    # Encode anything unusual so the URL is safe to hand to command-line tools.
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._")
    query = quote(parts.query, safe="/?%:@!$&'()*+,;=~-._[]")
    return Target(parts.scheme, host, port or {"http": 80, "https": 443}[parts.scheme], path, query)


def parse_targets(text):
    """Every address in the text. Each must start with its scheme, so that a space inside one cannot add another host."""
    targets = list(dict.fromkeys(map(parse_target, re.split(r",?\s+(?=https?://)", text.strip(), flags=re.I))))
    if len(targets) > MAX_TARGETS:
        raise ValueError(f"You can scan up to {MAX_TARGETS} addresses at once. This list has {len(targets)}.")
    return targets


@dataclass(frozen=True)
class Session:
    """Pasted login details. Held in memory only and hidden from repr so they cannot leak into logs."""
    cookie: str = field(default="", repr=False)
    authorization: str = field(default="", repr=False)

    @classmethod
    def parse(cls, cookie="", authorization=""):
        cookie = re.sub(r"(?i)^\s*cookie\s*:\s*", "", cookie).strip()
        authorization = re.sub(r"(?i)^\s*authorization\s*:\s*", "", authorization).strip()
        for name, value in (("cookie", cookie), ("Authorization header", authorization)):
            if re.search(r"[\x00-\x1f\x7f]", value) or not value.isascii():
                raise ValueError(f"The {name} must be a single line of plain text.")
        if cookie and "=" not in cookie:
            raise ValueError("The cookie should look like name=value; name2=value2.")
        return cls(cookie, authorization)

    def __bool__(self):
        return bool(self.cookie or self.authorization)

    @property
    def headers(self):
        pairs = {"Cookie": self.cookie, "Authorization": self.authorization}
        return {name: value for name, value in pairs.items() if value}

    def redact(self, text):
        secrets = {self.cookie, self.authorization, self.authorization.partition(" ")[2]}
        secrets |= {pair.partition("=")[2].strip() for pair in self.cookie.split(";")}
        # Very short values (such as "1") would blank out unrelated text.
        for secret in sorted((s for s in secrets if len(s) >= 6), key=len, reverse=True):
            text = text.replace(secret, "[hidden]")
        return text


class Client:
    """HTTP client locked to the target host, with a rate cap, body cap and stop flag."""

    def __init__(self, target, session=Session(), rate=10, stop=None):
        self.target = target
        self.session = session
        self.interval = 1 / rate
        self.stop = stop or threading.Event()
        self._next = 0.0
        self._http = requests.Session()
        self._http.trust_env = False  # never pick up credentials from ~/.netrc
        self._http.verify = False
        self._http.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))

    def in_scope(self, url):
        parts = urlsplit(url)
        return parts.scheme in ("http", "https") and (parts.hostname or "").lower() == self.target.host

    def _wait(self):
        delay = self._next - time.monotonic()
        if self.stop.wait(max(0, delay)):
            raise Stopped
        self._next = time.monotonic() + self.interval

    def request(self, method, url, headers=None, login=True, redirects=5, wait=15, **kwargs):
        """Send one request. Follows redirects only while they stay on the target host. Gives up after wait seconds
        of silence, or twice that in all. The redirects it followed are in the response's history."""
        url, history = urljoin(self.target.url, url), []
        while True:
            if not self.in_scope(url):
                raise OutOfScope(url)
            self._wait()
            sent = {"User-Agent": USER_AGENT, "Accept": "*/*"}
            # A session captured over HTTPS must not be repeated over plain HTTP.
            if login and not (self.target.scheme == "https" and url.startswith("http:")):
                sent |= self.session.headers
            try:
                response = self._http.request(method, url, headers=sent | (headers or {}), timeout=(min(8, wait), wait),
                                              allow_redirects=False, stream=True, **kwargs)
            except requests.RequestException:
                raise
            except ValueError as error:  # the library also reads the redirect address, which can be malformed
                raise requests.exceptions.InvalidURL(str(error)) from None
            self._read_body(response, 2 * wait)
            response.history = history
            location = response.headers.get("Location")
            if not (response.is_redirect and location and redirects):
                return response
            url = join(url, location)
            redirects -= 1
            if not self.in_scope(url):
                return response
            history = [*history, response]
            if response.status_code in (301, 302, 303) and method != "HEAD":
                method = "GET"
                kwargs.pop("data", None)

    def _read_body(self, response, limit):
        body, deadline = b"", time.monotonic() + limit
        with response:
            for chunk in response.iter_content(65536):
                body += chunk
                if self.stop.is_set():
                    raise Stopped
                if len(body) >= MAX_BODY or time.monotonic() > deadline:
                    break
        response._content = body[:MAX_BODY]
        response._content_consumed = True

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)
