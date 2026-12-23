"""Problems in the HTML of a page: insecure logins, mixed content and unprotected outside scripts."""
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from ..net import join


def page_content(page):
    soup = BeautifulSoup(page.text, "html.parser")
    secure = page.url.startswith("https:")

    for form in soup.find_all("form"):
        if form.find("input", type=lambda kind: (kind or "").lower() == "password"):
            action = join(page.url, form.get("action") or "")
            if action.startswith("http:"):
                yield "login-http", f"A form with a password field sends its data to {action}", ""

    if secure:
        loaded = [tag["src"] for tag in soup.find_all(["script", "iframe", "img", "audio", "video", "source"], src=True)]
        loaded += [tag["href"] for tag in soup.find_all("link", href=True, rel="stylesheet")]
        plain = [url for url in loaded if url.strip().lower().startswith("http://")]
        if plain:
            yield "mixed-content", "Loaded over HTTP:\n" + "\n".join(dict.fromkeys(plain[:20])), ""

    outside = {}
    for tag in soup.find_all("script", src=True):
        url = join(page.url, tag["src"])
        host = urlsplit(url).hostname
        if host and host != urlsplit(page.url).hostname and not tag.get("integrity"):
            outside.setdefault(host, []).append(url)
    for host, urls in outside.items():
        yield "no-integrity", "\n".join(dict.fromkeys(urls[:20])), host
