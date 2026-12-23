"""Finds the site's own pages by following links. Only visits pages; never submits forms."""
import re
from collections import Counter, deque
from urllib.parse import unquote, urldefrag, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from ..net import OutOfScope

# Following these could end the session or change data, because some sites act on a plain link.
RISKY = re.compile(r"(?<![a-z])(?:log|sign)[-_ ]?(?:out|off)(?![a-z])|(?<![a-z])(?:delete|remove|destroy|drop|unsubscribe"
                   r"|cancel|revoke|reset|disable|deactivate|purge|end[-_ ]?session)(?![a-z])", re.I)
FILES = re.compile(r"\.(?:7z|avi|bmp|css|csv|docx?|eot|exe|gif|gz|ico|iso|jpe?g|js|json|map|mov|mp[34]|pdf|png|pptx?|rar"
                   r"|rss|svg|tar|tiff?|ttf|txt|wav|webm|webp|woff2?|xlsx?|xml|zip)$", re.I)
QUERIES_PER_PATH = 3  # calendars and filters can offer endless addresses for one page


def _origin(url):
    return urlsplit(url)[:2]


def links(page):
    """Yield (address, whether the link text looks risky)."""
    soup = BeautifulSoup(page.text, "html.parser")
    base = soup.find("base", href=True)
    start = urljoin(page.url, base["href"]) if base else page.url
    for tag in soup.find_all(["a", "area", "iframe"]):
        href = tag.get("href") or tag.get("src")
        if not href:
            continue
        try:
            url = urldefrag(urljoin(start, href.strip())).url
        except ValueError:
            continue
        yield url, bool(RISKY.search(tag.get_text(" ", strip=True)))


def crawl(ctx, limit):
    """Return the entered page followed by the HTML pages reachable from it, up to the limit."""
    home = ctx.home
    if home.status_code >= 400:
        ctx.log(f"Note: the page answered {home.status_code}, so results describe an error page.")
    pages, seen, per_path, skipped = [home], {home.url, ctx.target.url}, Counter(), set()
    ctx.on_page(ctx.client.session.redact(home.url))
    queue = deque()

    def add(urls):
        for url, risky in urls:
            if url in seen or _origin(url) != _origin(home.url) or len(url) > 2000:
                continue
            seen.add(url)
            parts = urlsplit(url)
            if risky or RISKY.search(unquote(f"{parts.path}?{parts.query}")):
                skipped.add(url)
            elif not FILES.search(parts.path) and per_path[parts.path] < QUERIES_PER_PATH:
                per_path[parts.path] += 1
                queue.append(url)

    if limit > 1:
        add(links(home))
        add(_sitemap(ctx))
    while queue and len(pages) < limit:
        url = queue.popleft()
        try:
            page = ctx.client.get(url)
        except (requests.RequestException, OutOfScope):
            ctx.log(f"Could not read {ctx.client.session.redact(url)}")
            continue
        if page.status_code != 200 or "html" not in page.headers.get("Content-Type", ""):
            continue
        if page.url != url and page.url in seen and any(page.url == known.url for known in pages):
            continue  # redirected to a page we already have
        seen.add(page.url)
        pages.append(page)
        ctx.on_page(ctx.client.session.redact(page.url))
        add(links(page))
    if skipped:
        ctx.log(f"Skipped {len(skipped)} links that could log out or change data.")
    if queue:
        ctx.log(f"Stopped at the limit of {limit} pages. You can raise it in Settings.")
    ctx.log(f"Pages found: {len(pages)}")
    return pages


def _sitemap(ctx):
    try:
        text = ctx.client.get("/sitemap.xml").text
    except (requests.RequestException, OutOfScope):
        return []
    return [(url.replace("&amp;", "&"), False) for url in re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", text)[:500]]
