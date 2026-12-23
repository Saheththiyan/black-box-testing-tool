"""Turns detected software versions into findings, using endoflife.date and the NVD.

Only product names and versions leave this computer, never the target's address.
"""
import json
import re
import threading
import time
from functools import cache
from textwrap import shorten

import requests

from . import db
from .issues import VULNERABLE, Finding, make
from .net import Stopped
from .scoring import severity_for

EOL_URL = "https://endoflife.date/api/v1/products/full"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DAY = 86400
# The NVD allows 5 requests per 30 seconds, or 50 with a key.
SPACING, SPACING_WITH_KEY = 6.2, 0.7
# Names other tools use for products the NVD files under a different vendor.
ALIASES = {"igor_sysoev:nginx": "f5:nginx", "nginx:nginx": "f5:nginx"}


@cache
def fingerprint_cpes():
    from wappalyzer.core.config import tech_db
    return {name.lower(): tech["cpe"] for name, tech in tech_db.items() if "cpe" in tech}


def clean_version(version):
    """'2.4.41 (Ubuntu)' -> '2.4.41'. Returns '' when there is no usable number."""
    match = re.match(r"v?(\d+(?:\.\d+)*(?:[a-z]\d*)?)(?![\w.]*[a-z]{3})", version.strip(), re.I)
    return match[1] if match else ""


def full_cpe(name, version, cpe=""):
    """Build the exact CPE 2.3 name the NVD expects, or '' if the product is not known."""
    if cpe.startswith("cpe:/"):  # the older form nmap prints
        parts = cpe[5:].split(":")
        cpe = "cpe:2.3:" + ":".join(parts[:3])
    cpe = cpe or fingerprint_cpes().get(name.lower(), "")
    parts = re.split(r"(?<!\\):", cpe)
    if len(parts) < 5 or not version:
        return ""
    product = ":".join(parts[3:5])
    parts[3:5] = ALIASES.get(product, product).split(":")
    parts = (parts + ["*"] * 13)[:13]
    parts[5] = version
    return ":".join(parts)


class Lookup:
    _next = 0.0  # shared by all instances, because the NVD limit is per computer

    def __init__(self, nvd_key="", stop=None, log=lambda text: None):
        self.key, self.stop, self.log = nvd_key, stop or threading.Event(), log
        self.missed = []  # what could not be looked up

    # Fetching

    def _cached(self, name, fetch):
        """Reuse an answer for a day. Keeps scans quick and respects both services' limits."""
        path = db.DATA_DIR / "cache" / (re.sub(r"[^\w.-]", "_", name) + ".json")
        if path.exists() and time.time() - path.stat().st_mtime < DAY:
            try:
                return json.loads(path.read_text())
            except ValueError:
                pass  # half-written file: fetch it again
        data = fetch()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
        return data

    def _products(self):
        def fetch():
            response = requests.get(EOL_URL, timeout=30)
            response.raise_for_status()
            return response.json()["result"]
        return self._cached("endoflife", fetch)

    def _cves(self, cpe):
        def fetch():
            for attempt in range(3):
                if self.stop.wait(max(0, Lookup._next - time.monotonic())):
                    raise Stopped
                Lookup._next = time.monotonic() + (SPACING_WITH_KEY if self.key else SPACING)
                response = requests.get(f"{NVD_URL}?isVulnerable&noRejected", params={"cpeName": cpe}, timeout=40,
                                        headers={"apiKey": self.key} if self.key else {})
                if response.status_code == 404 and "apikey" in response.headers.get("message", "").lower():
                    raise requests.HTTPError("The NVD API key in Settings was rejected.")
                if response.status_code == 404:
                    return []
                if response.status_code not in (403, 429, 503) or attempt == 2:
                    break
                self.log("The CVE database is busy. Waiting before trying again…")
                Lookup._next = time.monotonic() + 15
            response.raise_for_status()
            return [_summary(item["cve"]) for item in response.json()["vulnerabilities"]]
        return self._cached(cpe, fetch)

    # Judging

    def _miss(self, text):
        self.log(text)
        self.missed.append(text)

    def assess(self, name, version, cpe, url, source):
        """Yield findings for one detected product. Network trouble is logged, not raised."""
        version = clean_version(version)
        if not version:
            return
        cpe = full_cpe(name, version, cpe)
        product = cpe.split(":")[4].replace("_", " ") if cpe else name.lower()
        param = f"{product} {version}"
        try:
            yield from self._support(name, version, cpe, param, url, source)
        except (requests.RequestException, KeyError, ValueError) as error:
            self._miss(f"Could not check support dates for {name}: {error}")
        if not cpe:
            return self._miss(f"{name} {version}: no entry in the CVE database's product list, so CVEs were not checked.")
        if "." not in version:
            return self._miss(f"{name} {version}: the exact version is not known, so CVEs were not checked.")
        try:
            cves = self._cves(cpe)
        except (requests.RequestException, KeyError, ValueError) as error:
            return self._miss(f"Could not check CVEs for {name} {version}: {error}")
        self.log(f"{name} {version}: {len(cves)} known CVEs.")
        if not cves:
            return
        # One finding per component. An old server can have over a hundred CVEs, which would bury everything else.
        cves.sort(key=lambda cve: cve["score"], reverse=True)
        worst, plural = cves[0], "s" if len(cves) > 1 else ""
        lines = [f"{cve['score'] or 'n/a':>4}  {cve['id']}  {shorten(cve['text'], 160, placeholder='…')}" for cve in cves]
        yield Finding(
            kind="known-cves", title=f"{name} {version} has {len(cves)} known CVE{plural}", category=VULNERABLE,
            url=url, param=param, source=source, confidence="Unconfirmed", cwe=worst["cwe"], vector=worst["vector"],
            score=worst["score"], severity=severity_for(worst["score"]),
            evidence=f"{name} {version} was detected, and the NVD lists that version as affected by the CVEs below. The "
                     "version alone is not proof: Linux distributions often fix a flaw without changing the version "
                     f"number. The score shown is that of {worst['id']}.\n\n" + "\n".join(lines)
                     + "\n\nDetails: https://nvd.nist.gov/vuln/detail/<CVE number>",
            fix=f"Update {name} to a current release, or confirm that your vendor has patched these CVEs.")

    def _support(self, name, version, cpe, param, url, source):
        prefix = ":".join(cpe.split(":")[:5]) if cpe else None
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        product = None
        for item in self._products():
            if prefix and any(i["id"] == prefix for i in item["identifiers"]) or item["name"] == slug:
                product = item
                break
        if not product:
            return
        matches = [r for r in product["releases"] if version == r["name"] or version.startswith(r["name"] + ".")]
        if not matches:
            return
        release = max(matches, key=lambda r: len(r["name"]))
        latest = (release.get("latest") or {}).get("name") or ""
        link = f"https://endoflife.date/{product['name']}"
        if release["isEol"]:
            since = f" since {release['eolFrom']}" if release.get("eolFrom") else ""
            yield make("eol", url, f"{name} {version} was detected. The {release['name']} series has had no security "
                                   f"support{since}.\n{link}", source, param=param, confidence="Likely",
                       title=f"{name} {version} is no longer supported",
                       fix=f"Upgrade {name} to a supported series. The newest is {product['releases'][0]['name']}.")
        elif latest and _older(version, latest):
            yield make("outdated", url, f"{name} {version} was detected. The latest {release['name']} release is "
                                        f"{latest}.\n{link}", source, param=param, confidence="Likely",
                       title=f"{name} {version} is not the latest release", fix=f"Update {name} to {latest}.")


def _older(version, latest):
    numbers = [[int(n) for n in re.findall(r"\d+", v)] for v in (version, latest)]
    # "8.2" says nothing about the patch level, so it is not "older" than 8.2.30.
    return len(numbers[0]) >= len(numbers[1]) and numbers[0] < numbers[1]


def _summary(cve):
    """Keep only what a finding needs, preferring the newest CVSS version that was published."""
    vector, score = "", 0.0
    for metric in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = cve.get("metrics", {}).get(metric)
        if entries:
            data = min(entries, key=lambda e: e.get("type") != "Primary")["cvssData"]
            vector, score = data["vectorString"], data["baseScore"]
            break
    weaknesses = [d["value"] for w in cve.get("weaknesses", []) for d in w["description"] if d["value"][4:].isdigit()]
    text = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
    return {"id": cve["id"], "vector": vector, "score": score, "text": text, "cwe": weaknesses[0] if weaknesses else ""}
