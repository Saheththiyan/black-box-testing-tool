"""Exports one scan as a printable HTML page or as JSON."""
import json
import re
from base64 import b64encode
from html import escape

from .db import ACCESS
from .scoring import SEVERITIES, severity_for, version_of
from .ui.theme import SEVERITY

STYLE = """
body { font: 15px/1.5 system-ui, sans-serif; color: #17211e; max-width: 900px; margin: 40px auto; padding: 0 20px; }
h1 { font-size: 26px; margin-bottom: 4px; } h2 { font-size: 19px; margin-top: 36px; } h3 { font-size: 16px; margin: 0; }
.muted { color: #55645f; } .url, pre, code { overflow-wrap: anywhere; }
.badge { display: inline-block; border-radius: 6px; padding: 2px 9px; font-weight: 600; margin-right: 8px; }
.issue { border: 1px solid #d9e0dd; border-radius: 10px; padding: 16px 18px; margin: 14px 0; }
.issue p { margin: 8px 0; } .issue h3 { margin-top: 8px; break-after: avoid; }
pre { background: #f4f6f5; border-radius: 7px; padding: 10px 12px; white-space: pre-wrap; font-size: 13px; }
h2 ~ h3 { margin-top: 16px; }
.shot { display: block; max-width: 100%; border: 1px solid #d9e0dd; border-radius: 7px; margin: 10px 0; }
table { width: 100%; border-collapse: collapse; font-size: 14px; } tr { break-inside: avoid; }
th, td { border-bottom: 1px solid #d9e0dd; padding: 7px 10px 7px 0; text-align: left; vertical-align: top; }
td:nth-child(-n+2) { white-space: nowrap; } a { color: #0b6b5d; }
@media print { body { margin: 0; max-width: none; } * { print-color-adjust: exact; -webkit-print-color-adjust: exact; } }
"""


def to_json(scan, findings, technologies, pages, screenshots={}):
    skip = ("id", "scan_id")
    return json.dumps({
        "target": scan["url"], "started": scan["authorised_at"], "status": scan["status"],
        "technologies": [{k: t[k] for k in t.keys() if k not in skip} for t in technologies],
        "pages": [dict(page) for page in pages],
        "coverage": json.loads(scan["coverage"] or "null"),
        "issues": [{k: f[k] for k in f.keys() if k not in skip}
                   | ({"screenshot": b64encode(screenshots[f["id"]]).decode()} if f["id"] in screenshots else {})
                   for f in findings],
    }, indent=2, ensure_ascii=False)


def _badge(severity, text):
    background, color = SEVERITY[severity]
    return f'<span class="badge" style="background:{background};color:{color}">{escape(text)}</span>'


# A line as Lookup.assess writes it: score, CVE number, description.
CVE_LINE = re.compile(r"^ *([\d.]+|n/a)  (CVE-\d{4}-\d+)  (.*)$", re.M)


def _evidence(f):
    cves = CVE_LINE.findall(f["evidence"]) if f["kind"] == "known-cves" else []
    if not cves:
        return f"<pre>{escape(f['evidence'])}</pre>"
    rows = "".join(
        f"<tr><td>{score if score == 'n/a' else _badge(severity_for(float(score)), score)}</td>"
        f'<td><a href="https://nvd.nist.gov/vuln/detail/{cve}" target="_blank" rel="noreferrer">{cve}</a></td>'
        f"<td>{escape(text)}</td></tr>" for score, cve, text in cves)
    return (f"<p>{escape(CVE_LINE.split(f['evidence'])[0].strip())}</p><table><thead><tr><th>Score</th><th>CVE</th>"
            f"<th>Description</th></tr></thead><tbody>{rows}</tbody></table>")


def _issue(f, image):
    score = f"{f['severity']} {f['score']:.1f}" if f["score"] else f["severity"]
    param = f"<br>Item: {escape(f['param'])}" if f["param"] else ""
    meta = " · ".join(escape(x) for x in (f["confidence"], f["category"], f["cwe"], f"Found by {f['source']}") if x)
    vector = (f"<p class=muted>CVSS {version_of(f['vector'])}: <code>{escape(f['vector'])}</code></p>"
              if f["vector"] else "")
    shot = (f'<img class=shot alt="Screenshot of the evidence" src="data:image/png;base64,{b64encode(image).decode()}">'
            if image else "")
    return (f"<section class=issue>{_badge(f['severity'], score)}<h3>{escape(f['title'])}</h3>"
            f"<p class=url>{escape(f['url'])}{param}</p><p class=muted>{meta}</p>"
            f"{_evidence(f)}{shot}"
            f"<p><strong>How to fix:</strong> {escape(f['fix'])}</p>{vector}</section>")


def _pages(pages):
    """One list, or in a logged-in scan one for each way a page was reached."""
    groups = {}
    for page in pages:
        groups.setdefault(ACCESS.get(page["access"], "Pages"), []).append(page["url"])
    return "".join(f"<details open><summary>{name}: {len(urls)}</summary><ul class=url>"
                   + "".join(f"<li>{escape(url)}</li>" for url in urls) + "</ul></details>"
                   for name, urls in sorted(groups.items()))


MANUAL = [
    "Whether one user can open or change another user's data, and whether a normal user can reach admin features.",
    "Whether the steps of a process can be skipped, repeated or changed, such as prices, limits and approvals.",
    "Login protection: password rules, lockout after wrong passwords, password reset and logging out.",
    "File uploads, emails, payments, and anything the site does after a form is sent.",
]


def _list(items, more=0):
    return ("<ul class=url>" + "".join(f"<li>{escape(item)}</li>" for item in items)
            + (f"<li>…and {more} more</li>" if more > 0 else "") + "</ul>")


def _coverage(scan):
    """What was checked and what was not, so that a short list of issues is not mistaken for a clean site."""
    manual = f"<h3>Needs testing by hand</h3><p>No automated scan can judge these:</p>{_list(MANUAL)}"
    if not scan["coverage"]:
        return f"<p>Not recorded for this scan.</p>{manual}"
    coverage = json.loads(scan["coverage"])
    deep = coverage.get("deep")
    done = [name for name, result in coverage["checks"].items() if result == "Done"]
    missed = [f"{name}: {result}" for name, result in coverage["checks"].items() if result != "Done"]
    missed += coverage["gaps"]
    if not coverage["login"]:
        missed.append("Pages behind a login. This scan was not logged in.")
    if deep:
        (done if deep["done"] else missed).append(f"Deep scan with OWASP ZAP: {deep['text']}")
    else:
        missed.append("Test attacks, such as SQL injection. The deep scan was not turned on.")
    if coverage["forms"] and not (deep and deep["attacked"]):
        missed.append(f"{len(coverage['forms'])} form(s) were found but never sent, so how the site handles what "
                      "people type was not tested.")
    skipped = "".join(f"<details><summary>{escape(reason)}: {entry['count']}</summary>"
                      f"{_list(entry['urls'], entry['count'] - len(entry['urls']))}</details>"
                      for reason, entry in coverage["skipped"].items())
    return (f"<h3>Checked</h3><p>{escape(', '.join(done)) or 'Nothing.'}</p>"
            f"<h3>Not checked</h3>{_list(missed) if missed else ''}"
            + (f"<p>Addresses that were not checked:</p>{skipped}" if skipped else "") + manual)


def to_html(scan, findings, technologies, pages, screenshots={}):
    """Everything from the scanned site is escaped, and its URLs are shown as text rather than links."""
    counts = " ".join(_badge(s, f"{s} {sum(f['severity'] == s for f in findings)}") for s in SEVERITIES)
    tech = "".join(f"<li>{escape(t['name'])} {escape(t['version'])}</li>" for t in technologies)
    unfinished = ("<p><strong>This scan did not finish, so this report is incomplete.</strong></p>"
                  if scan["status"] in ("stopped", "failed") else "")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>KTScan security report: {escape(scan['url'])}</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">
<style>{STYLE}</style></head><body>
<h1>KTScan security report</h1>
<p class="muted url">{escape(scan['url'])} · scan started {escape(scan['authorised_at'])}</p>
{unfinished}<p>{counts}</p>
<p class="muted">This is an automated scan. It cannot reliably find business-logic or access-control flaws, so a short
list does not mean the site is secure. Items marked Unconfirmed need checking by hand.</p>
<h2>Technologies</h2>{f'<ul>{tech}</ul>' if tech else '<p>None identified.</p>'}
<h2>Pages checked</h2>{_pages(pages)}
<h2>Coverage</h2>{_coverage(scan)}
<h2>Issues</h2>{''.join(_issue(f, screenshots.get(f['id'])) for f in findings) or '<p>No issues detected.</p>'}
</body></html>
"""
