import json
import subprocess
import sys
from dataclasses import replace

from ktscan.db import Database
from ktscan.issues import make
from ktscan.report import to_html, to_json


def test_reports():
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    assert "No issues detected" in to_html(db.scan(scan_id), [], [], [])
    nasty = "<script>alert(1)</script>"
    db.add_finding(scan_id, make("exposed-git", f"https://a.example/{nasty}", nasty, "test", param=nasty))
    db.add_technology(scan_id, nasty, "1.0", "", "test")
    data = db.scan(scan_id), db.findings(scan_id), db.technologies(scan_id), [{"url": nasty, "access": ""}]
    page = to_html(*data)
    assert "<script" not in page and page.count("&lt;script&gt;") == 5 and "High 8.7" in page
    parsed = json.loads(to_json(*data))
    assert parsed["issues"][0]["score"] == 8.7 and parsed["technologies"][0]["name"] == nasty
    assert "did not finish" not in page and parsed["status"] == "running"
    db.set_status(scan_id, "stopped")
    assert "did not finish" in to_html(db.scan(scan_id), [], [], [])


def test_review_from_the_web_app():
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    db.add_finding(scan_id, make("banner", "https://a.example/", "x", "test"))
    findings = [dict(f) | {"state": "Accepted risk", "note": "Agreed <b>today</b>"} for f in db.findings(scan_id)]
    page = to_html(db.scan(scan_id), findings, [], [], false_positives=2)
    assert "Accepted risk<br>Agreed &lt;b&gt;today&lt;/b&gt;" in page and "2 issue(s) judged to be false" in page
    page = to_html(db.scan(scan_id), db.findings(scan_id), [], [])
    assert "Status:" not in page and "judged to be" not in page


def test_report_code_does_not_need_qt():
    code = "import sys, ktscan.report; sys.exit(any(name.startswith('PySide6') for name in sys.modules))"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_cves_are_a_table_with_links():
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    text = ("X 1.0 was detected, see below.\n\n 9.8  CVE-2021-41773  Bad <b>flaw</b>\n n/a  CVE-2022-1  No score yet"
            "\n\nDetails: https://nvd.nist.gov/vuln/detail/<CVE number>")
    db.add_finding(scan_id, replace(make("eol", "https://a.example/", text, "test"), kind="known-cves"))
    page = to_html(db.scan(scan_id), db.findings(scan_id), [], [])
    assert page.count("<tr><td>") == 2 and "Bad &lt;b&gt;flaw&lt;/b&gt;" in page
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2021-41773"' in page
    assert "Medium 1<" in page
    db.add_finding(scan_id, make("eol", "https://a.example/b", "x", "test", confidence="Unconfirmed"))
    assert "Medium 2 (1 unconfirmed)" in to_html(db.scan(scan_id), db.findings(scan_id), [], [])
    assert "<p>X 1.0 was detected, see below.</p>" in page and "&lt;CVE number&gt;" not in page


def test_coverage_says_what_was_not_checked():
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    assert "Not recorded for this scan" in to_html(db.scan(scan_id), [], [], [])
    db.set_coverage(scan_id, {
        "login": False, "checks": {"Cookies": "Done", "Encryption": "Could not finish: <b>"}, "gaps": ["No version"],
        "skipped": {"Over the page limit": {"count": 3, "urls": ["https://a.example/<i>"]}}, "forms": ["x", "y"]})
    page = to_html(db.scan(scan_id), [], [], [])
    for text in ("<p>Cookies</p>", "Encryption: Could not finish: &lt;b&gt;", "No version", "Over the page limit: 3",
                 "a.example/&lt;i&gt;", "…and 2 more", "2 form(s)", "was not logged in", "Test attacks",
                 "Needs testing by hand"):
        assert text in page, text
    assert json.loads(to_json(db.scan(scan_id), [], [], []))["coverage"]["login"] is False
    # When a deep scan ran, it is listed as checked and the forms were submitted, not left untested.
    db.set_coverage(scan_id, {"login": True, "checks": {"Cookies": "Done"}, "gaps": [], "skipped": {},
                              "forms": ["x", "y"], "deep": {"done": True, "attacked": True, "text": "Finished."}})
    page = to_html(db.scan(scan_id), [], [], [])
    assert "Deep scan with OWASP ZAP: Finished." in page.partition("<h3>Not checked</h3>")[0]
    assert "form(s) were found" not in page
