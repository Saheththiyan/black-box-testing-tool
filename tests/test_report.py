import json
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


def test_cves_are_a_table_with_links():
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    text = ("X 1.0 was detected, see below.\n\n 9.8  CVE-2021-41773  Bad <b>flaw</b>\n n/a  CVE-2022-1  No score yet"
            "\n\nDetails: https://nvd.nist.gov/vuln/detail/<CVE number>")
    db.add_finding(scan_id, replace(make("eol", "https://a.example/", text, "test"), kind="known-cves"))
    page = to_html(db.scan(scan_id), db.findings(scan_id), [], [])
    assert page.count("<tr><td>") == 2 and "Bad &lt;b&gt;flaw&lt;/b&gt;" in page
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2021-41773"' in page
    assert "<p>X 1.0 was detected, see below.</p>" in page and "&lt;CVE number&gt;" not in page
