import json

from blackbox.db import Database
from blackbox.issues import make
from blackbox.report import to_html, to_json


def test_reports():
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    assert "No issues detected" in to_html(db.scan(scan_id), [], [], [])
    nasty = "<script>alert(1)</script>"
    db.add_finding(scan_id, make("exposed-git", f"https://a.example/{nasty}", nasty, "test", param=nasty))
    db.add_technology(scan_id, nasty, "1.0", "", "test")
    data = db.scan(scan_id), db.findings(scan_id), db.technologies(scan_id), [nasty]
    page = to_html(*data)
    assert "<script" not in page and page.count("&lt;script&gt;") == 5 and "High 8.7" in page
    parsed = json.loads(to_json(*data))
    assert parsed["issues"][0]["score"] == 8.7 and parsed["technologies"][0]["name"] == nasty
    assert "did not finish" not in page and parsed["status"] == "running"
    db.set_status(scan_id, "stopped")
    assert "did not finish" in to_html(db.scan(scan_id), [], [], [])
