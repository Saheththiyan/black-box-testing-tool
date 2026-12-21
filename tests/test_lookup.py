import json

import pytest

from blackbox.lookup import Lookup, _summary, clean_version, full_cpe

PRODUCTS = [{"name": "nginx", "identifiers": [{"type": "cpe", "id": "cpe:2.3:a:f5:nginx"}], "releases": [
    {"name": "1.30", "isEol": False, "latest": {"name": "1.30.4"}},
    {"name": "1.18", "isEol": True, "eolFrom": "2021-04-20", "latest": {"name": "1.18.0"}}]}]


def cve(name, **metrics):
    return {"cve": {"id": name, "descriptions": [{"lang": "en", "value": "A flaw."}], "metrics": metrics,
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-193"}]}]}}


def metric(vector, score):
    return [{"type": "Primary", "cvssData": {"vectorString": vector, "baseScore": score}}]


CVES = {"vulnerabilities": [
    cve("CVE-1", cvssMetricV31=metric("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L", 7.7),
        cvssMetricV2=metric("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5)),
    cve("CVE-2", cvssMetricV31=metric("CVSS:3.1/x", 1), cvssMetricV40=metric("CVSS:4.0/x", 6.3)),
    cve("CVE-3")]}


class Reply:
    headers = {}

    def __init__(self, data, status_code=200):
        self.data, self.status_code = data, status_code

    def json(self):
        return self.data

    def raise_for_status(self):
        pass


@pytest.mark.parametrize("raw, clean", [("2.4.41 (Ubuntu)", "2.4.41"), ("v18", "18"), ("8.9p1", "8.9p1"),
                                        ("", ""), ("abc", ""), ("1.0.2k", "1.0.2k")])
def test_clean_version(raw, clean):
    assert clean_version(raw) == clean


def test_full_cpe():
    nginx = "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
    assert full_cpe("Nginx", "1.18.0") == nginx
    assert full_cpe("nginx", "1.18.0", "cpe:/a:igor_sysoev:nginx:1.18.0") == nginx
    assert full_cpe("Express", "4.17.1") == "cpe:2.3:a:openjsf:express:4.17.1:*:*:*:*:node.js:*:*"
    assert full_cpe("No such thing", "1.0") == ""


def test_assess_and_cache(monkeypatch):
    calls = []

    def get(url, **kwargs):
        calls.append((url, json.dumps(kwargs)))
        return Reply({"result": PRODUCTS} if "endoflife" in url else CVES)
    monkeypatch.setattr("blackbox.lookup.requests.get", get)
    found = {f.kind: f for f in Lookup().assess("Nginx", "1.18.0", "", "https://private.example/", "t")}
    assert found["eol"].severity == "Medium" and "2021-04-20" in found["eol"].evidence
    known = found["known-cves"]
    assert (known.score, known.severity, known.cwe) == (7.7, "High", "CWE-193")
    assert "3 known CVEs" in known.title and all(f"CVE-{n}" in known.evidence for n in (1, 2, 3))
    assert "private.example" not in repr(calls)
    assert [f.kind for f in Lookup().assess("Nginx", "1.30.1", "", "u", "t")][0] == "outdated"
    assert not [f for f in Lookup().assess("Nginx", "1.30", "", "u", "t") if f.kind == "outdated"]
    count = len(calls)
    list(Lookup().assess("Nginx", "1.18.0", "", "u", "t"))
    assert len(calls) == count  # answered from the cache


def test_newest_cvss_version_wins():
    assert _summary(CVES["vulnerabilities"][1]["cve"])["vector"] == "CVSS:4.0/x"


def test_offline_is_logged_not_raised():
    log = []
    assert list(Lookup(log=log.append).assess("Nginx", "1.18.0", "", "u", "t")) == []
    assert any("Could not check CVEs" in line for line in log)
