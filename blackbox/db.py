"""SQLite storage. Lives outside the repo so scan data is never committed."""
import os
import sqlite3
from datetime import datetime
from pathlib import Path

from .scoring import score_vector

DATA_DIR = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "black-box-testing-tool"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY, url TEXT NOT NULL, authorised_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind TEXT, title TEXT, category TEXT, url TEXT, param TEXT, evidence TEXT, confidence TEXT,
    cwe TEXT, fix TEXT, vector TEXT, score REAL, severity TEXT, source TEXT,
    UNIQUE (scan_id, kind, url, param));
CREATE TABLE IF NOT EXISTS pages (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, url TEXT, UNIQUE (scan_id, url));
CREATE TABLE IF NOT EXISTS technologies (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    name TEXT, version TEXT, cpe TEXT, source TEXT, UNIQUE (scan_id, name, version));
"""
# Two tools seeing the same version give the same text, so it is kept once.
VERSION_KINDS = ("known-cves", "eol", "outdated")
CONFIDENCE = ["Unconfirmed", "Likely", "Confirmed"]


class Database:
    def __init__(self, path=None):
        if path is None:
            DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = DATA_DIR / "scans.sqlite3"
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)

    def new_scan(self, url):
        now = datetime.now().isoformat(" ", "seconds")
        return self.db.execute("INSERT INTO scans (url, authorised_at) VALUES (?, ?)", (url, now)).lastrowid

    def scans(self):
        return self.db.execute("""
            SELECT s.*, COUNT(f.id) AS issues, COALESCE(MAX(f.score), 0) AS top_score
            FROM scans s LEFT JOIN findings f ON f.scan_id = s.id GROUP BY s.id ORDER BY s.id DESC""").fetchall()

    def scan(self, scan_id):
        return self.db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()

    def delete_scan(self, scan_id):
        self.db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))

    def add_finding(self, scan_id, finding):
        """Store a finding, merging it with the same issue already reported by another tool."""
        same = self.db.execute("SELECT * FROM findings WHERE scan_id = ? AND kind = ? AND url = ? AND param = ?",
                               (scan_id, finding.kind, finding.url, finding.param)).fetchone()
        if same:
            sources = same["source"].split(", ")
            if finding.source not in sources:
                best = max(same["confidence"], finding.confidence, key=CONFIDENCE.index)
                self.db.execute("UPDATE findings SET source = ?, confidence = ?, evidence = ? WHERE id = ?",
                                (", ".join(sources + [finding.source]), best,
                                 same["evidence"] if finding.kind in VERSION_KINDS else
                                 f"{same['evidence']}\n\n[{finding.source}]\n{finding.evidence}", same["id"]))
            return
        values = vars(finding) | {"scan_id": scan_id}
        self.db.execute(f"INSERT INTO findings ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                        tuple(values.values()))

    def findings(self, scan_id):
        return self.db.execute("SELECT * FROM findings WHERE scan_id = ? ORDER BY score DESC, title, url",
                               (scan_id,)).fetchall()

    def set_vector(self, finding_id, vector):
        score, severity = score_vector(vector)
        self.db.execute("UPDATE findings SET vector = ?, score = ?, severity = ? WHERE id = ?",
                        (vector, score, severity, finding_id))

    def add_technology(self, scan_id, name, version, cpe, source):
        self.db.execute("INSERT OR IGNORE INTO technologies VALUES (?, ?, ?, ?, ?)",
                        (scan_id, name, version, cpe, source))

    def add_page(self, scan_id, url):
        self.db.execute("INSERT OR IGNORE INTO pages VALUES (?, ?)", (scan_id, url))

    def pages(self, scan_id):
        return [row["url"] for row in self.db.execute("SELECT url FROM pages WHERE scan_id = ? ORDER BY rowid",
                                                      (scan_id,))]

    def technologies(self, scan_id):
        return self.db.execute("SELECT * FROM technologies WHERE scan_id = ? ORDER BY version = '', name COLLATE NOCASE",
                               (scan_id,)).fetchall()
