"""SQLite storage. Lives outside the repo so scan data is never committed."""
import json
import os
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path

from .scoring import score_vector

DATA_DIR = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "ktscan"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY, url TEXT NOT NULL, authorised_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS folders (
    id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES folders(id), name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind TEXT, title TEXT, category TEXT, url TEXT, param TEXT, evidence TEXT, confidence TEXT,
    cwe TEXT, fix TEXT, vector TEXT, score REAL, severity TEXT, source TEXT,
    UNIQUE (scan_id, kind, url, param));
CREATE TABLE IF NOT EXISTS screenshots (
    finding_id INTEGER PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE, image BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS pages (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, url TEXT, access TEXT NOT NULL DEFAULT '',
    UNIQUE (scan_id, url));
CREATE TABLE IF NOT EXISTS technologies (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    name TEXT, version TEXT, cpe TEXT, source TEXT, UNIQUE (scan_id, name, version));
"""
# Added after the first release, so databases that already exist get them too.
SCAN_COLUMNS = {
    "uid": "TEXT",
    "status": "TEXT NOT NULL DEFAULT ''",
    "folder_id": "INTEGER REFERENCES folders(id)",
    "coverage": "TEXT NOT NULL DEFAULT ''",  # JSON, as ChecksJob builds it; empty in scans made before it existed
}
PAGE_COLUMNS = {"access": "TEXT NOT NULL DEFAULT ''"}
# How a page looks to a visitor who is not logged in. Empty means the scan had no login.
ACCESS = {"login": "Only with the login", "changes": "Public, but different with the login",
          "public": "Public, the same without the login"}
STATUS = {"running": "Running", "done": "Complete", "stopped": "Stopped early", "failed": "Failed", "": "Not recorded"}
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
        self.db.execute("PRAGMA secure_delete = ON")  # a removed screenshot must not linger in the file
        self.db.executescript(SCHEMA)
        self._upgrade()

    def _upgrade(self):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            for table, columns in (("scans", SCAN_COLUMNS), ("pages", PAGE_COLUMNS)):
                existing = {row["name"] for row in self.db.execute(f"PRAGMA table_info({table})")}
                for name, definition in columns.items():
                    if name not in existing:
                        self.db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
            for row in self.db.execute("SELECT id FROM scans WHERE uid IS NULL").fetchall():
                self.db.execute("UPDATE scans SET uid = ? WHERE id = ?", (str(uuid.uuid4()), row["id"]))
            self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS scans_uid ON scans (uid)")
            # Nothing is running yet, so these were cut off when the app closed.
            self.db.execute("UPDATE scans SET status = 'stopped' WHERE status = 'running'")

    def new_scan(self, url):
        now = datetime.now().isoformat(" ", "seconds")
        return self.db.execute("INSERT INTO scans (url, authorised_at, uid, status) VALUES (?, ?, ?, 'running')",
                               (url, now, str(uuid.uuid4()))).lastrowid

    def set_status(self, scan_id, status):
        self.db.execute("UPDATE scans SET status = ? WHERE id = ?", (status, scan_id))

    def set_coverage(self, scan_id, coverage):
        self.db.execute("UPDATE scans SET coverage = ? WHERE id = ?", (json.dumps(coverage), scan_id))

    def add_tool_run(self, scan_id, run):
        """Add a run of an extra tool to the scan's coverage. Scans from old versions have none, so this can be all."""
        coverage = json.loads(self.scan(scan_id)["coverage"] or "{}")
        coverage.setdefault("tools", []).append(run)
        self.set_coverage(scan_id, coverage)

    def scans(self):
        return self.db.execute("""
            SELECT s.*, COUNT(f.id) AS issues, COALESCE(MAX(f.score), 0) AS top_score
            FROM scans s LEFT JOIN findings f ON f.scan_id = s.id GROUP BY s.id ORDER BY s.id DESC""").fetchall()

    def scan(self, scan_id):
        return self.db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()

    def delete_scan(self, scan_id):
        self.db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))

    def folders(self):
        return self.db.execute("SELECT * FROM folders ORDER BY name COLLATE NOCASE").fetchall()

    def _names_in(self, parent_id, besides=None):
        return {f["name"].casefold() for f in self.folders() if f["parent_id"] == parent_id and f["id"] != besides}

    def _free_name(self, name, parent_id, besides=None):
        """Return the tidied name, or raise ValueError with a message fit for the UI."""
        name = name.strip()
        if not name:
            raise ValueError("Enter a name for the folder.")
        if name.casefold() in self._names_in(parent_id, besides):
            raise ValueError(f"There is already a folder called {name} here. Choose another name.")
        return name

    def add_folder(self, name, parent_id=None):
        return self.db.execute("INSERT INTO folders (name, parent_id) VALUES (?, ?)",
                               (self._free_name(name, parent_id), parent_id)).lastrowid

    def rename_folder(self, folder_id, name):
        parent_id = self.db.execute("SELECT parent_id FROM folders WHERE id = ?", (folder_id,)).fetchone()[0]
        self.db.execute("UPDATE folders SET name = ? WHERE id = ?",
                        (self._free_name(name, parent_id, folder_id), folder_id))

    def move(self, scan_ids, folder_ids, parent_id):
        """Move scans and folders into a folder, or to the top level if parent_id is None. All of them or none."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            folders = {f["id"]: f for f in self.folders()}
            above = parent_id
            while above is not None:
                if above in folder_ids:
                    raise ValueError("A folder cannot be moved into itself.")
                above = folders[above]["parent_id"]
            for folder_id in folder_ids:
                self._free_name(folders[folder_id]["name"], parent_id, folder_id)
                self.db.execute("UPDATE folders SET parent_id = ? WHERE id = ?", (parent_id, folder_id))
            for scan_id in scan_ids:
                self.db.execute("UPDATE scans SET folder_id = ? WHERE id = ?", (parent_id, scan_id))

    def delete_folder(self, folder_id):
        """Remove a folder. Its scans and subfolders move up a level, so no scan is ever deleted with it."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            folders = self.folders()
            parent_id = next(f["parent_id"] for f in folders if f["id"] == folder_id)
            self.db.execute("UPDATE scans SET folder_id = ? WHERE folder_id = ?", (parent_id, folder_id))
            for child in [f for f in folders if f["parent_id"] == folder_id]:
                taken, name, number = self._names_in(parent_id, folder_id), child["name"], 2
                while name.casefold() in taken:
                    name, number = f"{child['name']} ({number})", number + 1
                self.db.execute("UPDATE folders SET parent_id = ?, name = ? WHERE id = ?",
                                (parent_id, name, child["id"]))
            self.db.execute("DELETE FROM folders WHERE id = ?", (folder_id,))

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

    def add_screenshot(self, scan_id, finding, image):
        self.db.execute("INSERT OR REPLACE INTO screenshots SELECT id, ? FROM findings "
                        "WHERE scan_id = ? AND kind = ? AND url = ? AND param = ?",
                        (image, scan_id, finding.kind, finding.url, finding.param))

    def screenshot(self, finding_id):
        row = self.db.execute("SELECT image FROM screenshots WHERE finding_id = ?", (finding_id,)).fetchone()
        return row and row["image"]

    def screenshots(self, scan_id):
        return dict(self.db.execute("SELECT finding_id, image FROM screenshots JOIN findings f ON f.id = finding_id "
                                    "WHERE scan_id = ?", (scan_id,)).fetchall())

    def delete_screenshot(self, finding_id):
        self.db.execute("DELETE FROM screenshots WHERE finding_id = ?", (finding_id,))

    def set_vector(self, finding_id, vector):
        score, severity = score_vector(vector)
        self.db.execute("UPDATE findings SET vector = ?, score = ?, severity = ? WHERE id = ?",
                        (vector, score, severity, finding_id))

    def add_technology(self, scan_id, name, version, cpe, source):
        self.db.execute("INSERT OR IGNORE INTO technologies VALUES (?, ?, ?, ?, ?)",
                        (scan_id, name, version, cpe, source))

    def add_page(self, scan_id, url, access=""):
        self.db.execute("INSERT OR IGNORE INTO pages (scan_id, url, access) VALUES (?, ?, ?)", (scan_id, url, access))

    def pages(self, scan_id):
        return self.db.execute("SELECT url, access FROM pages WHERE scan_id = ? ORDER BY rowid", (scan_id,)).fetchall()

    def technologies(self, scan_id):
        return self.db.execute("SELECT * FROM technologies WHERE scan_id = ? ORDER BY version = '', name COLLATE NOCASE",
                               (scan_id,)).fetchall()
