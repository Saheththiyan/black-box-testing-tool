import sqlite3

import pytest

from ktscan.db import Database


def test_old_database_is_upgraded(tmp_path):
    path = tmp_path / "scans.sqlite3"
    old = sqlite3.connect(path)
    old.executescript("""
        CREATE TABLE scans (id INTEGER PRIMARY KEY, url TEXT NOT NULL, authorised_at TEXT NOT NULL);
        INSERT INTO scans VALUES (1, 'https://a.example/', '2026-01-01 10:00:00'),
                                 (2, 'https://b.example/', '2026-01-02 10:00:00');
        CREATE TABLE pages (scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, url TEXT,
                            UNIQUE (scan_id, url));
        INSERT INTO pages VALUES (1, 'https://a.example/x');""")
    old.close()
    db = Database(path)
    first, second = db.scan(1), db.scan(2)
    assert first["url"] == "https://a.example/" and first["status"] == "" and first["folder_id"] is None
    assert first["uid"] and first["uid"] != second["uid"]
    assert [tuple(page) for page in db.pages(1)] == [("https://a.example/x", "")]
    running = db.new_scan("https://c.example/")
    again = Database(path)
    assert again.scan(1)["uid"] == first["uid"]
    assert again.scan(running)["status"] == "stopped"  # the app closed during this scan


def test_folders():
    db = Database(":memory:")
    client = db.add_folder(" Client ")
    year = db.add_folder("2026", client)
    db.add_folder("2026")
    scan = db.new_scan("https://a.example/")
    db.move([scan], [], year)
    for bad in (lambda: db.add_folder(" "), lambda: db.add_folder("CLIENT"), lambda: db.rename_folder(client, "2026"),
                lambda: db.move([scan], [client], year), lambda: db.move([scan], [year], None)):
        with pytest.raises(ValueError):
            bad()
    assert db.scan(scan)["folder_id"] == year  # a refused move changes nothing
    db.rename_folder(client, "client")
    db.delete_folder(client)
    assert [f["name"] for f in db.folders()] == ["2026", "2026 (2)"]
    assert db.scan(scan)["folder_id"] == year
    db.delete_folder(year)
    assert db.scan(scan)["folder_id"] is None
