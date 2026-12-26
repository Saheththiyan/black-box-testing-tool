import time

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QInputDialog, QMessageBox

from ktscan import zap
from ktscan.db import Database
from ktscan.net import parse_targets
from ktscan.ui.window import Window
from test_core import Strict, Weak, serve  # noqa: F401
from test_crawl import Members


@pytest.fixture
def window(tmp_path):
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    window = Window(Database(":memory:"), QSettings(str(tmp_path / "s.ini"), QSettings.Format.IniFormat))
    window.preferences.rate.setValue(100)
    window.preferences.screenshots.setChecked(False)  # slow, so only the test that needs them turns them on
    window.show()
    yield window
    window.close()


def wait_for(condition, seconds=15):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        QApplication.processEvents()
        time.sleep(0.01)


def scan(window, url):
    window.url.setText(url)
    window.scan_button.click()
    wait_for(lambda: not window.runner.current and not window.refresh_timer.isActive())


def test_deep_scan_failure_is_reported(window, serve, monkeypatch, tmp_path):
    monkeypatch.setattr(zap, "program", lambda: None)
    window.url.setText(serve(Weak))
    window.deep.setChecked(True)
    window.scan_button.click()
    assert "apt install zaproxy" in window.message.text() and not window.db.scans()
    monkeypatch.setattr(zap, "program", lambda: "zaproxy")

    def broken(*args):
        raise zap.ZapError("OWASP ZAP did not start.")
    monkeypatch.setattr(zap, "scan", broken)
    window.scan_button.click()
    wait_for(lambda: not window.runner.current and not window.refresh_timer.isActive())
    assert window.db.scan(window.scan_id)["status"] == "done" and window.issues.model.rowCount() > 10
    window.export_report(tmp_path / "r.html")
    missed = (tmp_path / "r.html").read_text().partition("<h3>Not checked</h3>")[2]
    assert "Deep scan with OWASP ZAP: OWASP ZAP did not start." in missed
    window.url.textEdited.emit("x")
    assert not window.deep.isChecked()  # it can change data, so it is chosen for one site at a time


def test_scan_filter_rescore_and_history(window, serve):
    scan(window, serve(Weak))
    issues = window.issues
    assert issues.model.rowCount() > 10
    assert issues.filter.index(0, 2).data() == "Environment file is exposed"
    issues.search.setText("clickjacking")
    assert issues.filter.rowCount() == 1
    issues.table.selectRow(0)
    issues.details.vector.setText("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    issues.details._preview()
    issues.details.save.click()
    assert issues.details.badge.text() == "Critical  9.3"
    issues.search.clear()
    window.go("history")
    assert window.history.tree.topLevelItem(0).text(4) == "Complete"
    window.history.deleted.emit([window.scan_id])
    assert not window.db.scans() and issues.model.rowCount() == 0


def test_failures_are_explained(window):
    scan(window, "http://127.0.0.1:1/")
    assert "Could not connect" in window.overview.status.text()


def test_stop(window, serve):
    window.preferences.rate.setValue(1)
    window.url.setText(serve(Strict))
    window.scan_button.click()
    window.scan_button.click()
    wait_for(lambda: not window.runner.current)
    assert window.overview.status.text() == "Stopped."
    assert window.db.scan(window.scan_id)["status"] == "stopped"
    assert '"Encryption": "Not reached"' in window.db.scan(window.scan_id)["coverage"]
    wait_for(lambda: "Stopped early" in window.overview.subtitle.text())


def test_screenshots(window, serve, tmp_path):
    window.preferences.screenshots.setChecked(True)
    window.preferences.pages.setValue(1)
    scan(window, serve(Strict))
    details, images = window.issues.details, window.db.screenshots(window.scan_id)
    assert len(images) == window.issues.model.rowCount() > 0, window.overview.log.toPlainText()
    window.issues.table.selectRow(0)
    assert details.take.text() == "Retake" and not details.image.isNull()
    window.export_report(tmp_path / "r.html")
    window.export_report(tmp_path / "r.json")
    assert (tmp_path / "r.html").read_text().count("data:image/png;base64,") == len(images)
    assert (tmp_path / "r.json").read_text().count('"screenshot"') == len(images)

    details.remove.click()
    assert details.image.isNull() and len(window.db.screenshots(window.scan_id)) == len(images) - 1
    details.take.click()
    assert not details.take.isEnabled() and not window.issues.export.isEnabled()
    wait_for(lambda: not window.retake)
    assert not details.image.isNull() and not window.message.text()
    assert window.db.scan(window.scan_id)["status"] == "done"
    window.url.setText("http://other.example/")
    details.take.click()
    assert "different site" in window.message.text()
    window.db.delete_scan(window.scan_id)
    assert not window.db.db.execute("SELECT COUNT(*) FROM screenshots").fetchone()[0]


def test_folders(window, monkeypatch):
    history, db = window.history, window.db
    scan_id = db.new_scan("https://a.example/")
    db.set_status(scan_id, "done")
    monkeypatch.setattr(QInputDialog, "getText", lambda *args, **kwargs: (names.pop(0), True))
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Yes)
    names = ["R&D", "2026", "r&d"]
    window.go("history")

    def select(*texts):
        history.tree.clearSelection()
        for item in history._items():
            item.setSelected(item.text(0) in texts)

    def move_to(text):
        history.move_menu.aboutToShow.emit()
        next(a for a in history.move_menu.actions() if a.text() == text).trigger()

    history.new_button.click()
    select("R&D")
    history.new_button.click()
    select()
    history.new_button.click()
    assert "already a folder" in window.message.text() and len(db.folders()) == 2
    select("https://a.example/")
    assert history.open_button.isEnabled() and not history.rename_button.isEnabled()
    move_to("R&&D / 2026")
    top = history.tree.topLevelItem(0)
    assert history.tree.topLevelItemCount() == 1 and top.child(0).child(0).text(0) == "https://a.example/"
    assert not window.message.text()

    select("R&D", "https://a.example/")  # the scan is inside the folder, so it must stay there
    history.move_menu.aboutToShow.emit()
    assert [a.text() for a in history.move_menu.actions()] == ["Top level"]
    move_to("Top level")
    assert history.tree.topLevelItemCount() == 1

    history.tree.topLevelItem(0).setExpanded(False)
    window.go("history")
    assert not history.tree.topLevelItem(0).isExpanded()
    select("2026")
    history.delete_button.click()
    assert [f["name"] for f in db.folders()] == ["R&D"]
    assert db.scan(scan_id)["folder_id"] == db.folders()[0]["id"]


def test_session(window, serve):
    window.url.setText(serve(Strict))
    window.login_toggle.setChecked(True)
    window.cookie.setText("sid=longenoughvalue")
    assert window.cookie.displayText() == "sid=longenoughvalue"  # people need to see what they pasted
    window.test_button.click()
    wait_for(window.test_button.isEnabled)
    assert "No difference" in window.login_note.text()
    window.scan_button.click()
    wait_for(lambda: not window.runner.current)
    assert "no page was different with the login" in window.overview.status.text()


def test_logged_in_pages_are_marked(window, serve, tmp_path):
    window.login_toggle.setChecked(True)
    window.cookie.setText("sid=valid-session")
    scan(window, serve(Members))
    wait_for(lambda: "1 of them only with the login" in window.overview.page_note.text())
    assert window.overview.status.text() == "Finished."
    window.export_report(tmp_path / "r.html")
    assert "Only with the login: 1" in (tmp_path / "r.html").read_text()


def test_export(window, serve, tmp_path):
    assert not window.issues.export.isEnabled()
    scan(window, serve(Weak))
    assert window.issues.export.isEnabled()
    window.export_report(tmp_path / "r.html")
    window.export_report(tmp_path / "r.json")
    html = (tmp_path / "r.html").read_text()
    assert "Environment file is exposed" in html
    # Lookups are offline in tests, and the report must say so.
    assert "Encryption, Technologies" in html and "Could not check CVEs for jQuery 3.4.1" in html
    assert (tmp_path / "r.json").read_text().startswith("{")
    window.export_report(tmp_path / "missing" / "r.html")
    assert "Could not save" in window.message.text()


def test_several_sites(window, serve):
    first, second = serve(Weak), serve(Strict)
    window.preferences.pages.setValue(1)
    window.url.setText(f"{first} {second}")
    window.scan_button.click()
    states = {s["url"]: s["status"] for s in window.db.scans()}
    window.db.db.execute("UPDATE scans SET authorised_at = 'entered' WHERE status = 'queued'")
    assert states == {first: "running", second: "queued"} and window.scan_button.text() == "Stop"
    wait_for(lambda: not window.runner.current and not window.refresh_timer.isActive(), 40)
    scans = {s["url"]: s for s in window.db.scans()}
    assert {s["status"] for s in scans.values()} == {"done"}
    assert "entered" not in {s["authorised_at"] for s in scans.values()}  # the time is that of the real start
    assert window.scan_id == scans[second]["id"] and "Site 2 of 2: Finished" in window.overview.status.text()
    assert all(f["url"].startswith(url) for url in scans for f in window.db.findings(scans[url]["id"]))
    assert len(window.db.findings(scans[first]["id"])) > len(window.db.findings(scans[second]["id"]))


def test_stop_ends_the_waiting_scans_too(window, serve):
    window.url.setText(f"{serve(Weak)} {serve(Strict)}")
    window.scan_button.click()
    window.scan_button.click()
    wait_for(lambda: not window.runner.current and not window.refresh_timer.isActive())
    assert [s["status"] for s in window.db.scans()] == ["stopped"] * 2


def test_a_login_never_reaches_a_second_host(window):
    window.login_toggle.setChecked(True)
    window.cookie.setText("sid=abcdefgh")
    window.url.setText("http://a.example http://b.example")
    window.scan_button.click()
    assert "belongs to one site" in window.message.text() and not window.db.scans()


def test_several_scans_are_deleted_at_once(window, serve, monkeypatch):
    asked, db, history = [], window.db, window.history
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *args: asked.append(args[2]) or QMessageBox.StandardButton.Yes)
    for name in "abc":
        db.set_status(db.new_scan(f"https://{name}.example/"), "done")
    db.add_folder("Client", None)
    db.add_folder("Other", None)
    window.url.setText(serve(Weak))
    window.scan_button.click()
    window.go("history")

    def select(*texts):
        history.tree.clearSelection()
        for item in history._items():
            item.setSelected(item.text(0) in texts)
    select("Client", "Other")
    assert not history.delete_button.isEnabled()
    select("https://a.example/", "https://b.example/", "Client", window.url.text())
    history.delete_button.click()
    assert "these 3 scans" in asked[0] and "folders are kept" in asked[0]
    assert {s["url"] for s in db.scans()} == {"https://c.example/", window.url.text()} and len(db.folders()) == 2
    assert "running or waiting" in window.message.text()
    window.runner.cancel_all()
    wait_for(lambda: not window.runner.current)


def test_too_many_sites(window):
    window.url.setText(" ".join(f"http://{n}.example" for n in "abcdef"))
    window.scan_button.click()
    assert "up to 5 addresses" in window.message.text() and not window.db.scans()


def test_a_pasted_list_keeps_its_lines_apart(window):
    QApplication.clipboard().setText("https://a.example/\nhttps://b.example/\n")
    window.url.clear()
    window.url.paste()
    assert [t.host for t in parse_targets(window.url.text())] == ["a.example", "b.example"]
