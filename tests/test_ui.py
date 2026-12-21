import time

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from blackbox.db import Database
from blackbox.ui.window import Window
from test_core import Strict, Weak, serve  # noqa: F401


@pytest.fixture
def window(tmp_path):
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    window = Window(Database(":memory:"), QSettings(str(tmp_path / "s.ini"), QSettings.Format.IniFormat))
    window.preferences.rate.setValue(100)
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
    window.authorised.setChecked(True)
    window.scan_button.click()
    wait_for(lambda: not window.runner.current and not window.refresh_timer.isActive())


def test_scan_needs_authorisation(window, serve):
    window.url.setText(serve(Weak))
    assert not window.scan_button.isEnabled()
    window.url.returnPressed.emit()
    assert "authorised" in window.message.text() and not window.db.scans()
    window.authorised.setChecked(True)
    window.url.textEdited.emit("x")
    assert not window.authorised.isChecked()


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
    assert window.history.table.rowCount() == 1
    window.history.deleted.emit(window.scan_id)
    assert not window.db.scans() and issues.model.rowCount() == 0


def test_failures_are_explained(window):
    scan(window, "http://127.0.0.1:1/")
    assert "Could not connect" in window.overview.status.text()


def test_stop(window, serve):
    window.preferences.rate.setValue(1)
    window.url.setText(serve(Strict))
    window.authorised.setChecked(True)
    window.scan_button.click()
    window.scan_button.click()
    wait_for(lambda: not window.runner.current)
    assert window.overview.status.text() == "Stopped."


def test_session(window, serve):
    window.url.setText(serve(Strict))
    window.authorised.setChecked(True)
    window.login_toggle.setChecked(True)
    window.cookie.setText("sid=longenoughvalue")
    assert window.cookie.displayText() == "sid=longenoughvalue"  # people need to see what they pasted
    window.test_button.click()
    wait_for(window.test_button.isEnabled)
    assert "No difference" in window.login_note.text()


def test_export(window, serve, tmp_path):
    assert not window.issues.export.isEnabled()
    scan(window, serve(Weak))
    assert window.issues.export.isEnabled()
    window.export_report(tmp_path / "r.html")
    window.export_report(tmp_path / "r.json")
    assert "Environment file is exposed" in (tmp_path / "r.html").read_text()
    assert (tmp_path / "r.json").read_text().startswith("{")
    window.export_report(tmp_path / "missing" / "r.html")
    assert "Could not save" in window.message.text()
