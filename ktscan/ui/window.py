from pathlib import Path

from PySide6.QtCore import QSettings, QSize, Qt, QTimer
from PySide6.QtWidgets import (QApplication, QButtonGroup, QCheckBox, QFileDialog, QFrame, QHBoxLayout, QLineEdit,
                               QMainWindow, QStackedWidget, QVBoxLayout, QWidget)

from .. import report, tools, zap
from ..issues import Finding
from ..net import MAX_TARGETS, Session, parse_target, parse_targets
from ..runner import ChecksJob, Runner, ScreenshotJob, SessionTest, TemplatesJob
from . import theme
from .issues_page import IssuesPage
from .pages import HistoryPage, OverviewPage, SettingsPage
from .tools_page import ToolsPage
from .widgets import button, label, row


class Window(QMainWindow):
    def __init__(self, db, settings=None):
        super().__init__()
        self.db = db
        self.settings = settings or QSettings("ktscan", "ktscan")
        self.runner = Runner()
        self.scan_id = None
        self.session_test = None
        self.retake = None
        self.setWindowTitle("KTScan")
        self.resize(1320, 840)
        self.setMinimumSize(1120, 680)

        self.overview, self.issues = OverviewPage(), IssuesPage(self.db.screenshot)
        self.history, self.preferences = HistoryPage(), SettingsPage(self.settings)
        self.tools = ToolsPage(self.settings)
        self.pages = {"overview": self.overview, "issues": self.issues, "tools": self.tools, "history": self.history,
                      "settings": self.preferences}
        self.stack = QStackedWidget()
        for page in self.pages.values():
            self.stack.addWidget(page)

        body = QVBoxLayout()
        body.setSpacing(0)
        body.addWidget(self._topbar())
        body.addWidget(self.stack, 1)
        root = QWidget()
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._sidebar())
        layout.addLayout(body, 1)
        self.setCentralWidget(root)

        # Findings can arrive in bursts, so redraw at most a few times a second.
        self.refresh_timer = QTimer(self, singleShot=True, interval=250)
        self.refresh_timer.timeout.connect(self.refresh)
        self.overview.severity_clicked.connect(self._open_severity)
        self.issues.vector_changed.connect(self._set_vector)
        self.issues.export_clicked.connect(self._choose_export)
        self.issues.screenshot_wanted.connect(self._take_screenshot)
        self.issues.screenshot_removed.connect(self._remove_screenshot)
        self.history.opened.connect(self.open_scan)
        self.history.deleted.connect(self._delete_scans)
        for signal, action in ((self.history.folder_added, self.db.add_folder),
                               (self.history.folder_renamed, self.db.rename_folder),
                               (self.history.folder_deleted, self.db.delete_folder),
                               (self.history.moved, self.db.move)):
            signal.connect(lambda *values, action=action: self._arrange(action, *values))
        self.tools.templates_wanted.connect(self._download_templates)
        for signal in (self.preferences.changed, self.url.textChanged, self.login_toggle.toggled, self.cookie.textChanged,
                       self.header.textChanged):
            signal.connect(self._describe_tools)
        self.preferences.changed.connect(self.apply_theme)
        self.runner.changed.connect(self._sync)
        QApplication.styleHints().colorSchemeChanged.connect(lambda: self.apply_theme())
        self.apply_theme()
        self.go("overview")
        self.refresh()
        self._sync()
        self.url.setFocus()

    # Layout

    def _sidebar(self):
        side = QFrame(objectName="sidebar")
        side.setFixedWidth(216)
        box = QVBoxLayout(side)
        box.setContentsMargins(12, 18, 12, 14)
        box.setSpacing(4)
        box.addWidget(label("KTScan", "brand"))
        self.nav, group = {}, QButtonGroup(self)
        for name in self.pages:
            item = self.nav[name] = button(name.capitalize(), lambda n=name: self.go(n), "nav")
            item.setCheckable(True)
            item.setIconSize(QSize(19, 19))
            group.addButton(item)
            box.addWidget(item)
        box.addStretch()
        return side

    def _topbar(self):
        bar = QFrame(objectName="topbar")
        box = QVBoxLayout(bar)
        box.setContentsMargins(26, 14, 26, 14)
        box.setSpacing(10)
        self.url = QLineEdit(clearButtonEnabled=True, placeholderText="https://example.com, or up to "
                                                                      f"{MAX_TARGETS} addresses with spaces between them")
        self.url.setAccessibleName("URL to scan")
        self.url.textEdited.connect(self._url_edited)
        self.url.returnPressed.connect(self._scan_or_stop)
        self.login_toggle = button("Logged-in scan")
        self.login_toggle.setCheckable(True)
        self.login_toggle.toggled.connect(lambda on: self.login_panel.setVisible(on))
        self.scan_button = button("Scan", self._scan_or_stop, "primary")
        self.scan_button.setMinimumWidth(92)
        line = row(self.url, self.login_toggle, self.scan_button, spacing=12)
        line.setStretch(0, 1)
        box.addLayout(line)

        self.ticks = {}
        for key, tool in tools.TOOLS.items():
            tick = self.ticks[key] = QCheckBox(tool.title)
            tick.setToolTip(f"<p>{tool.about}</p>")
            tick.setChecked(self.settings.value(f"tools/{key}/run", False, type=bool))
            tick.toggled.connect(lambda on, key=key: self.settings.setValue(f"tools/{key}/run", on))
        self.deep = QCheckBox("Deep scan")
        self.deep.setToolTip("<p>Runs OWASP ZAP, which sends test attacks and fills in and submits forms. This can change "
                             "or delete data, send emails or slow the site down. It is unticked again for each new "
                             "address.</p>")
        box.addLayout(row(label("Also run:", "muted"), *self.ticks.values(), self.deep, None, spacing=18))

        self.login_panel = QWidget(visible=False)
        panel = QVBoxLayout(self.login_panel)
        panel.setContentsMargins(0, 0, 0, 0)
        self.cookie = QLineEdit(placeholderText="Cookie, for example: session=abc123; theme=dark")
        self.header = QLineEdit(placeholderText="Authorization header, for example: Bearer eyJ…")
        for field, name in ((self.cookie, "Cookie"), (self.header, "Authorization header")):
            field.setAccessibleName(name)
            field.textEdited.connect(lambda: self._login_note(self.LOGIN_HELP))
        self.test_button = button("Test session", self._test_session)
        fields = row(self.cookie, self.header, self.test_button, spacing=12)
        fields.setStretch(0, 1)
        fields.setStretch(1, 1)
        panel.addLayout(fields)
        self.login_note = label("", "muted", wrap=True)
        panel.addWidget(self.login_note)
        self._login_note(self.LOGIN_HELP)
        box.addWidget(self.login_panel)
        self.message = label("", "error", wrap=True)
        self.message.hide()
        box.addWidget(self.message)
        return bar

    LOGIN_HELP = ("1. Log in to the site in your browser with a test account.  2. Press F12, open the Network tab and "
                  "reload the page.  3. Select the first request and copy its Cookie or Authorization request header.  "
                  "4. Paste it here and press Test session.\n"
                  "After the scan, Pages marks each page that only opens with the login. The login is sent only to the "
                  "target host and forgotten when you close the app.")

    def apply_theme(self):
        name = self.preferences.theme.currentData()
        if name == "system":
            dark = QApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark
            name = "dark" if dark else "light"
        colors = theme.apply(QApplication.instance(), name)
        for key, item in self.nav.items():
            item.setIcon(theme.icon(key, colors["text"]))

    # Actions

    def go(self, name):
        self.nav[name].setChecked(True)
        self.stack.setCurrentWidget(self.pages[name])
        if name == "history":
            self._load_history()
        elif name == "tools":
            self._describe_tools()

    def _load_history(self):
        self.history.load(self.db.scans(), self.db.folders())

    def _arrange(self, action, *values):
        try:
            action(*values)
        except ValueError as error:
            return self._show_message(str(error))
        self._show_message("")
        self._load_history()

    def _open_severity(self, severity):
        self.issues.show_severity(severity)
        self.go("issues")

    def _show_message(self, text):
        self.message.setText(text)
        self.message.setVisible(bool(text))

    def _login_note(self, text, name="muted"):
        self.login_note.setText(text)
        self.login_note.setObjectName(name)
        self.login_note.style().polish(self.login_note)

    def _url_edited(self):
        self.deep.setChecked(False)  # it can change data, so it must not reach the next site by accident
        self._show_message("")

    def _inputs(self):
        """Read the targets and session, or show what is wrong and return None."""
        try:
            targets = parse_targets(self.url.text())
            session = Session.parse(self.cookie.text(), self.header.text()) if self.login_toggle.isChecked() \
                else Session()
            if session and len({target.host for target in targets}) > 1:
                raise ValueError("A login belongs to one site, so scan the addresses on other hosts separately.")
        except ValueError as error:
            self._show_message(str(error))
            return None
        self._show_message("")
        return targets, session

    def _scan_or_stop(self):
        if self.runner.current:
            return self.runner.cancel_all()
        inputs = self._inputs()
        if not inputs:
            return
        targets, session = inputs
        if self.deep.isChecked() and not zap.program():  # better now than at the end of the scan
            return self._show_message(f"{zap.MISSING} Or untick Deep scan.")
        extra = self._ticked_tools(targets)
        if extra is None:
            return
        self.url.setText(" ".join(target.url for target in targets))
        self.overview.log.clear()
        self.issues.details.issue_id = None
        ids = [self.db.new_scan(session.redact(target.url), "queued") for target in targets]
        self.scan_id = ids[0]
        for number, (scan_id, target) in enumerate(zip(ids, targets), 1):
            job = ChecksJob(scan_id, target, session, self.preferences.rate.value(),
                            self.preferences.nvd_key.text().strip(), self.preferences.pages.value(),
                            self.preferences.screenshots.isChecked(), self.deep.isChecked(), extra)
            place = f"Site {number} of {len(targets)}: " if len(targets) > 1 else ""
            job.log.connect(self.overview.log.appendPlainText)
            job.progress.connect(lambda done, total, text, place=place: self._progress(done, total, place + text))
            job.finished.connect(lambda status, text, job=job, place=place: self._checks_finished(job, status, place + text))
            self._submit(job)
        self.refresh()
        self.go("overview")

    def _ticked_tools(self, targets):
        """The settings of each ticked tool, or None after showing why one of them cannot run."""
        extra = {}
        for key, tick in self.ticks.items():
            if not tick.isChecked():
                continue
            problem, values = tools.missing(key), self.tools.cards[key].values()
            if not problem and key == "nuclei" and not tools.templates_version():
                problem = "nuclei needs its templates first. Open Tools and press Download templates."
            try:
                for target in targets:
                    tools.commands(key, values, target, self.preferences.rate.value())
            except ValueError as error:
                problem = problem or f"{tick.text()}: {error}"
            if problem:  # better now than in the middle of the scan
                return self._show_message(f"{problem} Or untick {tick.text()}.")
            extra[key] = values
        return extra

    def _submit(self, job):
        # The job carries its own scan id, so opening another scan meanwhile cannot misfile results.
        job.finding.connect(lambda finding: self._store(self.db.add_finding, job.scan_id, finding))
        job.technology.connect(lambda *tech: self._store(self.db.add_technology, job.scan_id, *tech))
        job.page.connect(lambda *page: self._store(self.db.add_page, job.scan_id, *page))
        job.screenshot.connect(lambda finding, image: self._store(self.db.add_screenshot, job.scan_id, finding, image))
        job.coverage.connect(lambda coverage: self._store(self.db.set_coverage, job.scan_id, coverage))
        job.finished.connect(lambda status, _: self._job_finished(job.scan_id, status))
        self.runner.submit(job)

    def _store(self, save, *values):
        save(*values)
        if not self.refresh_timer.isActive():
            self.refresh_timer.start()

    def _job_finished(self, scan_id, status):
        self._store(self.db.set_status, scan_id, status)
        self._load_history()

    def _progress(self, done, total, text):
        self.overview.bar.setMaximum(total)
        self.overview.bar.setValue(done)
        self.overview.set_status(text)

    def _checks_finished(self, job, status, message):
        self.overview.set_status(message, "error" if status == "failed" else "muted")
        self.overview.log.appendPlainText(message)
        if status != "done":
            self.overview.bar.setValue(0)
        # Follow the scans from site to site, but not while someone is reading the issues of this one.
        waiting = next((other for other in self.runner.queue if other.key == job.key), None)
        if waiting and self.scan_id == job.scan_id and self.stack.currentWidget() is self.overview:
            self.scan_id = waiting.scan_id
            self.refresh()

    def _test_session(self):
        inputs = self._inputs()
        if not inputs:
            return
        if not inputs[1]:
            return self._login_note("Paste a cookie or an Authorization header first.", "error")
        self.test_button.setEnabled(False)
        self._login_note("Testing…")
        targets, session = inputs
        self.session_test = SessionTest(targets[0], session)
        self.session_test.finished.connect(self._session_tested)
        self.session_test.start()

    def _session_tested(self, status, message):
        self.test_button.setEnabled(True)
        self._login_note(message, "good" if status == "done" else "error")

    def _inputs_for_scan(self):
        """The target and session, if they are for the open scan. Otherwise says why not."""
        scan = self.db.scan(self.scan_id)
        inputs = self._inputs()
        if not inputs:
            return None
        targets, session = inputs
        try:
            host = parse_target(scan["url"]).host
        except ValueError:
            host = ""
        target = next((target for target in targets if target.host == host), None)
        if not target:
            return self._show_message("The address above is a different site. Open this scan again from History.")
        return target, session

    def _describe_tools(self):
        try:
            target = parse_targets(self.url.text())[0]
        except ValueError:
            target = None
        login = self.login_toggle.isChecked() and bool(self.cookie.text().strip() or self.header.text().strip())
        self.tools.show_for(target, self.preferences.rate.value(), login)

    def _download_templates(self):
        job, card = TemplatesJob(), self.tools.cards["nuclei"]
        job.progress.connect(lambda done, total, text: card.say(text))
        job.finished.connect(lambda status, message: card.say(message, "error" if status == "failed" else "muted"))
        self.runner.submit(job)

    def _take_screenshot(self, finding_id):
        inputs = self._inputs_for_scan()
        if not inputs:
            return
        issue = next(f for f in self.db.findings(self.scan_id) if f["id"] == finding_id)
        finding = Finding(**{name: issue[name] for name in Finding.__dataclass_fields__})
        self.retake = job = ScreenshotJob(self.scan_id, *inputs, self.preferences.rate.value(), finding)
        job.screenshot.connect(lambda finding, image: self._store(self.db.add_screenshot, job.scan_id, finding, image))
        job.finished.connect(self._screenshot_taken)
        self.refresh()
        self.statusBar().showMessage("Taking a screenshot…")
        job.start()

    def _screenshot_taken(self, status, message):
        self.retake = None
        self.statusBar().showMessage(message if status == "done" else "", 10000)
        self._show_message("" if status == "done" else message)
        self.refresh()

    def _remove_screenshot(self, finding_id):
        self.db.delete_screenshot(finding_id)
        self.refresh()

    def open_scan(self, scan_id):
        self.scan_id = scan_id
        self.issues.details.issue_id = None
        self.url.setText(self.db.scan(scan_id)["url"])
        self.deep.setChecked(False)
        self.refresh()
        self.go("overview")

    def _delete_scans(self, scan_ids):
        busy = {job.scan_id for job in [self.runner.current, *self.runner.queue] if job}
        for scan_id in scan_ids:
            if scan_id not in busy:
                self.db.delete_scan(scan_id)
        self._show_message("A scan that is running or waiting cannot be deleted. Stop it first."
                           if busy.intersection(scan_ids) else "")
        if self.scan_id in scan_ids and self.scan_id not in busy:
            self.scan_id = None
            self.refresh()
        self._load_history()

    def _set_vector(self, finding_id, vector):
        self.db.set_vector(finding_id, vector)
        self.refresh()

    def _choose_export(self):
        name = Path.home() / f"security-report-{self.scan_id}.html"
        path, kind = QFileDialog.getSaveFileName(self, "Export report", str(name),
                                                 "HTML report (*.html);;JSON data (*.json)")
        if path:
            path = Path(path)
            suffix = ".json" if "json" in kind else ".html"
            if path.suffix.lower() not in (".html", ".json"):
                path = path.with_name(path.name + suffix)
                if path.exists():  # the dialog only asked about the name without its ending
                    return self._show_message(f"{path} already exists. Choose another name.")
            self.export_report(path)

    def export_report(self, path):
        write = report.to_json if path.suffix.lower() == ".json" else report.to_html
        text = write(self.db.scan(self.scan_id), self.db.findings(self.scan_id), self.db.technologies(self.scan_id),
                     self.db.pages(self.scan_id), self.db.screenshots(self.scan_id))
        try:
            path.write_text(text, encoding="utf-8")
        except OSError as error:
            return self._show_message(f"Could not save the report: {error.strerror}.")
        self._show_message("")
        self.statusBar().showMessage(f"Report saved to {path}", 10000)

    def refresh(self):
        scan = self.db.scan(self.scan_id) if self.scan_id else None
        findings = self.db.findings(self.scan_id) if scan else []
        self.overview.load(scan, findings, self.db.technologies(self.scan_id) if scan else [],
                           self.db.pages(self.scan_id) if scan else [])
        self.tools.load(report.tool_results(scan, findings) if scan else [])
        # A report made mid-scan would look complete when it is not.
        self.issues.load(findings, bool(self.runner.current),
                         bool(scan) and not self.runner.current and not self.retake)

    def _sync(self):
        running = bool(self.runner.current)
        if running and self.runner.current.key == "checks":
            self.db.set_status(self.runner.current.scan_id, "running")
            self._load_history()
        self.scan_button.setText("Stop" if running else "Scan")
        self.url.setEnabled(not running)
        self.tools.set_running(running)
        self._describe_tools()  # the templates of nuclei may have just been downloaded

    def closeEvent(self, event):
        self.runner.cancel_all()
        self.tools.stop_counting()
        if self.retake:
            self.retake.stop()
        event.accept()
