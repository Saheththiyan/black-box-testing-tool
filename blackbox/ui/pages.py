"""Overview, History and Settings."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QFormLayout, QGridLayout, QHBoxLayout, QHeaderView,
                               QLineEdit, QListWidget, QListWidgetItem, QMessageBox, QProgressBar, QSpinBox,
                               QTableWidget, QTableWidgetItem, QVBoxLayout)

from ..db import DATA_DIR
from ..scoring import SEVERITIES, severity_for
from .widgets import Badge, Card, Page, button, label, row, text_box


class OverviewPage(Page):
    severity_clicked = Signal(str)

    def __init__(self):
        super().__init__("Overview")
        self.shown_scan = None
        self.subtitle = label("Enter a URL above to start your first scan.", "muted", wrap=True)
        self.box.addWidget(self.subtitle)
        self.counts, grid = {}, QGridLayout()
        grid.setSpacing(12)
        for column, severity in enumerate(SEVERITIES):
            card, badge = Card(), Badge()
            badge.set_severity(severity)
            self.counts[severity] = label("0", "count")
            show = button("View", lambda s=severity: self.severity_clicked.emit(s), tip=f"Show {severity} issues")
            show.setAccessibleName(f"View {severity} issues")
            card.box.addLayout(row(badge, None))
            card.box.addLayout(row(self.counts[severity], None, show))
            grid.addWidget(card, 0, column)
        self.box.addLayout(grid)

        progress = Card("Scan progress")
        self.status = label("Nothing is running.", "muted", wrap=True)
        self.bar = QProgressBar(textVisible=False)
        self.log = text_box()
        self.log.setPlaceholderText("Messages from the Python checks appear here.")
        for widget in (self.status, self.bar):
            progress.box.addWidget(widget)
        progress.box.addWidget(self.log, 1)
        technology = Card("Technologies")
        self.tech_note = label("Detected software and versions appear here.", "muted", wrap=True)
        self.tech = QListWidget()
        self.tech.setAccessibleName("Detected technologies")
        technology.box.addWidget(self.tech_note)
        technology.box.addWidget(self.tech, 1)
        site = Card("Pages")
        self.page_note = label("Pages found on the site appear here.", "muted", wrap=True)
        self.page_list = QListWidget()
        self.page_list.setAccessibleName("Pages found")
        self.page_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.page_list.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        site.box.addWidget(self.page_note)
        site.box.addWidget(self.page_list, 1)
        side = QVBoxLayout()
        side.setSpacing(12)
        side.addWidget(technology, 1)
        side.addWidget(site, 1)
        lower = QHBoxLayout()
        lower.setSpacing(12)
        lower.addWidget(progress, 3)
        lower.addLayout(side, 2)
        self.box.addLayout(lower, 1)

    def load(self, scan, findings, technologies, pages):
        self.subtitle.setText(f"{scan['url']}  ·  started {scan['authorised_at']}" if scan else
                              "Enter a URL above to start your first scan.")
        for severity, count in self.counts.items():
            count.setText(str(sum(f["severity"] == severity for f in findings)))
        self.tech.clear()
        for tech in technologies:
            item = QListWidgetItem(f"{tech['name']}  {tech['version']}".strip())
            item.setToolTip(f"Found by {tech['source']}")
            self.tech.addItem(item)
        self.tech_note.setVisible(not technologies)
        if self.page_list.count() != len(pages) or scan and scan["id"] != self.shown_scan:
            self.page_list.clear()
            for url in pages:
                item = QListWidgetItem(url)
                item.setToolTip(url)
                self.page_list.addItem(item)
        self.shown_scan = scan["id"] if scan else None
        self.page_note.setText(f"{len(pages)} found" if pages else "Pages found on the site appear here.")

    def set_status(self, text, name="muted"):
        self.status.setText(text)
        self.status.setObjectName(name)
        self.status.style().polish(self.status)


class HistoryPage(Page):
    opened = Signal(int)
    deleted = Signal(int)

    def __init__(self):
        super().__init__("History")
        self.empty = label("No scans yet.", "muted")
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Target", "Started", "Issues", "Highest severity"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.table.setColumnWidth(1, 180)
        self.table.setColumnWidth(3, 160)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(40)
        self.table.setShowGrid(False)
        self.table.setTabKeyNavigation(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.itemActivated.connect(lambda item: self.opened.emit(self._selected()))
        self.open_button = button("Open", lambda: self.opened.emit(self._selected()), "primary")
        self.delete_button = button("Delete", self._delete)
        self.table.itemSelectionChanged.connect(self._sync)
        self.box.addWidget(self.empty)
        self.box.addWidget(self.table, 1)
        self.box.addLayout(row(None, self.delete_button, self.open_button))

    def load(self, scans):
        self.table.setRowCount(len(scans))
        for number, scan in enumerate(scans):
            worst = severity_for(scan["top_score"]) if scan["issues"] else "None"
            for column, text in enumerate((scan["url"], scan["authorised_at"], str(scan["issues"]), worst)):
                self.table.setItem(number, column, QTableWidgetItem(text))
            self.table.item(number, 0).setData(Qt.ItemDataRole.UserRole, scan["id"])
        self.empty.setVisible(not scans)
        self._sync()

    def _selected(self):
        return self.table.item(self.table.currentRow(), 0).data(Qt.ItemDataRole.UserRole)

    def _sync(self):
        for widget in (self.open_button, self.delete_button):
            widget.setEnabled(bool(self.table.selectedItems()))

    def _delete(self):
        url = self.table.item(self.table.currentRow(), 0).text()
        answer = QMessageBox.question(self, "Delete scan", f"Delete this scan of {url} and all its issues? "
                                      "This cannot be undone.")
        if answer == QMessageBox.StandardButton.Yes:
            self.deleted.emit(self._selected())


class SettingsPage(Page):
    changed = Signal()

    def __init__(self, settings):
        super().__init__("Settings")
        self.settings = settings
        card = Card()
        form = QFormLayout()
        form.setSpacing(12)
        self.theme = QComboBox()
        for name, value in (("Match the system", "system"), ("Light", "light"), ("Dark", "dark")):
            self.theme.addItem(name, value)
        self.theme.setCurrentIndex(max(0, self.theme.findData(settings.value("theme", "system"))))
        self.rate = QSpinBox(minimum=1, maximum=100, value=int(settings.value("rate", 10)), suffix=" per second")
        form.addRow("Theme", self.theme)
        form.addRow("Request limit", self.rate)
        self.pages = QSpinBox(minimum=1, maximum=100, value=int(settings.value("pages", 30)))
        form.addRow("Pages per scan", self.pages)
        self.nvd_key = QLineEdit(settings.value("nvd_key", ""), placeholderText="Optional")
        self.nvd_key.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("NVD API key", self.nvd_key)
        card.box.addLayout(form)
        card.box.addWidget(label("A lower request limit is gentler on the target but slower. "
                                 "Set pages per scan to 1 to check only the address you enter. "
                                 "Changes apply to the next scan you start.", "muted", wrap=True))
        card.box.addWidget(label("CVE lookups work without a key, but each new product takes about 6 seconds. A free key "
                                 "from nvd.nist.gov makes them faster. It is stored in this app's settings file.",
                                 "muted", wrap=True))
        self.box.addWidget(card)
        data = Card("Your data")
        where = label(f"Scans are stored only on this computer, in {DATA_DIR}. "
                      "Pasted cookies and login headers are never saved. Version checks send only product names and "
                      "versions to endoflife.date and the NVD. This product uses the NVD API but is not endorsed or "
                      "certified by the NVD.", "muted", wrap=True)
        where.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        data.box.addWidget(where)
        self.box.addWidget(data)
        self.box.addStretch()
        self.theme.currentIndexChanged.connect(self._save)
        self.rate.valueChanged.connect(self._save)
        self.pages.valueChanged.connect(self._save)
        self.nvd_key.editingFinished.connect(self._save)

    def _save(self):
        self.settings.setValue("theme", self.theme.currentData())
        self.settings.setValue("rate", self.rate.value())
        self.settings.setValue("pages", self.pages.value())
        self.settings.setValue("nvd_key", self.nvd_key.text().strip())
        self.changed.emit()
