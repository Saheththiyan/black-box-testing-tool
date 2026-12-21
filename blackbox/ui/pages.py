"""Overview, History and Settings."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QFormLayout, QGridLayout, QHeaderView,
                               QMessageBox, QProgressBar, QSpinBox, QTableWidget, QTableWidgetItem)

from ..db import DATA_DIR
from ..scoring import SEVERITIES, severity_for
from .widgets import Badge, Card, Page, button, label, row, text_box


class OverviewPage(Page):
    severity_clicked = Signal(str)

    def __init__(self):
        super().__init__("Overview")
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
        self.box.addWidget(progress, 1)

    def load(self, scan, findings):
        self.subtitle.setText(f"{scan['url']}  ·  started {scan['authorised_at']}" if scan else
                              "Enter a URL above to start your first scan.")
        for severity, count in self.counts.items():
            count.setText(str(sum(f["severity"] == severity for f in findings)))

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
        self.form = form
        card.box.addLayout(form)
        card.box.addWidget(label("A lower request limit is gentler on the target but slower. "
                                 "It applies to the next scan you start.", "muted", wrap=True))
        self.box.addWidget(card)
        data = Card("Your data")
        where = label(f"Scans are stored only on this computer, in {DATA_DIR}. "
                      "Pasted cookies and login headers are never saved.", "muted", wrap=True)
        where.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        data.box.addWidget(where)
        self.box.addWidget(data)
        self.box.addStretch()
        self.theme.currentIndexChanged.connect(self._save)
        self.rate.valueChanged.connect(self._save)

    def _save(self):
        self.settings.setValue("theme", self.theme.currentData())
        self.settings.setValue("rate", self.rate.value())
        self.changed.emit()
