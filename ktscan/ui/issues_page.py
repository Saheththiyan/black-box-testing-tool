from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt, Signal
from PySide6.QtGui import QGuiApplication, QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QDialog, QHeaderView, QLineEdit, QSplitter, QTableView,
                               QVBoxLayout)

from ..scoring import SEVERITIES, score_vector, version_of
from .widgets import Badge, BadgeDelegate, Card, Page, button, label, row, scrolling, text_box

COLUMNS = ["Severity", "Score", "Issue", "Category", "Where", "Found by"]


class IssueModel(QAbstractTableModel):
    def __init__(self):
        super().__init__()
        self.rows = []

    def load(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        issue, column = self.rows[index.row()], index.column()
        if role == Qt.ItemDataRole.AccessibleTextRole and column == 0:
            return issue["severity"]
        if role == Qt.ItemDataRole.UserRole and column == 0:
            return issue["severity"]
        if role == Qt.ItemDataRole.ToolTipRole and column in (2, 4):
            return issue["title"] if column == 2 else issue["url"]
        if role == Qt.ItemDataRole.DisplayRole:
            where = issue["url"] + (f"  ({issue['param']})" if issue["param"] else "")
            return ["", f"{issue['score']:.1f}" if issue["score"] else "–", issue["title"], issue["category"], where,
                    issue["source"]][column]


class IssueFilter(QSortFilterProxyModel):
    def __init__(self):
        super().__init__()
        self.text, self.category, self.severities = "", "", set(SEVERITIES)

    def update(self, **changes):
        self.beginFilterChange()
        vars(self).update(changes)
        self.endFilterChange()

    def filterAcceptsRow(self, number, parent):
        issue = self.sourceModel().rows[number]
        text = " ".join(str(issue[k]) for k in ("title", "url", "param", "category", "source", "evidence", "cwe"))
        return (issue["severity"] in self.severities and self.category in ("", issue["category"])
                and self.text.lower() in text.lower())

    def lessThan(self, left, right):
        if left.column() < 2:
            rows = self.sourceModel().rows
            return rows[left.row()]["score"] < rows[right.row()]["score"]
        return super().lessThan(left, right)


class IssuesPage(Page):
    vector_changed = Signal(int, str)
    export_clicked = Signal()
    screenshot_wanted = Signal(int)
    screenshot_removed = Signal(int)

    def __init__(self, screenshot_of):
        super().__init__("Issues")
        self.model, self.filter = IssueModel(), IssueFilter()
        self.filter.setSourceModel(self.model)

        self.search = QLineEdit(placeholderText="Search issues, URLs and evidence", clearButtonEnabled=True)
        self.search.textChanged.connect(lambda text: self._filter(text=text))
        self.category = QComboBox()
        self.category.setMinimumWidth(210)
        self.category.setAccessibleName("Category")
        self.category.currentIndexChanged.connect(lambda: self._filter(category=self.category.currentData() or ""))
        self.toggles = {}
        for severity in SEVERITIES:
            toggle = self.toggles[severity] = button(severity, tip=f"Show or hide {severity} issues")
            toggle.setCheckable(True)
            toggle.setChecked(True)
            toggle.toggled.connect(lambda: self._filter(
                severities={name for name, t in self.toggles.items() if t.isChecked()}))
        self.header = row(self.search, self.category, *self.toggles.values())
        self.header.setStretch(0, 1)
        self.box.addLayout(self.header)
        self.empty = label("", "muted", wrap=True)
        self.export = button("Export report", self.export_clicked.emit, tip="Save all issues in this scan as HTML or JSON")
        line = row(self.empty, self.export)
        line.setStretch(0, 1)
        self.box.addLayout(line)

        self.table = QTableView()
        self.table.setModel(self.filter)
        self.table.setItemDelegateForColumn(0, BadgeDelegate(self.table))
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setShowGrid(False)
        self.table.setTabKeyNavigation(False)
        self.table.setWordWrap(False)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(42)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        header = self.table.horizontalHeader()
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column, width in enumerate((96, 64, 300, 190, 260, 130)):
            self.table.setColumnWidth(column, width)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setMinimumSectionSize(60)
        self.table.selectionModel().currentRowChanged.connect(lambda current, _: self._show(current))

        self.details = Details(screenshot_of)
        self.details.vector_changed.connect(self.vector_changed)
        self.details.screenshot_wanted.connect(self.screenshot_wanted)
        self.details.screenshot_removed.connect(self.screenshot_removed)
        self.detail_area = scrolling(self.details)
        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail_area)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(12)
        self.box.addWidget(splitter, 1)
        self.load([])

    def load(self, rows, running=False, exportable=False):
        self.export.setEnabled(exportable)
        self.details.take.setEnabled(exportable)
        selected = self.details.issue_id
        self.running = running
        self.model.load(rows)
        for severity, toggle in self.toggles.items():
            toggle.setText(f"{severity} {sum(r['severity'] == severity for r in rows)}")
        current = self.category.currentData()
        self.category.blockSignals(True)
        self.category.clear()
        self.category.addItem("All categories", "")
        for name in sorted({r["category"] for r in rows}):
            self.category.addItem(name, name)
        self.category.setCurrentIndex(max(0, self.category.findData(current)))
        self.category.blockSignals(False)
        self._filter(category=self.category.currentData() or "")
        for number, issue in enumerate(rows):
            if issue["id"] == selected:
                index = self.filter.mapFromSource(self.model.index(number, 0))
                if index.isValid():
                    return self.table.setCurrentIndex(index)
        self._show_details(False)
        self.details.issue_id = None

    def _filter(self, **changes):
        self.filter.update(**changes)
        shown, total = self.filter.rowCount(), self.model.rowCount()
        if not total:
            self.empty.setText("Scanning. Issues appear here as they are found." if self.running else
                               "No issues to show. Enter a URL above and press Scan.")
        else:
            self.empty.setText(f"Showing {shown} of {total} issues" if shown else
                               "No issues match these filters. Clear the search or turn a severity back on.")

    def _show_details(self, on):
        self.detail_area.setVisible(on)
        for column in (3, 5):  # the panel already shows the category and source, so make room
            self.table.setColumnHidden(column, on)
        self.table.setColumnWidth(4, 130 if on else 260)

    def show_severity(self, severity):
        for name, toggle in self.toggles.items():
            toggle.setChecked(name == severity)

    def _show(self, index):
        if index.isValid():
            self.details.load(self.model.rows[self.filter.mapToSource(index).row()])
            self._show_details(True)


class Details(Card):
    vector_changed = Signal(int, str)
    screenshot_wanted = Signal(int)
    screenshot_removed = Signal(int)

    def __init__(self, screenshot_of):
        super().__init__()
        self.screenshot_of = screenshot_of
        self.issue_id = None
        self.badge, self.title = Badge(), label(name="cardTitle", wrap=True)
        self.meta = label(name="muted", wrap=True)
        self.url = label(wrap=True)
        for widget in (self.title, self.meta, self.url):
            widget.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.evidence, self.fix = text_box(), label(wrap=True)
        self.evidence.setMinimumHeight(170)
        self.fix.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.vector = QLineEdit(placeholderText="CVSS:4.0/AV:N/…  (empty means informational)")
        self.vector.setAccessibleName("CVSS vector")
        self.vector.textEdited.connect(self._preview)
        self.vector.returnPressed.connect(self._save)
        self.preview = label(name="muted", wrap=True)
        self.save = button("Save score", self._save)
        copy = button("Copy", lambda: QGuiApplication.clipboard().setText(self.evidence.toPlainText()),
                      tip="Copy the evidence")
        self.box.addLayout(row(self.badge, None))
        for widget in (self.title, self.url, self.meta):
            self.box.addWidget(widget)
        self.box.addSpacing(6)
        self.box.addLayout(row(label("Evidence", "cardTitle"), None, copy))
        self.box.addWidget(self.evidence, 1)
        self.shot = label(name="muted", wrap=True)
        self.view = button("View", self._view, tip="Show the screenshot at full size")
        self.take = button("Take", lambda: self.screenshot_wanted.emit(self.issue_id),
                           tip="Opens the page again and takes a new screenshot")
        self.remove = button("Remove", lambda: self.screenshot_removed.emit(self.issue_id),
                             tip="Remove the screenshot from this issue and from reports")
        self.box.addLayout(row(label("Screenshot", "cardTitle"), None, self.view, self.take, self.remove))
        self.box.addWidget(self.shot)
        self.box.addWidget(label("How to fix", "cardTitle"))
        self.box.addWidget(self.fix)
        self.box.addSpacing(6)
        self.box.addWidget(label("CVSS vector", "cardTitle"))
        self.box.addWidget(self.vector)
        self.box.addLayout(row(self.preview, self.save))
        self.box.itemAt(self.box.count() - 1).layout().setStretch(0, 1)

    def load(self, issue):
        # Keep a half-edited vector when the list refreshes during a scan.
        if issue["id"] != self.issue_id or not self.save.isEnabled():
            self.vector.setText(issue["vector"])
            self.saved = issue["vector"]
            self.save.setEnabled(False)
            version = version_of(issue["vector"])
            self.preview.setText(f"Scored with CVSS {version}." if version else
                                 "Informational: no score unless you add a vector.")
        if issue["evidence"] != self.evidence.toPlainText():
            self.evidence.setPlainText(issue["evidence"])
        self.issue_id = issue["id"]
        self.image = QPixmap()
        self.image.loadFromData(self.screenshot_of(issue["id"]) or b"")
        taken = not self.image.isNull()
        if taken:
            self.shot.setPixmap(self.image.scaled(360, 240, Qt.AspectRatioMode.KeepAspectRatio,
                                                  Qt.TransformationMode.SmoothTransformation))
        else:
            self.shot.setText("None. Some issues, such as an old TLS version, cannot be shown in a browser.")
        self.shot.setAccessibleName("Screenshot of the evidence" if taken else "")
        self.take.setText("Retake" if taken else "Take")
        self.view.setEnabled(taken)
        self.remove.setEnabled(taken)
        self.badge.set_severity(issue["severity"], f"{issue['severity']}  {issue['score']:.1f}"
                                if issue["score"] else issue["severity"])
        self.title.setText(issue["title"])
        self.url.setText(issue["url"] + (f"\nItem: {issue['param']}" if issue["param"] else ""))
        parts = [issue["confidence"], issue["category"], issue["cwe"], f"Found by {issue['source']}"]
        self.meta.setText("  ·  ".join(part for part in parts if part))
        self.fix.setText(issue["fix"] or "No fix recorded for this issue.")

    def _view(self):
        dialog = QDialog(self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.setWindowTitle("Screenshot")
        picture = label()
        picture.setPixmap(self.image)
        picture.setAccessibleName("Screenshot of the evidence")
        QVBoxLayout(dialog).addWidget(scrolling(picture))
        dialog.resize(1340, 860)
        dialog.open()

    def _preview(self):
        vector = self.vector.text().strip()
        try:
            score, severity = score_vector(vector)
        except ValueError:
            self.preview.setText("Not a complete CVSS vector yet.")
            self.save.setEnabled(False)
        else:
            self.preview.setText(f"New score: {score:.1f} {severity}")
            self.save.setEnabled(vector != self.saved)

    def _save(self):
        if self.save.isEnabled():
            self.save.setEnabled(False)
            self.vector_changed.emit(self.issue_id, self.vector.text().strip())
