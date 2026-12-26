"""Overview, History and Settings."""
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QFormLayout, QGridLayout, QHBoxLayout,
                               QHeaderView, QInputDialog, QLineEdit, QListWidget, QListWidgetItem, QMenu, QMessageBox,
                               QProgressBar, QSpinBox, QStyle, QTreeWidget, QTreeWidgetItem, QTreeWidgetItemIterator,
                               QVBoxLayout)

from ..db import ACCESS, DATA_DIR
from ..db import STATUS as SAVED
from ..report import count as counted
from ..scoring import SEVERITIES, severity_for
from .widgets import Badge, Card, Page, button, label, row, text_box

STATUS = {"queued": "Waiting"} | SAVED  # only this window can see a scan that has not started


class OverviewPage(Page):
    severity_clicked = Signal(str)

    def __init__(self):
        super().__init__("Overview")
        self.shown_scan = None
        self.subtitle = label("Enter a URL above to start your first scan.", "muted", wrap=True)
        self.box.addWidget(self.subtitle)
        self.counts, self.unsure, grid = {}, {}, QGridLayout()
        grid.setSpacing(12)
        for column, severity in enumerate(SEVERITIES):
            card, badge = Card(), Badge()
            badge.set_severity(severity)
            self.counts[severity] = label("0", "count")
            show = button("View", lambda s=severity: self.severity_clicked.emit(s), tip=f"Show {severity} issues")
            show.setAccessibleName(f"View {severity} issues")
            card.box.addLayout(row(badge, None))
            card.box.addLayout(row(self.counts[severity], None, show))
            self.unsure[severity] = label("", "muted")
            card.box.addWidget(self.unsure[severity])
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
        unfinished = f"  ·  {STATUS[scan['status']]}" if scan and scan["status"] in ("queued", "stopped", "failed") else ""
        self.subtitle.setText(f"{scan['url']}  ·  started {scan['authorised_at']}{unfinished}" if scan else
                              "Enter a URL above to start your first scan.")
        for severity, count in self.counts.items():
            total, _, unsure = counted(findings, severity).partition(" ")
            count.setText(total)
            self.unsure[severity].setText(unsure.strip("()"))
        self.tech.clear()
        for tech in technologies:
            item = QListWidgetItem(f"{tech['name']}  {tech['version']}".strip())
            item.setToolTip(f"Found by {tech['source']}")
            self.tech.addItem(item)
        self.tech_note.setVisible(not technologies)
        if self.page_list.count() != len(pages) or scan and scan["id"] != self.shown_scan:
            self.page_list.clear()
            for page in pages:
                item = QListWidgetItem(("🔒 " if page["access"] == "login" else "") + page["url"])
                item.setToolTip("\n".join(filter(None, (page["url"], ACCESS.get(page["access"])))))
                self.page_list.addItem(item)
        self.shown_scan = scan["id"] if scan else None
        private = sum(page["access"] == "login" for page in pages)
        note = f"{len(pages)} found" + (f", {private} of them only with the login (🔒)" if private else "")
        self.page_note.setText(note if pages else "Pages found on the site appear here.")

    def set_status(self, text, name="muted"):
        self.status.setText(text)
        self.status.setObjectName(name)
        self.status.style().polish(self.status)


KIND, ID = Qt.ItemDataRole.UserRole, Qt.ItemDataRole.UserRole + 1


def key(item):
    return item.data(0, KIND), item.data(0, ID)


class FolderTree(QTreeWidget):
    """Reports where a drag ended. The database makes the move and the tree is then loaded again."""
    dropped = Signal(object)  # folder id, or None for the top level

    def dropEvent(self, event):
        item = self.itemAt(event.position().toPoint())
        onto = self.dropIndicatorPosition() == QAbstractItemView.DropIndicatorPosition.OnItem
        if item and not (onto and item.data(0, KIND) == "folder"):
            item = item.parent()
        folder_id = item.data(0, ID) if item else None
        event.setDropAction(Qt.DropAction.IgnoreAction)  # otherwise Qt removes the dragged rows itself
        event.accept()
        QTimer.singleShot(0, lambda: self.dropped.emit(folder_id))  # after Qt has finished with the drag


class HistoryPage(Page):
    opened = Signal(int)
    deleted = Signal(list)  # scan ids
    folder_added = Signal(str, object)  # name, parent folder id or None
    folder_renamed = Signal(int, str)
    folder_deleted = Signal(int)
    moved = Signal(list, list, object)  # scan ids, folder ids, new parent folder id or None

    def __init__(self):
        super().__init__("History")
        self.folders = []
        self.empty = label("No scans yet.", "muted")
        self.tree = FolderTree()
        self.tree.setAccessibleName("Saved scans in folders")
        self.tree.setHeaderLabels(["Target", "Started", "Issues", "Highest severity", "Status"])
        header = self.tree.header()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column, width in ((1, 170), (2, 80), (3, 140), (4, 130)):
            self.tree.setColumnWidth(column, width)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.setDragDropMode(QAbstractItemView.DragDropMode.InternalMove)
        self.tree.dropped.connect(self._move)
        self.tree.itemActivated.connect(lambda item: self._open(item))
        self.tree.itemSelectionChanged.connect(self._sync)
        self.new_button = button("New folder", self._add_folder,
                                 tip="Created inside the selected folder, if there is one")
        self.rename_button = button("Rename", self._rename)
        self.move_button = button("Move to")
        self.move_menu = QMenu(self.move_button)
        self.move_menu.aboutToShow.connect(self._fill_move_menu)
        self.move_button.setMenu(self.move_menu)
        self.delete_button = button("Delete", self._delete, tip="Hold Ctrl or Shift to select several scans")
        self.open_button = button("Open", lambda: self._open(self.tree.selectedItems()[0]), "primary")
        self.box.addWidget(self.empty)
        self.box.addWidget(self.tree, 1)
        self.box.addLayout(row(self.new_button, self.rename_button, self.move_button, None, self.delete_button,
                               self.open_button))

    def _items(self):
        iterator = QTreeWidgetItemIterator(self.tree)
        while item := iterator.value():
            yield item
            iterator += 1

    def load(self, scans, folders):
        selected = {key(item) for item in self.tree.selectedItems()}
        closed = {key(item) for item in self._items() if item.childCount() and not item.isExpanded()}
        self.folders = folders
        self.tree.clear()
        top = self.tree.invisibleRootItem()
        icon = self.style().standardIcon(QStyle.StandardPixmap.SP_DirIcon)
        items = {}
        for folder in folders:
            item = items[folder["id"]] = QTreeWidgetItem([folder["name"]])
            item.setIcon(0, icon)
            item.setData(0, KIND, "folder")
            item.setData(0, ID, folder["id"])
        for folder in folders:
            items.get(folder["parent_id"], top).addChild(items[folder["id"]])
        for scan in scans:
            worst = severity_for(scan["top_score"]) if scan["issues"] else "None"
            item = QTreeWidgetItem([scan["url"], scan["authorised_at"], str(scan["issues"]), worst,
                                    STATUS[scan["status"]]])
            item.setData(0, KIND, "scan")
            item.setData(0, ID, scan["id"])
            item.setToolTip(0, scan["url"])
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsDropEnabled)
            items.get(scan["folder_id"], top).addChild(item)
        for item in self._items():
            item.setExpanded(key(item) not in closed)
            item.setSelected(key(item) in selected)
        self.empty.setVisible(not scans)
        self._sync()

    def _sync(self):
        kinds = [item.data(0, KIND) for item in self.tree.selectedItems()]
        self.open_button.setEnabled(kinds == ["scan"])
        self.rename_button.setEnabled(kinds == ["folder"])
        self.delete_button.setEnabled("scan" in kinds or len(kinds) == 1)
        self.move_button.setEnabled(bool(kinds))

    def _open(self, item):
        if item.data(0, KIND) == "scan":
            self.opened.emit(item.data(0, ID))

    def _add_folder(self):
        selected = self.tree.selectedItems()
        inside = selected[0] if len(selected) == 1 and selected[0].data(0, KIND) == "folder" else None
        name, ok = QInputDialog.getText(self, "New folder", f"Name of the new folder inside {inside.text(0)}:"
                                        if inside else "Name of the new folder:")
        if ok:
            self.folder_added.emit(name, inside.data(0, ID) if inside else None)

    def _rename(self):
        item = self.tree.selectedItems()[0]
        name, ok = QInputDialog.getText(self, "Rename folder", "New name:", text=item.text(0))
        if ok:
            self.folder_renamed.emit(item.data(0, ID), name)

    def _moving(self):
        """The selected items, without those that already move along with a selected folder."""
        selected = {key(item) for item in self.tree.selectedItems()}
        for item in self.tree.selectedItems():
            above = item.parent()
            while above and key(above) not in selected:
                above = above.parent()
            if not above:
                yield key(item)

    def _move(self, folder_id):
        moving = list(self._moving())
        self.moved.emit([i for kind, i in moving if kind == "scan"], [i for kind, i in moving if kind == "folder"],
                        folder_id)

    def _fill_move_menu(self):
        self.move_menu.clear()
        self.move_menu.addAction("Top level", lambda: self._move(None))
        moving, folders = set(self._moving()), {f["id"]: f for f in self.folders}
        places = []
        for folder_id in folders:
            path, above = [], folder_id
            while above is not None and ("folder", above) not in moving:
                path.insert(0, folders[above]["name"])
                above = folders[above]["parent_id"]
            if above is None:  # a folder cannot go inside itself
                places.append((" / ".join(path), folder_id))
        for path, folder_id in sorted(places, key=lambda place: place[0].casefold()):
            self.move_menu.addAction(path.replace("&", "&&"), lambda f=folder_id: self._move(f))

    def _delete(self):
        items = self.tree.selectedItems()
        scans = [item for item in items if item.data(0, KIND) == "scan"]
        ids = [item.data(0, ID) for item in scans or items]  # now, because the list can be loaded again meanwhile
        if not scans:
            question = f"Delete the folder {items[0].text(0)}? Everything in it moves up a level. No scans are deleted."
        elif len(scans) == 1:
            question = f"Delete this scan of {scans[0].text(0)} and all its issues? This cannot be undone."
        else:
            question = f"Delete these {len(scans)} scans and all their issues? This cannot be undone."
        if scans and len(items) > len(scans):
            question += " The selected folders are kept."
        answer = QMessageBox.question(self, "Delete scans" if scans else "Delete folder", question)
        if answer == QMessageBox.StandardButton.Yes:
            self.deleted.emit(ids) if scans else self.folder_deleted.emit(ids[0])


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
        self.pages = QSpinBox(minimum=1, maximum=500, value=int(settings.value("pages", 100)))
        form.addRow("Pages per scan", self.pages)
        self.screenshots = QCheckBox("Take a screenshot of each issue as evidence")
        self.screenshots.setChecked(settings.value("screenshots", True, type=bool))
        form.addRow("Screenshots", self.screenshots)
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
        where = label(f"Scans and screenshots, including any secrets a site exposes, are stored only on this computer, in {DATA_DIR}. "
                      "Pasted cookies and login headers are never saved. Version checks send only product names and "
                      "versions to endoflife.date and the NVD, and WPScan, if you use it, sends the names of plugins and "
                      "themes to wpscan.com. This product uses the NVD API but is not endorsed or certified by the NVD.", "muted", wrap=True)
        where.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        data.box.addWidget(where)
        self.box.addWidget(data)
        self.box.addStretch()
        self.theme.currentIndexChanged.connect(self._save)
        self.rate.valueChanged.connect(self._save)
        self.pages.valueChanged.connect(self._save)
        self.screenshots.toggled.connect(self._save)
        self.nvd_key.editingFinished.connect(self._save)

    def _save(self):
        self.settings.setValue("theme", self.theme.currentData())
        self.settings.setValue("rate", self.rate.value())
        self.settings.setValue("pages", self.pages.value())
        self.settings.setValue("screenshots", self.screenshots.isChecked())
        self.settings.setValue("nvd_key", self.nvd_key.text().strip())
        self.changed.emit()
