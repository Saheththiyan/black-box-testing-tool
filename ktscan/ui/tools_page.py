"""The Tools page: one card for each extra tool, with its settings, the exact command and a Run button."""
import shutil
from pathlib import Path

from PySide6.QtCore import QEvent, Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QGridLayout, QLineEdit, QProgressBar, QSizePolicy,
                               QSpinBox, QVBoxLayout, QWidget)

from .. import tools
from ..net import parse_target
from ..runner import WordCount
from .widgets import Card, Page, button, label, row, scrolling, text_box


class ToolCard(Card):
    changed = Signal()
    run_clicked = Signal(str)
    stop_clicked = Signal(str)

    def __init__(self, key, settings):
        super().__init__()
        self.key, self.tool, self.settings = key, tools.TOOLS[key], settings
        self.fields = {}  # option name: (widget, how to read it, how to set it)
        self.state = label("", "muted")
        self.box.addLayout(row(label(self.tool.title, "cardTitle"), None, self.state))
        self.box.addWidget(label(self.tool.about, "muted", wrap=True))
        self.missing = label("", "error", wrap=True)
        self.missing.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.box.addWidget(self.missing)

        grid, place = QGridLayout(), 0
        grid.setHorizontalSpacing(14)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        for option in self.tool.options:
            widget = self._field(option)
            name = label("" if isinstance(option.default, bool) else option.label)
            name.setBuddy(widget)
            grid.addWidget(name, place // 2, place % 2 * 2)
            if option.name == "wordlist":
                browse = button("Browse…", self._browse, tip="Use a wordlist of your own")
                browse.setAccessibleName(f"{self.tool.title}: browse for a wordlist")
                line = row(widget, browse)
                line.setStretch(0, 1)
                grid.addLayout(line, place // 2, 1, 1, 3)
                place += 2
            else:
                grid.addWidget(widget, place // 2, place % 2 * 2 + 1)
                place += 1
        self.flags = QLineEdit(placeholderText="Accepted: " + ", ".join(self.tool.flags))
        self.flags.setToolTip("Only these are accepted, so that a flag cannot change the target, write files or lift "
                              "the limits:\n" + "\n".join(self.tool.flags))
        self._keep("flags", self.flags, self.flags.text, self.flags.setText, self.flags.textChanged, "", "More flags")
        grid.addWidget(label("More flags"), place // 2 + 1, 0)
        grid.addWidget(self.flags, place // 2 + 1, 1, 1, 3)
        self.box.addLayout(grid)

        self.note = label("", "muted", wrap=True)
        self.box.addWidget(self.note)
        self.command = text_box()
        self.command.setAccessibleName(f"{self.tool.title}: the command that runs")
        self.command.setFixedHeight(92)
        self.box.addWidget(self.command)

        self.run_button = button("Run", self._run_or_stop, "primary")
        self.run_button.setAccessibleName(f"Run {self.tool.title}")
        self.buttons = row(self.run_button, button("Restore defaults", self.restore), None)
        self.box.addLayout(self.buttons)
        self.bar = QProgressBar(textVisible=False)
        self.bar.setAccessibleName(f"{self.tool.title}: progress")
        self.bar.hide()
        self.status = label("", "muted", wrap=True)
        self.status.hide()
        self.box.addWidget(self.bar)
        self.box.addWidget(self.status)
        self.running = self.busy = False

    # Settings

    def _field(self, option):
        default = option.default
        if option.name == "wordlist":
            widget = QComboBox()
            for path, name in tools.wordlists().items():
                widget.addItem(name, path)
            read, write, signal = widget.currentData, self._choose_list, widget.currentIndexChanged
        elif option.choices:
            widget = QComboBox()
            for text, value in option.choices:
                widget.addItem(text, value)
            read, signal = widget.currentData, widget.currentIndexChanged

            def write(value):
                widget.setCurrentIndex(max(0, widget.findData(value)))
        elif isinstance(default, bool):
            widget = QCheckBox(option.label)
            read, write, signal = widget.isChecked, widget.setChecked, widget.toggled
        elif isinstance(default, int):
            widget = QSpinBox(minimum=option.limits[0], maximum=option.limits[1])
            read, write, signal = widget.value, widget.setValue, widget.valueChanged
        else:
            widget = QLineEdit(placeholderText=option.hint)
            read, write, signal = widget.text, widget.setText, widget.textChanged
        if isinstance(widget, (QComboBox, QSpinBox)):
            widget.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
            widget.installEventFilter(self)
            widget.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._keep(option.name, widget, read, write, signal, default, option.label)
        return widget

    def _keep(self, name, widget, read, write, signal, default, text):
        """Load a setting into its control, and save it whenever it changes."""
        widget.setAccessibleName(f"{self.tool.title}: {text}")
        place = f"tools/{self.key}/{name}"
        self.fields[name] = widget, read, write
        write(self.settings.value(place, default, type=type(default)))
        signal.connect(lambda: (self.settings.setValue(place, read()), self.changed.emit()))

    def eventFilter(self, widget, event):
        """Scrolling the page must not change the setting under the mouse."""
        if event.type() == QEvent.Type.Wheel and not widget.hasFocus():
            event.ignore()
            return True
        return super().eventFilter(widget, event)

    def _choose_list(self, path):
        box = self.fields["wordlist"][0]
        if path and box.findData(path) < 0 and Path(path).is_file():
            box.addItem(Path(path).name, path)
            box.setItemData(box.count() - 1, path, Qt.ItemDataRole.ToolTipRole)
        box.setCurrentIndex(max(0, box.findData(path)))

    def _browse(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose a wordlist", str(Path.home()),
                                              "Wordlists (*.txt *.lst *.gz);;All files (*)")
        if path:
            self._choose_list(path)

    def restore(self):
        for option in self.tool.options:
            self.fields[option.name][2](option.default)
        self.flags.clear()

    def values(self):
        return {name: read() or "" if name == "wordlist" else read() for name, (_, read, _) in self.fields.items()}

    # Showing

    def show_for(self, target, rate, login, count):
        """Show the command and how long it takes. count is what is known about the wordlist, or why it is unknown."""
        missing = tools.missing(self.key)
        self.missing.setText(missing)
        self.missing.setVisible(bool(missing))
        self.state.setText("Not installed" if missing else "Installed")
        if self.key == "ports":
            self.fields["list"][0].setEnabled(self.values()["ports"] == "own")
            if not missing and not shutil.which("rustscan"):
                self.state.setText("Installed, without RustScan")
        self.run_button.setEnabled(self.running or not self.busy and not missing)
        values, words, about = self.values(), None, ""
        if isinstance(count, tuple):
            words, risky = count
            about = f"{words:,} words" + (f", without {risky} that could log out or change data" if risky else "") + ". "
        elif count:
            about = f"{count} "
        try:
            text = tools.command_text(self.key, values, target, rate, login)
            self._say(self.note, about + tools.estimate(self.key, values, rate, words))
        except ValueError as error:
            text = ""
            self._say(self.note, str(error), "error")
        if text != self.command.toPlainText():
            self.command.setPlainText(text)

    @staticmethod
    def _say(widget, text, name="muted"):
        widget.setText(text)
        widget.setObjectName(name)
        widget.style().polish(widget)
        widget.setVisible(bool(text))

    def set_running(self, running, busy):
        """busy means that something else is running, and only one thing can."""
        self.running, self.busy = running, busy
        self.run_button.setText("Stop" if running else "Run")
        self.run_button.setAccessibleName(f"{self.run_button.text()} {self.tool.title}")
        self.bar.setVisible(running)

    def progress(self, done, total, text):
        self.bar.setMaximum(total)
        self.bar.setValue(done)
        self._say(self.status, text)

    def finished(self, status, message):
        self._say(self.status, message, "error" if status == "failed" else "muted")

    def _run_or_stop(self):
        (self.stop_clicked if self.running else self.run_clicked).emit(self.key)


class ToolsPage(Page):
    run_clicked = Signal(str)
    stop_clicked = Signal(str)
    templates_wanted = Signal()

    def __init__(self, settings):
        super().__init__("Tools")
        self.box.addWidget(label(
            "Optional tools that add to the open scan. They are louder than the normal checks, so run them only if your "
            "permission covers it. TEMP in a command is a private folder that is deleted afterwards.", "muted", wrap=True))
        self.where = parse_target("https://example.com/"), 10, False  # target, request limit, whether there is a login
        self.counts, self.counting = {}, {}  # by wordlist: (words, risky ones) or a message; jobs that count now
        self.cards, inside = {}, QWidget()
        column = QVBoxLayout(inside)
        column.setContentsMargins(0, 0, 8, 0)
        column.setSpacing(14)
        for key in tools.TOOLS:
            card = self.cards[key] = ToolCard(key, settings)
            card.changed.connect(self._show)
            card.run_clicked.connect(self.run_clicked)
            card.stop_clicked.connect(self.stop_clicked)
            column.addWidget(card)
        column.addStretch()
        self.box.addWidget(scrolling(inside), 1)
        self.templates = button("Download templates", self.templates_wanted.emit,
                                tip="Downloads nuclei's templates from its GitHub, or updates them")
        self.cards["nuclei"].buttons.insertWidget(2, self.templates)

    def show_for(self, target, rate, login):
        self.where = target or self.where[0], rate, login
        self._show()

    def _show(self):
        if not self.isVisible():
            return
        for card in self.cards.values():
            path = card.values().get("wordlist")
            if path and path not in self.counts:
                self._count(path)
            card.show_for(*self.where, self.counts.get(path, "Counting the words…" if path else ""))
        version = tools.templates_version()
        self.templates.setText("Update templates" if version else "Download templates")
        if not tools.missing("nuclei"):
            self.cards["nuclei"].state.setText(f"Installed, templates {version}" if version else
                                               "Installed, but it needs its templates")

    def showEvent(self, event):
        super().showEvent(event)
        self._show()

    def _count(self, path):
        if path in self.counting:
            return
        job = self.counting[path] = WordCount(path)

        def keep(result):
            self.counts[path] = result
            self._show()
        job.counted.connect(lambda words, risky: keep((words, risky)))
        job.finished.connect(lambda status, message: (self.counting.pop(path), status == "failed" and keep(message)))
        job.start()

    def set_running(self, current):
        """current is the key of the running job, or "" if there is none."""
        for key, card in self.cards.items():
            mine = current == f"tool-{key}" or key == "nuclei" and current == "templates"
            card.set_running(mine, bool(current))
        self.templates.setEnabled(not current and not tools.missing("nuclei"))

    def stop_counting(self):
        for job in self.counting.values():
            job.stop()
