"""Colours, stylesheet and icons for the light and dark themes."""
from pathlib import Path

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtSvg import QSvgRenderer

THEMES = {
    "light": dict(window="#f4f6f5", panel="#ffffff", raised="#f0f3f2", line="#d9e0dd", text="#17211e", muted="#55645f",
                  accent="#0b6b5d", accent_hover="#095a4e", on_accent="#ffffff", selected="#dcece8", danger="#b3261e"),
    "dark": dict(window="#111716", panel="#19211f", raised="#212b28", line="#2f3b38", text="#e6edeb", muted="#9aaba6",
                 accent="#4fc7b1", accent_hover="#6ad6c2", on_accent="#08201b", selected="#23403a", danger="#ff8a80"),
}
# Background and text colour of each severity badge. Every pair has at least 4.5:1 contrast.
SEVERITY = {"Critical": ("#8f1239", "#ffffff"), "High": ("#c2320a", "#ffffff"), "Medium": ("#f2b705", "#2b2000"),
            "Low": ("#1f66b0", "#ffffff"), "Info": ("#5c6b67", "#ffffff")}

ICONS = {
    "overview": '<path d="M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-3H4zM14 7h6V4h-6z"/>',
    "tools": '<path d="M14.5 6.5a4 4 0 0 0-5.3 5.1L4 16.8 7.2 20l5.2-5.2a4 4 0 0 0 5.1-5.3l-2.6 2.6-2.9-.1-.1-2.9z"/>',
    "issues": '<path d="M12 4 3 19.5h18zM12 10v4.5M12 17v.3"/>',
    "history": '<path d="M4 12a8 8 0 1 0 2.6-5.9L4 8.500M4 4v4.500h4.500M12 8v4.500l3 1.800"/>',
    "settings": '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
}


def icon(name, color):
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" '
           f'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">{ICONS[name]}</svg>')
    pixmap = QPixmap(48, 48)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    QSvgRenderer(QByteArray(svg.encode())).render(painter)
    painter.end()
    return QIcon(pixmap)


def apply(app, name):
    c = THEMES[name]
    palette = QPalette()
    roles = QPalette.ColorRole
    for role, color in {
        roles.Window: "window", roles.WindowText: "text", roles.Base: "panel", roles.AlternateBase: "raised",
        roles.Text: "text", roles.Button: "raised", roles.ButtonText: "text", roles.Highlight: "accent",
        roles.HighlightedText: "on_accent", roles.ToolTipBase: "raised", roles.ToolTipText: "text",
        roles.PlaceholderText: "muted", roles.Link: "accent", roles.Accent: "accent",
    }.items():
        palette.setColor(role, QColor(c[color]))
    for role in (roles.Text, roles.ButtonText, roles.WindowText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(c["muted"]))
    app.setPalette(palette)
    app.setStyleSheet("""
        * { font-size: 10.5pt; }
        QToolTip { background: %(raised)s; color: %(text)s; border: 1px solid %(line)s; padding: 4px; }
        #sidebar, #topbar { background: %(panel)s; border: 0 solid %(line)s; }
        #sidebar { border-right-width: 1px; }  #topbar { border-bottom-width: 1px; }
        #brand { font-size: 13pt; font-weight: 600; padding: 6px 10px 16px 10px; }
        #card { background: %(panel)s; border: 1px solid %(line)s; border-radius: 10px; }
        #pageTitle { font-size: 17pt; font-weight: 600; }
        #cardTitle { font-size: 11.5pt; font-weight: 600; }
        #muted { color: %(muted)s; }  #error { color: %(danger)s; }  #good { color: %(accent)s; }
        #count { font-size: 24pt; font-weight: 600; }
        QPushButton { background: %(raised)s; color: %(text)s; border: 1px solid %(line)s; border-radius: 7px;
                      padding: 7px 14px; }
        QPushButton:hover { border-color: %(muted)s; }
        QPushButton:focus { border: 2px solid %(accent)s; padding: 6px 13px; }
        QPushButton:disabled { color: %(muted)s; background: %(window)s; }
        QPushButton:checked { background: %(selected)s; border-color: %(accent)s; }
        QPushButton#primary { background: %(accent)s; color: %(on_accent)s; border-color: %(accent)s; font-weight: 600; }
        QPushButton#primary:hover { background: %(accent_hover)s; }
        QPushButton#primary:focus { border-color: %(text)s; }
        QPushButton#primary:disabled { background: %(raised)s; color: %(muted)s; border-color: %(line)s; }
        QPushButton#nav { text-align: left; background: transparent; border: 2px solid transparent; padding: 8px 10px; }
        QPushButton#nav:hover { background: %(raised)s; }
        QPushButton#nav:checked { background: %(selected)s; font-weight: 600; }
        QPushButton#nav:focus { border-color: %(accent)s; }
        QLineEdit, QPlainTextEdit, QComboBox, QSpinBox { background: %(window)s; color: %(text)s;
                      border: 1px solid %(line)s; border-radius: 7px; padding: 7px 9px;
                      selection-background-color: %(accent)s; selection-color: %(on_accent)s; }
        QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: %(accent)s; }
        QComboBox::drop-down { border: 0; width: 26px; }
        QComboBox::down-arrow { image: url("%(images)s/arrow.svg"); width: 14px; height: 14px; }
        QCheckBox { spacing: 8px; }
        QCheckBox::indicator { width: 16px; height: 16px; border: 1px solid %(muted)s; border-radius: 4px;
                               background: %(window)s; }
        QCheckBox::indicator:checked { background: %(accent)s; border-color: %(accent)s;
                                       image: url("%(images)s/check-%(theme)s.svg"); }
        QCheckBox::indicator:focus { border: 2px solid %(accent)s; width: 14px; height: 14px; }
        QCheckBox::indicator:checked:focus { border-color: %(text)s; }
        QComboBox QAbstractItemView { background: %(panel)s; border: 1px solid %(line)s; }
        QTableView, QTreeView { background: %(panel)s; border: 1px solid %(line)s; border-radius: 10px; gridline-color: transparent;
                     selection-background-color: %(selected)s; selection-color: %(text)s; outline: 0; }
        QListWidget { background: transparent; border: 0; outline: 0; }
        QListWidget::item { border-bottom: 1px solid %(line)s; padding: 7px 2px; }
        QListWidget::item:selected { background: %(selected)s; color: %(text)s; }
        QTableView:focus, QTreeView:focus { border-color: %(accent)s; }
        QTableView::item, QTreeView::item { border-bottom: 1px solid %(line)s; padding: 6px; }
        QTreeView::item:selected { background: %(selected)s; color: %(text)s; }
        QHeaderView { background: transparent; border: 0; }
        QHeaderView::section { background: transparent; color: %(muted)s; border: 0;
                               border-bottom: 1px solid %(line)s; padding: 8px 6px; }
        QProgressBar { background: %(raised)s; border: 0; border-radius: 4px; max-height: 8px; min-height: 8px; }
        QProgressBar::chunk { background: %(accent)s; border-radius: 4px; }
        QScrollArea, #plain { background: transparent; border: 0; }
        QSplitter::handle { background: transparent; }
        QScrollBar:vertical { background: transparent; width: 10px; }
        QScrollBar:horizontal { background: transparent; height: 10px; }
        QScrollBar::handle { background: %(line)s; border-radius: 5px; min-height: 28px; min-width: 28px; }
        QScrollBar::handle:hover { background: %(muted)s; }
        QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page
            { background: transparent; width: 0; height: 0; }
    """ % (c | {"images": Path(__file__).parent.as_posix(), "theme": name}))
    return c
