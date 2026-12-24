"""Small building blocks shared by the pages."""
from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QFontDatabase, QPainter
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QScrollArea,
                               QStyledItemDelegate, QVBoxLayout, QWidget)

from ..scoring import SEVERITY


def label(text="", name="", wrap=False):
    widget = QLabel(text)
    # Findings contain text from the scanned site; it must never be interpreted as rich text.
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setObjectName(name)
    widget.setWordWrap(wrap)
    return widget


def button(text, on_click=None, name="", tip=""):
    widget = QPushButton(text)
    widget.setObjectName(name)
    widget.setToolTip(tip)
    if on_click:
        widget.clicked.connect(lambda: on_click())
    return widget


def row(*items, spacing=8):
    """A horizontal layout. None adds a stretch."""
    layout = QHBoxLayout()
    layout.setSpacing(spacing)
    for item in items:
        layout.addStretch() if item is None else layout.addWidget(item)
    return layout


def text_box(read_only=True):
    box = QPlainTextEdit()
    box.setReadOnly(read_only)
    box.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
    box.setTabChangesFocus(True)
    box.setMaximumBlockCount(5000)
    return box


class Card(QFrame):
    def __init__(self, title=""):
        super().__init__(objectName="card")
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(18, 16, 18, 16)
        self.box.setSpacing(10)
        if title:
            self.box.addWidget(label(title, "cardTitle"))


class Page(QWidget):
    def __init__(self, title):
        super().__init__()
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(26, 22, 26, 22)
        self.box.setSpacing(14)
        self.box.addWidget(label(title, "pageTitle"))


def scrolling(widget):
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setWidget(widget)
    if not isinstance(widget, Card):
        widget.setObjectName("plain")
    area.viewport().setAutoFillBackground(False)
    widget.setAutoFillBackground(False)
    return area


class Badge(QLabel):
    def set_severity(self, severity, text=""):
        background, color = SEVERITY[severity]
        self.setText(text or severity)
        self.setStyleSheet(f"background: {background}; color: {color}; border-radius: 6px; padding: 3px 9px;"
                           "font-weight: 600;")


class BadgeDelegate(QStyledItemDelegate):
    """Paints the severity column as a coloured label that still says its name."""

    def paint(self, painter, option, index):
        super().paint(painter, option, index)
        severity = index.data(Qt.ItemDataRole.UserRole)
        if severity not in SEVERITY:
            return
        background, color = SEVERITY[severity]
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        width = option.fontMetrics.horizontalAdvance(severity) + 18
        rect = QRectF(option.rect.x() + 8, option.rect.center().y() - 11, width, 23)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(background))
        painter.drawRoundedRect(rect, 6, 6)
        painter.setPen(QColor(color))
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, severity)
        painter.restore()
