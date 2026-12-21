import sys

from PySide6.QtWidgets import QApplication

from .db import Database
from .ui.window import Window


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setApplicationName("Black Box Testing Tool")
    app.setDesktopFileName("black-box-testing-tool")
    window = Window(Database())
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
