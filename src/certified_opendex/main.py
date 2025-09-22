from __future__ import annotations

import sys
from PySide6.QtWidgets import QApplication

from .ui.app import MainWindow


def run() -> None:
	app = QApplication(sys.argv)
	app.setApplicationName("Certified Opendex")
	window = MainWindow()
	window.show()
	sys.exit(app.exec())


if __name__ == "__main__":
	run()
