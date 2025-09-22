from __future__ import annotations

from PySide6.QtGui import QAction
from PySide6.QtWidgets import QMainWindow, QWidget, QVBoxLayout, QLabel

from ..plugins.base import PluginManager


class MainWindow(QMainWindow):
	def __init__(self) -> None:
		super().__init__()
		self.setWindowTitle("Certified Opendex")
		self._plugin_manager = PluginManager()
		self._setup_menu()
		self._setup_central()
		self._plugin_manager.load_builtin_plugins()

	def _setup_menu(self) -> None:
		menu_bar = self.menuBar()
		file_menu = menu_bar.addMenu("Archivo")
		quit_action = QAction("Salir", self)
		quit_action.triggered.connect(self.close)
		file_menu.addAction(quit_action)

		help_menu = menu_bar.addMenu("Ayuda")
		about_action = QAction("Acerca de", self)
		about_action.triggered.connect(self._show_about)
		help_menu.addAction(about_action)

	def _setup_central(self) -> None:
		central = QWidget(self)
		layout = QVBoxLayout(central)
		layout.addWidget(QLabel("Bienvenido a Certified Opendex"))
		self.setCentralWidget(central)

	def _show_about(self) -> None:
		from PySide6.QtWidgets import QMessageBox

		QMessageBox.about(
			self,
			"Acerca de",
			"Certified Opendex — Gestor de certificados. Versión inicial.",
		)
