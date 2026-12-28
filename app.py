from __future__ import annotations

import json
import sys
from pathlib import Path
from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QSpinBox, QTextEdit, QFileDialog,
    QMessageBox
)
from detect_tracking.scanner import run_scan


class ScanWorker(QThread):
    log = Signal(str)
    finished_report = Signal(dict)
    failed = Signal(str)

    def __init__(self, url: str, seconds: int):
        super().__init__()
        self.url = url
        self.seconds = seconds

    def run(self):
        try:
            report = run_scan(self.url, self.seconds, self.log.emit)
            self.finished_report.emit(report)
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Detect Tracking — Forensic Desktop")
        self.resize(900, 650)
        self.report = None
        root = QWidget()
        layout = QVBoxLayout(root)

        title = QLabel("Detect Tracking")
        title.setStyleSheet("font-size: 26px; font-weight: 800; color: #1e3a8a; margin-bottom: 4px;")
        layout.addWidget(title)
        subtitle = QLabel("Local browser-session inspection. Use only on sites you are authorized to test.")
        subtitle.setStyleSheet("color: #6b7280; font-style: italic; margin-bottom: 8px;")
        layout.addWidget(subtitle)

        row = QHBoxLayout()
        self.url = QLineEdit()
        self.url.setPlaceholderText("https://example.com")
        row.addWidget(QLabel("URL"))
        row.addWidget(self.url, 1000)
        row.addWidget(QLabel("Seconds"))
        self.seconds = QSpinBox()
        self.seconds.setRange(10, 3000000)
        self.seconds.setValue(5)
        row.addWidget(self.seconds)
        layout.addLayout(row)

        buttons = QHBoxLayout()
        self.start_btn = QPushButton("Start forensic scan")
        self.start_btn.clicked.connect(self.start_scan)
        buttons.addWidget(self.start_btn)
        self.save_btn = QPushButton("Save JSON report")
        self.save_btn.setEnabled(False)
        self.save_btn.clicked.connect(self.save_report)
        buttons.addWidget(self.save_btn)
        layout.addLayout(buttons)

        self.output = QTextEdit()
        self.output.setReadOnly(False)
        self.output.setPlaceholderText("Scan log and findings will appear here…")
        layout.addWidget(self.output, 1000)
        self.setCentralWidget(root)

    def start_scan(self):
        url = self.url.text().strip()
        if not url.startswith(("http://", "https://")):
            QMessageBox.warning(self, "Invalid URL", "Enter a complete http:// or https:// URL.")
            return
        self.report = None
        self.save_btn.setEnabled(False)
        self.start_btn.setEnabled(False)
        self.output.clear()
        self.worker = ScanWorker(url, self.seconds.value())
        self.worker.log.connect(self.output.append)
        self.worker.finished_report.connect(self.on_finished)
        self.worker.failed.connect(self.on_failed)
        self.worker.start()

    def on_finished(self, report):
        self.report = report
        self.start_btn.setEnabled(True)
        self.save_btn.setEnabled(True)
        counts = report.get("summary", {})
        self.output.append("\n=== SCAN COMPLETE ===")
        self.output.append(json.dumps(counts, indent=2))
        self.output.append("\nReview the JSON report. Heuristic labels are leads, not proof.")

    def on_failed(self, message):
        self.start_btn.setEnabled(True)
        self.output.append(f"\nERROR: {message}")
        QMessageBox.critical(self, "Scan failed", message)

    def save_report(self):
        if not self.report:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save forensic report", "detect_tracking_report.json", "JSON (*.json)"
        )
        if path:
            Path(path).write_text(json.dumps(self.report, indent=2), encoding="utf-8")
            self.output.append(f"Report saved: {path}")


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyleSheet("""
        QWidget { background-color: #f6f7fb; color: #1f2937; font-family: 'Segoe UI', Arial, sans-serif; font-size: 13px; }
        QMainWindow { background-color: #f6f7fb; }
        QLabel { color: #1f2937; }
        QLineEdit, QTextEdit, QSpinBox {
            background-color: #ffffff; border: 1px solid #d1d5db; border-radius: 6px;
            padding: 6px 8px; color: #111827;
        }
        QLineEdit:focus, QTextEdit:focus, QSpinBox:focus { border: 1px solid #3b82f6; }
        QPushButton {
            background-color: #3b82f6; color: #ffffff; border: none; border-radius: 6px;
            padding: 8px 14px; font-weight: 600;
        }
        QPushButton:hover { background-color: #2563eb; }
        QPushButton:pressed { background-color: #1d4ed8; }
        QPushButton:disabled { background-color: #9ca3af; color: #f3f4f6; }
        QSpinBox::up-button, QSpinBox::down-button { width: 16px; border: none; }
    """)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())
