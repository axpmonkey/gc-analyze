"""Start the desktop window: ``gc-analyze-gui [LOG ...]``."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING

from .. import __version__

if TYPE_CHECKING:
    from PySide6.QtWidgets import QApplication

    from .window import MainWindow

SELF_CHECK_OPTION = "--self-check"
USAGE_TEXT = (
    "Usage: gc-analyze-gui [LOG ...]\n"
    "       gc-analyze-gui --version\n"
    "       gc-analyze-gui --self-check FOLDER LOG [LOG ...]"
)
MISSING_GUI_TEXT = (
    "The desktop window needs the 'gui' extra: "
    'uv tool install "gc-analyze[gui] @ git+https://github.com/axpmonkey/gc-analyze"'
)


def run_self_check(app: QApplication, window: MainWindow, folder: Path, logs: list[Path]) -> int:
    """Show ``logs``, then save the report and a picture of the window in ``folder``.

    ``gc-analyze-gui --self-check FOLDER LOG`` lets a build prove that a packaged window
    starts, analyzes and draws. Returns the exit code; ``error.txt`` says what went wrong.
    """

    def fail(text: str) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "error.txt").write_text(text, encoding="utf-8")
        app.exit(1)

    def save_and_quit() -> None:
        try:
            app.processEvents()  # let the timeline draw before its picture is taken
            folder.mkdir(parents=True, exist_ok=True)
            window.export_report(folder / "report.json")
            window.export_report(folder / "report.md")
            window.export_report(folder / "report.html")
            saved = window.grab().save(str(folder / "window.png"))
        except Exception as exc:
            fail(f"Self-check export failed ({type(exc).__name__}): {exc}")
            return
        app.exit(0 if saved else 1)

    window.analysis_shown.connect(save_and_quit)
    window.analysis_failed.connect(fail)
    window.open_logs(logs)
    return app.exec()


def main() -> None:
    """Open the window, and any logs named on the command line."""
    raw_args = sys.argv[1:]
    if raw_args in (["--version"], ["-V"]):
        sys.stdout.write(f"gc-analyze-gui {__version__}\n")
        return
    if raw_args in (["--help"], ["-h"]):
        sys.stdout.write(f"{USAGE_TEXT}\n")
        return
    if raw_args[:1] == [SELF_CHECK_OPTION] and len(raw_args) < 3:
        sys.exit(USAGE_TEXT)

    try:
        from PySide6.QtCore import QSettings  # noqa: PLC0415  (optional extra)
        from PySide6.QtWidgets import QApplication  # noqa: PLC0415  (optional extra)

        from .window import MainWindow  # noqa: PLC0415
    except ModuleNotFoundError as exc:
        if (exc.name or "").partition(".")[0] not in {"PySide6", "pyqtgraph", "numpy"}:
            raise
        sys.exit(MISSING_GUI_TEXT)

    QApplication.setStyle("Fusion")  # the same base for our style sheet on every system
    app = QApplication(sys.argv)
    arguments = app.arguments()[1:]
    if arguments[:1] == [SELF_CHECK_OPTION] and len(arguments) >= 3:
        folder = Path(arguments[1])
        folder.mkdir(parents=True, exist_ok=True)
        isolated = QSettings(str(folder / ".self-check.ini"), QSettings.Format.IniFormat)
        window = MainWindow(settings=isolated)
        window.show()
        logs = [Path(argument) for argument in arguments[2:]]
        code = run_self_check(app, window, folder, logs)
        (folder / ".self-check.ini").unlink(missing_ok=True)
        sys.exit(code)
    window = MainWindow()
    window.show()
    if paths := [Path(argument) for argument in arguments]:
        window.open_logs(paths)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
