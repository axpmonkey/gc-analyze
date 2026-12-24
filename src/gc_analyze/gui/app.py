"""Start the desktop window: ``gc-analyze-gui [LOG ...]``."""

from __future__ import annotations

import sys
from pathlib import Path

MISSING_GUI_TEXT = (
    "The desktop window needs the 'gui' extra: "
    'uv tool install "gc-analyze[gui] @ git+https://github.com/axpmonkey/gc-analyze"'
)


def main() -> None:
    """Open the window, and any logs named on the command line."""
    try:
        from PySide6.QtWidgets import QApplication  # noqa: PLC0415  (optional extra)

        from .window import MainWindow  # noqa: PLC0415
    except ModuleNotFoundError as exc:
        if (exc.name or "").partition(".")[0] not in {"PySide6", "pyqtgraph", "numpy"}:
            raise
        sys.exit(MISSING_GUI_TEXT)

    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    if paths := [Path(argument) for argument in app.arguments()[1:]]:
        window.open_logs(paths)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
